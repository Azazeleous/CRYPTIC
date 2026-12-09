"""Empirical Bellman controller for bounded CRYPTIC mining resource scheduling.

This controller selects execution settings only. It never mutates a consensus
header, nonce encoding, digest, target, or proof algorithm.
"""
from __future__ import annotations

import hashlib
import json
import math
from collections import defaultdict
from dataclasses import asdict, dataclass
from typing import Iterable, Mapping


class BellmanModelError(ValueError):
    """Invalid or insufficient empirical control model."""


@dataclass(frozen=True)
class TransitionSample:
    state: str
    action: str
    next_state: str
    reward: float
    dissipation_joules: float

    def __post_init__(self) -> None:
        if not all(isinstance(x, str) and x for x in (self.state, self.action, self.next_state)):
            raise BellmanModelError("state_action_names_must_be_nonempty")
        for name, value in (("reward", self.reward), ("dissipation_joules", self.dissipation_joules)):
            if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
                raise BellmanModelError(f"{name}_must_be_finite")
        if self.dissipation_joules < 0:
            raise BellmanModelError("dissipation_must_be_nonnegative")


@dataclass(frozen=True)
class BellmanDecision:
    state: str
    action: str
    value: float
    q_value: float
    reward_mean: float
    dissipation_joules_mean: float
    sample_count: int
    model_sha256: str
    policy_schema: str = "CRYPTIC-EMPIRICAL-BELLMAN/1"


class EmpiricalBellmanController:
    """Finite empirical MDP solved by discounted value iteration."""

    def __init__(self, samples: Iterable[TransitionSample], *, gamma: float = 0.95,
                 dissipation_price: float = 0.0, tolerance: float = 1e-10,
                 max_iterations: int = 10000):
        if isinstance(gamma, bool) or not isinstance(gamma, (int, float)) or not 0 <= gamma < 1:
            raise BellmanModelError("gamma_must_be_in_[0,1)")
        if isinstance(dissipation_price, bool) or not isinstance(dissipation_price, (int, float)) or not math.isfinite(dissipation_price) or dissipation_price < 0:
            raise BellmanModelError("dissipation_price_must_be_finite_nonnegative")
        if not math.isfinite(tolerance) or tolerance <= 0:
            raise BellmanModelError("tolerance_must_be_positive")
        if isinstance(max_iterations, bool) or not isinstance(max_iterations, int) or max_iterations < 1:
            raise BellmanModelError("max_iterations_must_be_positive_integer")
        rows = tuple(samples)
        if not rows or any(not isinstance(x, TransitionSample) for x in rows):
            raise BellmanModelError("empirical_transition_samples_required")
        self.gamma = float(gamma)
        self.dissipation_price = float(dissipation_price)
        self.tolerance = float(tolerance)
        self.max_iterations = max_iterations
        self._groups = defaultdict(list)
        for sample in rows:
            self._groups[(sample.state, sample.action)].append(sample)
        self.states = tuple(sorted({s.state for s in rows} | {s.next_state for s in rows}))
        self.actions = {state: tuple(sorted(a for (st, a) in self._groups if st == state)) for state in self.states}
        if any(not acts for acts in self.actions.values()):
            raise BellmanModelError("every_observed_state_requires_outgoing_action_samples")
        canonical = [asdict(x) for x in rows]
        self.model_sha256 = hashlib.sha256(json.dumps(canonical, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()).hexdigest()
        self.values = {state: 0.0 for state in self.states}
        self.policy: dict[str, str] = {}
        self._solve()

    def _q(self, state: str, action: str, values: Mapping[str, float]) -> float:
        rows = self._groups[(state, action)]
        n = len(rows)
        total = 0.0
        for row in rows:
            utility = row.reward - self.dissipation_price * row.dissipation_joules
            total += utility + self.gamma * values[row.next_state]
        return total / n

    def _solve(self) -> None:
        for _ in range(self.max_iterations):
            updated = {s: max(self._q(s, a, self.values) for a in self.actions[s]) for s in self.states}
            delta = max(abs(updated[s] - self.values[s]) for s in self.states)
            self.values = updated
            if delta <= self.tolerance:
                break
        else:
            raise BellmanModelError("value_iteration_did_not_converge")
        self.policy = {s: min(self.actions[s], key=lambda a: (-self._q(s, a, self.values), a)) for s in self.states}

    def decide(self, state: str) -> BellmanDecision:
        if state not in self.policy:
            raise BellmanModelError("state_not_observed_in_empirical_model")
        action = self.policy[state]
        rows = self._groups[(state, action)]
        n = len(rows)
        return BellmanDecision(
            state=state, action=action, value=self.values[state],
            q_value=self._q(state, action, self.values),
            reward_mean=sum(x.reward for x in rows) / n,
            dissipation_joules_mean=sum(x.dissipation_joules for x in rows) / n,
            sample_count=n, model_sha256=self.model_sha256,
        )


@dataclass(frozen=True)
class MiningResourceAction:
    """A measured, pre-approved resource configuration."""
    workers: int
    chunk_size: int

    def __post_init__(self):
        if isinstance(self.workers, bool) or not isinstance(self.workers, int) or self.workers < 1:
            raise BellmanModelError("workers_must_be_positive_integer")
        if isinstance(self.chunk_size, bool) or not isinstance(self.chunk_size, int) or self.chunk_size < 1:
            raise BellmanModelError("chunk_size_must_be_positive_integer")


class BellmanMiningAdapter:
    """Apply a learned action to UnifiedMiningEngine without touching proof bytes."""

    def __init__(self, engine, controller: EmpiricalBellmanController,
                 action_configs: Mapping[str, MiningResourceAction]):
        self.engine = engine
        self.controller = controller
        self.action_configs = dict(action_configs)
        missing = set(a for acts in controller.actions.values() for a in acts) - set(self.action_configs)
        if missing:
            raise BellmanModelError("action_config_missing_for_empirical_action")

    def mine_bitcoin_core(self, *, state: str, **request):
        """Apply empirical resource policy to the real Bitcoin Core mining path.

        Bellman selects only worker count and chunk size. It cannot rewrite
        payout, template data, the 80-byte header, nonce values, or target.
        """
        from dataclasses import replace
        decision = self.controller.decide(state)
        config = self.action_configs[decision.action]
        request = dict(request)
        request["workers"] = config.workers
        request["chunk_size"] = config.chunk_size
        result = self.engine.mine_bitcoin_core(**request)
        if not isinstance(result, Mapping):
            raise BellmanModelError("bitcoin_core_engine_result_must_be_mapping")
        result = dict(result)
        result["bellman_control"] = {
            "policy_schema": decision.policy_schema,
            "state": decision.state, "action": decision.action,
            "value": decision.value, "q_value": decision.q_value,
            "reward_mean": decision.reward_mean,
            "dissipation_joules_mean": decision.dissipation_joules_mean,
            "sample_count": decision.sample_count,
            "model_sha256": decision.model_sha256,
            "selected_resources": asdict(config),
            "proof_header_unchanged": True,
        }
        return result

    def mine_sha256d(self, *, state: str, **request):
        from dataclasses import replace
        from src.mining.unified_engine import PROFILE_SHA256D_80
        decision = self.controller.decide(state)
        config = self.action_configs[decision.action]
        receipt = self.engine.mine(
            PROFILE_SHA256D_80, workers=config.workers,
            chunk_size=config.chunk_size, **request
        )
        metrics = dict(receipt.metrics)
        metrics["bellman_control"] = {
            "policy_schema": decision.policy_schema,
            "state": decision.state, "action": decision.action,
            "value": decision.value, "q_value": decision.q_value,
            "reward_mean": decision.reward_mean,
            "dissipation_joules_mean": decision.dissipation_joules_mean,
            "sample_count": decision.sample_count,
            "model_sha256": decision.model_sha256,
            "selected_resources": asdict(config),
            "proof_header_unchanged": True,
        }
        return replace(receipt, metrics=metrics)
