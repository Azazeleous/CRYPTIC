"""CRYPTIC mining primitives and GAIA/NEXUS local trophy solver."""

from .sha256d import Candidate, ScanResult, double_sha256, scan_nonce_range, verify_candidate
from .gaia_fabric import (
    build_lane_plan,
    compute_difficulty_stratified_guarantees,
    discrete_divergence,
    hodge_star_sign,
    schlafli_cycle,
    verify_arithmetic_fabric,
    v5_node_id,
    v5_neighbors,
    v5_lattice_summary,
    verify_lane_plan,
)
from .trophy_solver import mine_trophy_ladder, target_for_difficulty
from .universal import (
    DOMAINS as UNIVERSAL_MINING_DOMAINS,
    DiscoveryBatch,
    DiscoveryRecord,
    MiningSource,
    UniversalMiningEngine,
    UniversalMiningError,
    correlate_records,
)
from .unified_engine import (
    MiningEngineError, MiningReceipt, UnifiedMiningEngine,
    PROFILE_SHA256D_80, PROFILE_FOUR_LANE_SHA256, PROFILE_HCCGN_WORK,
)
from .symplectic import (
    SCHEDULE_SEQUENTIAL,
    SCHEDULE_SYMPLECTIC,
    DiscretePhasePoint,
    DiscreteSymplecticMap,
    PhaseState,
    SeparableHamiltonian,
    integrate_trajectory,
    iter_symplectic_ordinals,
    leapfrog_step,
    phase_space_parameters,
    verify_symplectic_schedule,
)

__all__ = [
    "Candidate",
    "ScanResult",
    "double_sha256",
    "scan_nonce_range",
    "verify_candidate",
    "build_lane_plan",
    "compute_difficulty_stratified_guarantees",
    "discrete_divergence",
    "hodge_star_sign",
    "schlafli_cycle",
    "verify_arithmetic_fabric",
    "v5_node_id",
    "v5_neighbors",
    "v5_lattice_summary",
    "verify_lane_plan",
    "mine_trophy_ladder",
    "target_for_difficulty",
    "MiningEngineError",
    "MiningReceipt",
    "UnifiedMiningEngine",
    "PROFILE_SHA256D_80",
    "PROFILE_FOUR_LANE_SHA256",
    "PROFILE_HCCGN_WORK",
    "UNIVERSAL_MINING_DOMAINS",
    "DiscoveryBatch",
    "DiscoveryRecord",
    "MiningSource",
    "UniversalMiningEngine",
    "UniversalMiningError",
    "correlate_records",
    "SCHEDULE_SEQUENTIAL",
    "SCHEDULE_SYMPLECTIC",
    "DiscretePhasePoint",
    "DiscreteSymplecticMap",
    "PhaseState",
    "SeparableHamiltonian",
    "integrate_trajectory",
    "iter_symplectic_ordinals",
    "leapfrog_step",
    "phase_space_parameters",
    "verify_symplectic_schedule",
]

from .carrytrace import (
    MASK32 as CARRYTRACE_MASK32,
    MOD32 as CARRYTRACE_MOD32,
    inverse32 as carrytrace_inverse32,
    synthesize_affine_xor_inverse,
    verify_inverse as verify_carrytrace_inverse,
    admit_inverse as admit_carrytrace_inverse,
    admit_affine_xor,
)

__all__ += [
    "CARRYTRACE_MASK32", "CARRYTRACE_MOD32", "carrytrace_inverse32",
    "synthesize_affine_xor_inverse", "verify_carrytrace_inverse",
    "admit_carrytrace_inverse", "admit_affine_xor",
]

from .viabtc_stratum import (
    StratumError,
    StratumJob,
    ViaBTCStratumClient,
    build_coinbase as build_viabtc_coinbase,
    build_header as build_viabtc_header,
    share_target as viabtc_share_target,
)

__all__ += [
    "StratumError", "StratumJob", "ViaBTCStratumClient",
    "build_viabtc_coinbase", "build_viabtc_header", "viabtc_share_target",
]
