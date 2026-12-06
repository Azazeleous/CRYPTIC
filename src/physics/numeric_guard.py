"""Finite-state guards and cycle-boundary diagnostics for physics solvers."""
from __future__ import annotations
from collections import deque
from dataclasses import dataclass, asdict
import math
from statistics import median
from typing import Mapping

class NumericStateError(ValueError):
    """A solver state contains a non-finite or invalid numeric value."""

def nonfinite_fields(values: Mapping[str, object]) -> tuple[str, ...]:
    if not isinstance(values, Mapping) or not values: raise NumericStateError("numeric_state_mapping_required")
    invalid=[]
    for name,value in values.items():
        if not isinstance(name,str) or not name: raise NumericStateError("numeric_state_field_name_invalid")
        if isinstance(value,bool) or not isinstance(value,(int,float)) or not math.isfinite(float(value)): invalid.append(name)
    return tuple(sorted(invalid))

def require_finite_state(values: Mapping[str, object]) -> dict[str,float]:
    invalid=nonfinite_fields(values)
    if invalid: raise NumericStateError("non_finite_solver_state:"+",".join(invalid))
    return {name:float(value) for name,value in values.items()}

@dataclass(frozen=True)
class NumericCycleReceipt:
    computation:int
    reset_count:int
    reset_delta:int
    expected_reset_boundary:bool
    unexpected_reset:bool
    nonfinite_fields:tuple[str,...]
    reynolds_jump_ratio:float|None
    reynolds_spike:bool
    health:str
    recommended_action:str
    def to_dict(self):
        value=asdict(self); value["nonfinite_fields"]=list(self.nonfinite_fields); return value

class NumericCycleMonitor:
    """Observe reset cadence and finite-state health; never silently repair state."""
    def __init__(self,*,cycle_length:int=400,reset_phase:int=1,reynolds_key:str="Re",reynolds_spike_ratio:float=10.0,baseline_window:int=32):
        if isinstance(cycle_length,bool) or not isinstance(cycle_length,int) or cycle_length<1: raise ValueError("cycle_length_invalid")
        if isinstance(reset_phase,bool) or not isinstance(reset_phase,int) or not 0<=reset_phase<cycle_length: raise ValueError("reset_phase_invalid")
        if isinstance(reynolds_spike_ratio,bool) or not isinstance(reynolds_spike_ratio,(int,float)) or not math.isfinite(reynolds_spike_ratio) or reynolds_spike_ratio<=1: raise ValueError("reynolds_spike_ratio_invalid")
        if isinstance(baseline_window,bool) or not isinstance(baseline_window,int) or baseline_window<1: raise ValueError("baseline_window_invalid")
        if not isinstance(reynolds_key,str) or not reynolds_key: raise ValueError("reynolds_key_invalid")
        self.cycle_length,self.reset_phase,self.reynolds_key=cycle_length,reset_phase,reynolds_key
        self.reynolds_spike_ratio=float(reynolds_spike_ratio)
        self.history:deque[float]=deque(maxlen=baseline_window)
        self.last_computation=None; self.last_reset_count=None

    def observe(self,computation:int,reset_count:int,values:Mapping[str,object])->NumericCycleReceipt:
        for name,value in (("computation",computation),("reset_count",reset_count)):
            if isinstance(value,bool) or not isinstance(value,int) or value<0: raise NumericStateError(f"{name}_must_be_nonnegative_integer")
        if self.last_computation is not None and computation<=self.last_computation: raise NumericStateError("computation_counter_not_strictly_increasing")
        if self.last_reset_count is not None and reset_count<self.last_reset_count: raise NumericStateError("reset_counter_decreased")
        invalid=nonfinite_fields(values)
        delta=0 if self.last_reset_count is None else reset_count-self.last_reset_count
        expected=computation>=self.reset_phase and (computation-self.reset_phase)%self.cycle_length==0
        unexpected=delta>0 and (not expected or delta!=1)
        ratio=None; spike=False; raw=values.get(self.reynolds_key)
        if not isinstance(raw,bool) and isinstance(raw,(int,float)) and math.isfinite(float(raw)):
            current=abs(float(raw))
            if self.history:
                ratio=current/max(abs(median(self.history)),1e-12)
                spike=ratio>=self.reynolds_spike_ratio
            if current>0: self.history.append(current)
        if invalid: health,action="RED","QUARANTINE_CYCLE_DO_NOT_COMMIT_STATE"
        elif unexpected: health,action="RED","HALT_AND_INSPECT_RESET_SEQUENCE"
        elif spike: health,action="YELLOW","PAUSE_AND_INSPECT_REYNOLDS_TRANSIENT"
        else: health,action="GREEN","CONTINUE_WITH_NEXT_GUARDED_STEP"
        self.last_computation,self.last_reset_count=computation,reset_count
        return NumericCycleReceipt(computation,reset_count,delta,expected,unexpected,invalid,ratio,spike,health,action)
