import math
import pytest
from src.physics.rotational_dynamics import (
    critical_damping_coefficient, damping_ratio, damping_regime,
    undamped_natural_frequency, damped_natural_frequency,
)

def test_critical_point():
    ccrit = critical_damping_coefficient(12.0, 3.0)
    assert ccrit == pytest.approx(12.0)
    assert damping_ratio(ccrit, 12.0, 3.0) == pytest.approx(1.0)
    assert damping_regime(ccrit, 12.0, 3.0) == "critically_damped"

def test_all_regimes():
    assert damping_regime(6.0, 12.0, 3.0) == "underdamped"
    assert damping_regime(24.0, 12.0, 3.0) == "overdamped"

def test_frequencies():
    assert undamped_natural_frequency(12.0, 3.0) == pytest.approx(2.0)
    assert damped_natural_frequency(6.0, 12.0, 3.0) == pytest.approx(math.sqrt(3.0))

@pytest.mark.parametrize("args", [
    (0, 1, 1), (-1, 1, 1), (1, 0, 1), (1, 1, 0),
    (float("nan"), 1, 1), (1, float("inf"), 1),
])
def test_invalid_inputs(args):
    with pytest.raises(ValueError):
        damping_ratio(*args)

def test_no_oscillatory_frequency_at_or_above_critical():
    with pytest.raises(ValueError):
        damped_natural_frequency(2.0, 1.0, 1.0)
