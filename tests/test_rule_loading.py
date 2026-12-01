from pathlib import Path

from gatewatch.engine import Severity
from gatewatch.rules.base import load_spec


def test_load_spec(tmp_path: Path) -> None:
    p = tmp_path / "r.yaml"
    p.write_text(
        "id: demo\nversion: 2\nattack_id: T1\nseverity: high\nparams:\n  window_seconds: 600\n"
    )
    s = load_spec(p)
    assert (s.id, s.version, s.attack_id, s.severity) == ("demo", 2, "T1", Severity.HIGH)
    assert s.params == {"window_seconds": 600}
    assert s.enabled
