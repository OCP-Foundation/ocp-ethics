"""The README Quick Start must run and print what the README says it prints."""
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent


def _readme_blocks():
    text = (ROOT / "README.md").read_text(encoding="utf-8")
    py = re.search(r"```python\n(.*?)```", text, re.S).group(1)
    expected = re.search(r"Expected output:\n\n```\n(.*?)```", text, re.S).group(1)
    return py, expected


def test_readme_quickstart_runs_and_matches_documented_output(tmp_path):
    code, expected = _readme_blocks()
    script = tmp_path / "quickstart.py"
    script.write_text(code, encoding="utf-8")
    env = {"PYTHONPATH": str(ROOT / "sdk" / "python")}
    import os
    env = {**os.environ, **env}
    out = subprocess.run([sys.executable, str(script)], capture_output=True, text=True,
                         env=env, timeout=60, cwd=str(tmp_path))
    assert out.returncode == 0, out.stderr
    assert out.stdout.strip() == expected.strip()
