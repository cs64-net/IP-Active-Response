"""requirements.txt is a complete, hashed lock of requirements.in (Requirement 13.2)."""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _entries(name):
    """Logical lines of a requirements file, without comments or options."""
    text = (ROOT / name).read_text(encoding="utf-8").replace("\\\n", " ")
    return [line.strip() for line in text.splitlines()
            if line.strip() and not line.strip().startswith(("#", "-"))]


def _pin(entry):
    name, version = re.match(r"([A-Za-z0-9._-]+)==([^\s;]+)", entry).groups()
    return re.sub(r"[-_.]+", "-", name).lower(), version


def test_every_locked_package_has_a_version_and_hash():
    entries = _entries("requirements.txt")
    assert entries
    for entry in entries:
        _pin(entry)
        assert "--hash=sha256:" in entry, entry


def test_lock_matches_direct_pins():
    locked = dict(map(_pin, _entries("requirements.txt")))
    for name, version in map(_pin, _entries("requirements.in")):
        assert locked.get(name) == version, name
