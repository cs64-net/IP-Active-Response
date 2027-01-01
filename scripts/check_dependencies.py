#!/usr/bin/env python3
"""Release check: ask OSV (https://osv.dev) about every shipped component.

Covers the Python packages locked in requirements.txt, the pip wheel pinned in
build_offline_bundle.py and the vendored assets in static/vendor. OSV does not
list every advisory, so also read the project advisories of new or upgraded
components.

Exit code: 0 no known vulnerability, 1 at least one finding, 2 the check could
not be completed (OSV unreachable, unreadable input or unexpected answer).

Usage:
    python scripts/check_dependencies.py
"""

import json
import os
import re
import sys
import urllib.request
from typing import Dict, List, NamedTuple

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BASE_DIR)  # for running this file directly

from scripts.build_offline_bundle import PIP_URL  # noqa: E402

OSV_URL = "https://api.osv.dev/v1/querybatch"
TIMEOUT_SECONDS = 30
MAX_PAGES = 20
# Directories in static/vendor that hold no versioned code (images only)
UNVERSIONED_ASSETS = {"logos"}


class Component(NamedTuple):
    ecosystem: str
    name: str
    version: str


def python_components(path: str) -> List[Component]:
    """Packages pinned in a pip-compile lock file.

    Raises:
        ValueError: If a requirement is not an exact pin or none are found.
    """
    with open(path, encoding="utf-8") as fh:
        lines = fh.read().replace("\\\n", " ").splitlines()
    components = []
    for line in (raw.strip() for raw in lines):
        if not line or line.startswith("#"):
            continue
        match = re.match(r"([A-Za-z0-9._-]+)==([^\s;*]+)(\s|;|$)", line)
        if not match:
            raise ValueError(f"Not an exact pin in {path}: {line}")
        components.append(Component("PyPI", match.group(1), match.group(2)))
    if not components:
        raise ValueError(f"No packages found in {path}")
    return components


def pip_component(url: str = PIP_URL) -> Component:
    """The pip wheel that build_offline_bundle.py downloads and runs."""
    match = re.search(r"/pip-([^-/]+)-[^/]*\.whl$", url)
    if not match:
        raise ValueError(f"Cannot read the pip version from: {url}")
    return Component("PyPI", "pip", match.group(1))


def vendored_components(path: str) -> List[Component]:
    """npm packages vendored as ``<name>-<version>`` directories.

    Raises:
        ValueError: If an entry has no version, so it cannot be checked.
    """
    components = []
    for entry in sorted(os.listdir(path)):
        if entry in UNVERSIONED_ASSETS:
            continue
        match = re.fullmatch(r"(.+)-(\d+\.\d+\.\d+)", entry)
        if not match:
            raise ValueError(f"Vendored asset without a version in its name: {entry}")
        components.append(Component("npm", match.group(1), match.group(2)))
    return components


def shipped_components(base_dir: str = BASE_DIR) -> List[Component]:
    return (python_components(os.path.join(base_dir, "requirements.txt"))
            + [pip_component()]
            + vendored_components(os.path.join(base_dir, "static", "vendor")))


def _post(body: dict) -> dict:
    request = urllib.request.Request(
        OSV_URL, data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS) as response:
        return json.load(response)


def find_vulnerabilities(components: List[Component]) -> Dict[Component, List[str]]:
    """Return the OSV IDs of each affected component.

    Raises:
        OSError: If OSV cannot be reached or answers with an HTTP error.
        ValueError: If the answer is not a complete result for every query.
    """
    findings: Dict[Component, List[str]] = {}
    pending = [(c, {"package": {"ecosystem": c.ecosystem, "name": c.name},
                    "version": c.version}) for c in components]
    for _ in range(MAX_PAGES):
        answer = _post({"queries": [query for _, query in pending]})
        results = answer.get("results") if isinstance(answer, dict) else None
        if not isinstance(results, list) or len(results) != len(pending):
            raise ValueError("OSV did not return one result per component")
        following = []
        for (component, query), result in zip(pending, results):
            if not isinstance(result, dict):
                raise ValueError(f"Unexpected OSV result for {component.name}")
            ids = [str(v["id"]) for v in result.get("vulns", [])
                   if isinstance(v, dict) and "id" in v]
            if len(ids) != len(result.get("vulns", [])):
                raise ValueError(f"Unexpected OSV result for {component.name}")
            if ids:
                findings.setdefault(component, []).extend(ids)
            if result.get("next_page_token"):
                following.append(
                    (component, {**query, "page_token": result["next_page_token"]}))
        if not following:
            return findings
        pending = following
    raise ValueError("OSV results did not end within the page limit")


def main(base_dir: str = BASE_DIR) -> int:
    try:
        components = shipped_components(base_dir)
        findings = find_vulnerabilities(components)
    except (OSError, ValueError) as e:  # URLError and timeouts are OSError
        print(f"FAILED: dependencies could not be checked: {e}", file=sys.stderr)
        return 2
    for component, ids in findings.items():
        print(f"VULNERABLE: {component.name} {component.version} "
              f"({component.ecosystem}): {', '.join(ids)}")
    print(f"Checked {len(components)} components against OSV: "
          f"{len(findings)} with known vulnerabilities")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
