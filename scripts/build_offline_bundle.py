#!/usr/bin/env python3
"""Build a self-contained OpenCanary installation bundle.

The bundle carries its own Python interpreter and every Python package, so the
target needs no python3, pip, compiler or package repository. It works on any
glibc 2.17+ Linux on x86_64 or aarch64. The build machine needs no installed pip
either: a pinned pip wheel is downloaded, run once and discarded.

This script needs internet access and Python 3.11+. The target does not.

Usage:
    python scripts/build_offline_bundle.py [--output PATH] [--arch x86_64,aarch64]
"""

import argparse
import glob
import hashlib
import logging
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import urllib.request
from typing import List, Optional

logger = logging.getLogger(__name__)

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_SOURCE = os.path.join(BASE_DIR, "opencanary", "opencanary-master")

# Portable CPython from https://github.com/astral-sh/python-build-standalone
# To update: change the release, version and both SHA-256 digests together.
PYTHON_VERSION = "3.12"
PYTHON_FULL = "3.12.16"
PYTHON_RELEASE = "20261215"
PYTHON_SHA256 = {
    "x86_64": "482ab7e324d42b0701f9ae88a8a86e9591b84a9a89d69e91d760796474609aad",
    "aarch64": "377068f63325422b75679c9c1b3f9a73d5630ea545b289cfe4bc6b969dfd1c20",
}
ARCHES = tuple(PYTHON_SHA256)

# The container image ships without pip, so each build runs this wheel directly.
# To update: change the URL and SHA-256 digest together.
PIP_URL = ("https://files.pythonhosted.org/packages/81/58/"
           "267b69da183283de67d6f1567dca30b7725f556a5a96451a096e426097e4/"
           "pip-26.3.1-py3-none-any.whl")
PIP_SHA256 = "5a08f47025d7d2502ca1434017098ba9ad26ab253cbfde8065aa4accc0d22afb"

# Needed by the SNMP and LLMNR modules; optional in OpenCanary's own metadata.
EXTRA_PACKAGES = ["scapy"]

# Published only as source. They are pure Python, so one wheel fits every target.
SOURCE_ONLY = ["ntlmlib==0.72", "ordereddict"]

PACKAGE_LIST_NAME = "requirements-offline.txt"


def default_output() -> str:
    """Bundle location: next to the database, so it survives container rebuilds."""
    db = os.environ.get("DATABASE_PATH") or os.path.join(BASE_DIR, "soc_ip_blocker.db")
    return os.environ.get("OFFLINE_BUNDLE_PATH") or os.path.join(
        os.path.dirname(os.path.abspath(db)), "offline_bundle", "opencanary-offline.tar.gz")


def read_dependencies(source_dir: str) -> List[str]:
    """Return OpenCanary's runtime dependencies from pyproject.toml.

    Exact pins are dropped (the newest compatible release is bundled and
    OpenCanary is installed with --no-deps). ``>=`` floors are kept.
    """
    with open(os.path.join(source_dir, "pyproject.toml"), "rb") as fh:
        data = tomllib.load(fh)
    packages = []
    for dep in data["project"]["dependencies"]:
        name, spec = re.match(r"^\s*([A-Za-z0-9_.\-]+)\s*(.*)$", dep).groups()
        if name.lower() == "setuptools":
            packages.append(name)
        else:
            packages.append(f"{name}{spec.strip()}" if spec.strip().startswith(">") else name)
    return packages + EXTRA_PACKAGES


def _download_pip(dest_dir: str) -> str:
    """Return a path that runs the pinned pip straight from its wheel."""
    wheel = os.path.join(dest_dir, PIP_URL.rsplit("/", 1)[1])
    urllib.request.urlretrieve(PIP_URL, wheel)
    if _sha256(wheel) != PIP_SHA256:
        raise OSError("Checksum mismatch for pip; refusing to run it")
    return os.path.join(wheel, "pip")


def _pip(pip: str, *args: str) -> None:
    subprocess.run([sys.executable, pip, *args], check=True,
                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)


def _download_python(arch: str, dest_dir: str) -> None:
    name = (f"cpython-{PYTHON_FULL}+{PYTHON_RELEASE}-{arch}-unknown-linux-gnu-"
            "install_only_stripped.tar.gz")
    url = ("https://github.com/astral-sh/python-build-standalone/releases/download/"
           f"{PYTHON_RELEASE}/{name.replace('+', '%2B')}")
    dest = os.path.join(dest_dir, f"{arch}.tar.gz")
    logger.info("Downloading Python %s for %s", PYTHON_FULL, arch)
    urllib.request.urlretrieve(url, dest)
    if _sha256(dest) != PYTHON_SHA256[arch]:
        raise OSError(f"Checksum mismatch for {name}; refusing to bundle it")


def _sha256(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def _normalize_line_endings(paths: List[str]) -> None:
    """Git on Windows checks files out with CRLF, which breaks bash and shebangs."""
    for path in paths:
        if os.path.isfile(path):
            with open(path, "rb") as fh:
                data = fh.read()
            if b"\r\n" in data:
                with open(path, "wb") as fh:
                    fh.write(data.replace(b"\r\n", b"\n"))


def build_offline_bundle(
    source_dir: str = DEFAULT_SOURCE,
    output_path: Optional[str] = None,
    arches: Optional[List[str]] = None,
) -> str:
    """Build the bundle and return its absolute path.

    Raises:
        FileNotFoundError: If the OpenCanary source tree is missing.
        ValueError: If an unknown architecture is requested.
        subprocess.CalledProcessError: If pip fails.
        OSError: If a download fails or a checksum does not match.
    """
    output_path = os.path.abspath(output_path or default_output())
    arches = list(arches or ARCHES)
    unknown = set(arches) - set(ARCHES)
    if unknown:
        raise ValueError(f"Unsupported architecture: {', '.join(sorted(unknown))}")
    if not os.path.isfile(os.path.join(source_dir, "pyproject.toml")):
        raise FileNotFoundError(f"pyproject.toml not found in: {source_dir}")

    packages = read_dependencies(source_dir)
    scripts_dir = os.path.join(BASE_DIR, "scripts")

    with tempfile.TemporaryDirectory(prefix="opencanary_bundle_") as work:
        staging = os.path.join(work, "bundle")
        wheels = os.path.join(staging, "wheels")
        pythons = os.path.join(staging, "python")
        os.makedirs(wheels)
        os.makedirs(pythons)
        pip = _download_pip(work)

        # Source-only packages and OpenCanary itself become wheels here, so the
        # target never has to build anything.
        _pip(pip, "wheel", "--no-deps", "--wheel-dir", wheels, *SOURCE_ONLY)
        source = os.path.join(work, "opencanary-src")
        shutil.copytree(source_dir, source, ignore=shutil.ignore_patterns(".git", "test"))
        _normalize_line_endings(glob.glob(os.path.join(source, "bin", "*")))
        _pip(pip, "wheel", "--no-deps", "--wheel-dir", wheels, source)

        for arch in arches:
            _download_python(arch, pythons)
            _pip(pip, "download", "--dest", wheels, "--find-links", wheels,
                 "--only-binary=:all:", "--implementation", "cp",
                 "--python-version", PYTHON_VERSION,
                 "--platform", f"manylinux2014_{arch}",
                 "--platform", f"manylinux_2_17_{arch}",
                 *packages)

        with open(os.path.join(staging, PACKAGE_LIST_NAME), "w", newline="\n") as fh:
            fh.write("\n".join(packages) + "\n")
        for name in ("install.sh", "opencanary.service"):
            shutil.copy2(os.path.join(scripts_dir, name), staging)
        _normalize_line_endings([os.path.join(staging, n)
                                 for n in ("install.sh", "opencanary.service")])

        # Lets the installer detect a file damaged in transfer
        files = sorted(os.path.relpath(os.path.join(root, f), staging).replace(os.sep, "/")
                       for root, _, names in os.walk(staging) for f in names)
        with open(os.path.join(staging, "SHA256SUMS"), "w", newline="\n") as fh:
            for rel in files:
                fh.write(f"{_sha256(os.path.join(staging, rel))}  {rel}\n")

        os.makedirs(os.path.dirname(output_path), exist_ok=True)
        partial = output_path + ".partial"
        with tarfile.open(partial, "w:gz", compresslevel=6) as tar:
            for entry in sorted(os.listdir(staging)):
                tar.add(os.path.join(staging, entry), arcname=entry)
        os.replace(partial, output_path)  # never serve a half-written bundle

    return output_path


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    parser = argparse.ArgumentParser(description="Build the OpenCanary offline bundle.")
    parser.add_argument("--source-dir", default=DEFAULT_SOURCE)
    parser.add_argument("--output", default=None, help=f"default: {default_output()}")
    parser.add_argument("--arch", default=",".join(ARCHES), help="comma-separated")
    args = parser.parse_args()
    try:
        print("Bundle built successfully:", build_offline_bundle(
            args.source_dir, args.output, [a.strip() for a in args.arch.split(",")]))
    except subprocess.CalledProcessError as e:
        print(f"Error: pip failed with exit code {e.returncode}\n{e.stderr}")
        sys.exit(1)
    except (OSError, ValueError) as e:
        print(f"Error: {e}")
        sys.exit(1)
