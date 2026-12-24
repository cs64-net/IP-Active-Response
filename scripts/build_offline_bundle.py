#!/usr/bin/env python3
"""Build the OpenCanary offline installation bundle.

This script packages the OpenCanary source tree, pre-downloaded Python wheel
dependencies, the install shell script, and the systemd service unit into a
single gzip-compressed tar archive suitable for air-gapped deployment.

Usage:
    python scripts/build_offline_bundle.py [--source-dir DIR] [--output PATH]
                                           [--python-version VER] [--platform PLAT]
"""

from typing import List, Optional

import argparse
import glob
import logging
import os
import shutil
import subprocess
import tarfile
import tempfile

logger = logging.getLogger(__name__)

# Build backend requirement of OpenCanary's pyproject.toml. pip needs this
# wheel available offline to build the source tree (see install.sh).
BUILD_BACKEND_PACKAGES = ["setuptools>=83"]

# Dependencies that only apply to older target interpreters. ``pip download``
# evaluates environment markers against the build machine, not against
# --python-version, so these must be fetched explicitly.
CONDITIONAL_PACKAGES = [
    "async-timeout>=4.0.3",  # redis, Python < 3.11.3
    "tomli",                 # incremental (via Twisted), Python < 3.11
]

# Name of the generated package list shipped inside the bundle. install.sh
# installs from this file so the list is never duplicated by hand.
PACKAGE_LIST_NAME = "requirements-offline.txt"

# Pure-Python packages that only publish source distributions. They are
# downloaded without platform restrictions and pre-built into wheels.
# Every other dependency is fetched as a wheel per target Python version, so
# keep this set minimal: this pass picks versions for the build machine only.
PURE_PYTHON_PACKAGES = {
    "ntlmlib",
}


def read_dependencies(source_dir: str) -> List[str]:
    """Return OpenCanary's runtime dependency names from pyproject.toml.

    Version pins are dropped on purpose: OpenCanary pins exact versions that
    can lack wheels for the target Python versions, so the newest compatible
    release is bundled instead (install.sh uses --no-deps for OpenCanary).
    Lower bounds (``>=``) are kept so security floors are honoured.
    The ``setuptools`` entry is replaced by BUILD_BACKEND_PACKAGES.
    """
    import re
    import tomllib

    pyproject = os.path.join(source_dir, "pyproject.toml")
    with open(pyproject, "rb") as fh:
        data = tomllib.load(fh)

    packages: List[str] = []
    for dep in data.get("project", {}).get("dependencies", []):
        match = re.match(r"^\s*([A-Za-z0-9_.\-]+)\s*(.*)$", dep)
        if not match:
            continue
        name, spec = match.group(1), match.group(2).strip()
        if name.lower() == "setuptools":
            continue
        packages.append(f"{name}{spec}" if spec.startswith(">") else name)

    return packages + BUILD_BACKEND_PACKAGES


def _split_packages(packages: List[str]):
    """Split package specs into (binary, pure-python) lists."""
    import re

    def base(spec: str) -> str:
        return re.split(r"[<>=!~ ]", spec, maxsplit=1)[0].lower().replace("_", "-")

    pure = {p.lower() for p in PURE_PYTHON_PACKAGES}
    binary_pkgs = [p for p in packages if base(p) not in pure]
    source_pkgs = [p for p in packages if base(p) in pure]
    return binary_pkgs, source_pkgs


# System .deb packages needed on the target that may not be present on a
# default Ubuntu/Debian minimal install.  We download these during bundle
# build so the installer can dpkg -i them on air-gapped hosts.
# We include version-specific python3.X-venv packages for common versions.
REQUIRED_DEB_PACKAGES = [
    "python3-venv",
    "python3.10-venv",
    "python3.11-venv",
    "python3.12-venv",
]

# URL for get-pip.py — used as a fallback to bootstrap pip without
# requiring python3-venv on the target system.
GET_PIP_URL = "https://bootstrap.pypa.io/get-pip.py"


def _normalize_line_endings(paths: List[str]) -> None:
    """Rewrite CRLF line endings to LF in each existing file in *paths*."""
    for path in paths:
        if not os.path.isfile(path):
            continue
        with open(path, "rb") as fh:
            data = fh.read()
        if b"\r\n" in data:
            with open(path, "wb") as fh:
                fh.write(data.replace(b"\r\n", b"\n"))


def _download_debs(dest_dir: str) -> None:
    """Download .deb packages into *dest_dir*.

    Uses ``apt-get download`` which is available in the Debian-based Docker
    build image.  Downloads each package individually so that missing packages
    (e.g. python3.10-venv on a Bookworm host) don't block the others.
    """
    os.makedirs(dest_dir, exist_ok=True)

    apt = ["apt-get"]
    apt_tmp = None
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        apt_tmp = tempfile.mkdtemp(prefix="apt_state_")
        for sub_dir in ("lists/partial", "cache/archives/partial"):
            os.makedirs(os.path.join(apt_tmp, sub_dir))
        apt += ["-o", f"Dir::State::Lists={apt_tmp}/lists",
                "-o", f"Dir::Cache={apt_tmp}/cache"]

    # Make sure the apt cache is up-to-date
    subprocess.run([*apt, "update", "-qq"], check=False,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    downloaded = 0
    for pkg in REQUIRED_DEB_PACKAGES:
        result = subprocess.run(
            [*apt, "download", pkg], cwd=dest_dir,
            check=False, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        if result.returncode == 0:
            downloaded += 1
            logger.info("Downloaded deb: %s", pkg)
        else:
            logger.info("Skipped deb (not available in this repo): %s", pkg)

    if apt_tmp:
        shutil.rmtree(apt_tmp, ignore_errors=True)

    deb_files = glob.glob(os.path.join(dest_dir, "*.deb"))
    logger.info("Downloaded %d .deb files into bundle", len(deb_files))


def _download_get_pip(dest_dir: str) -> None:
    """Download get-pip.py into *dest_dir* for bootstrapping pip without venv."""
    os.makedirs(dest_dir, exist_ok=True)
    dest = os.path.join(dest_dir, "get-pip.py")

    # Method 1: Use Python's urllib (always available in the Docker image)
    try:
        import urllib.request
        logger.info("Downloading get-pip.py via urllib...")
        urllib.request.urlretrieve(GET_PIP_URL, dest)
        if os.path.isfile(dest) and os.path.getsize(dest) > 1000:
            logger.info("Downloaded get-pip.py (%d bytes)", os.path.getsize(dest))
            return
    except Exception as exc:
        logger.warning("urllib download failed: %s", exc)

    # Method 2: Try curl/wget as fallback
    for cmd in [["curl", "-sfL", "-o", dest, GET_PIP_URL],
                ["wget", "-q", "-O", dest, GET_PIP_URL]]:
        try:
            subprocess.run(cmd, check=True, stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE)
            logger.info("Downloaded get-pip.py")
            return
        except (subprocess.CalledProcessError, FileNotFoundError):
            continue
    logger.warning("Could not download get-pip.py — venv fallback won't work")


def build_offline_bundle(
    source_dir: str = "opencanary/opencanary-master",
    output_path: str = "offline_bundle/opencanary-offline.tar.gz",
    python_versions: Optional[List[str]] = None,
    platform: str = "manylinux2014_x86_64",
) -> str:
    """Build the offline installation bundle.

    Steps:
        1. Create temp staging directory
        2. Copy OpenCanary source tree into staging/opencanary-src/
        3. Run ``pip download`` to fetch wheels into staging/wheels/
        4. Copy install.sh into staging root
        5. Copy opencanary.service into staging root
        6. Create .tar.gz archive from staging directory
        7. Write archive to output_path

    Args:
        source_dir: Path to the OpenCanary source tree.
        output_path: Destination path for the .tar.gz archive.
        python_versions: Target Python versions for wheel compatibility.
            Downloads wheels for each version so the bundle works on any.
            Defaults to ["3.10", "3.11", "3.12"].
        platform: Target platform tag for pip download.

    Returns:
        Absolute path to the created archive.

    Raises:
        FileNotFoundError: If source_dir or setup.py not found.
        subprocess.CalledProcessError: If pip download fails.
    """
    if python_versions is None:
        python_versions = ["3.10", "3.11", "3.12"]
    # Validate source directory exists
    if not os.path.isdir(source_dir):
        raise FileNotFoundError(f"OpenCanary source directory not found: {source_dir}")

    pyproject = os.path.join(source_dir, "pyproject.toml")
    if not os.path.isfile(pyproject):
        raise FileNotFoundError(f"pyproject.toml not found in source directory: {pyproject}")

    required_packages = read_dependencies(source_dir)
    binary_packages, source_packages = _split_packages(required_packages)

    # Resolve paths for helper files relative to this script
    scripts_dir = os.path.dirname(os.path.abspath(__file__))
    install_sh = os.path.join(scripts_dir, "install.sh")
    service_file = os.path.join(scripts_dir, "opencanary.service")

    staging_dir = tempfile.mkdtemp(prefix="opencanary_bundle_")
    try:
        # 1. Copy OpenCanary source tree into staging/opencanary-src/
        src_dest = os.path.join(staging_dir, "opencanary-src")
        shutil.copytree(source_dir, src_dest)

        # 2. Run pip download to fetch wheels into staging/wheels/
        #    Two passes: binary-only for C-extension packages, then allow source
        #    for pure-Python packages that don't publish wheels.
        wheels_dir = os.path.join(staging_dir, "wheels")
        os.makedirs(wheels_dir, exist_ok=True)

        if binary_packages:
            for pyver in python_versions:
                pip_bin_cmd = [
                    "pip",
                    "download",
                    "--dest", wheels_dir,
                    "--platform", platform,
                    "--python-version", pyver,
                    "--only-binary=:all:",
                ] + binary_packages
                subprocess.run(pip_bin_cmd, check=True)

        if source_packages:
            # Download pure-Python packages WITH their dependencies.
            # We don't restrict platform/python-version here because these
            # are pure-Python and work on any platform.
            pip_src_cmd = [
                "pip",
                "download",
                "--dest", wheels_dir,
            ] + source_packages
            subprocess.run(pip_src_cmd, check=True)

            # Pre-build any .tar.gz source distributions into wheels so the
            # air-gapped installer doesn't need build tools.
            import glob as _glob
            for sdist in _glob.glob(os.path.join(wheels_dir, "*.tar.gz")):
                try:
                    subprocess.run(
                        ["pip", "wheel", "--no-deps", "--wheel-dir", wheels_dir, sdist],
                        check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                    )
                    os.remove(sdist)  # Remove the .tar.gz, keep only the .whl
                except subprocess.CalledProcessError:
                    pass  # Keep the .tar.gz as fallback

        subprocess.run(
            ["pip", "download", "--dest", wheels_dir, "--no-deps",
             # Pure-Python wheels only, so they install on any target version.
             "--platform", "any", "--only-binary=:all:",
             *CONDITIONAL_PACKAGES],
            check=True,
        )

        # Also download pip and setuptools wheels so the manual venv
        # bootstrap (get-pip.py --no-index --find-links) can find them.
        pip_bootstrap_cmd = [
            "pip", "download", "--dest", wheels_dir, "--no-deps",
            "pip", *BUILD_BACKEND_PACKAGES, "wheel",
        ]
        try:
            subprocess.run(pip_bootstrap_cmd, check=True,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        except subprocess.CalledProcessError:
            logger.warning("Could not download pip/setuptools wheels — "
                           "get-pip.py will use its embedded copy")

        # 2b. Download .deb packages for offline system dependency install
        debs_dir = os.path.join(staging_dir, "debs")
        try:
            _download_debs(debs_dir)
        except Exception as exc:
            # Non-fatal — the installer will ask the user to install manually
            logger.warning("Failed to download .deb packages: %s", exc)

        # 2c. Download get-pip.py for bootstrapping pip without python3-venv
        try:
            _download_get_pip(staging_dir)
        except Exception as exc:
            logger.warning("Failed to download get-pip.py: %s", exc)

        # 2d. Write the package list that install.sh installs from
        with open(os.path.join(staging_dir, PACKAGE_LIST_NAME), "w", encoding="utf-8") as fh:
            fh.write("\n".join(required_packages) + "\n")

        # 3. Copy install.sh into staging root
        if os.path.isfile(install_sh):
            shutil.copy2(install_sh, os.path.join(staging_dir, "install.sh"))

        # 4. Copy opencanary.service into staging root
        if os.path.isfile(service_file):
            shutil.copy2(service_file, os.path.join(staging_dir, "opencanary.service"))

        # Git on Windows checks files out with CRLF, which breaks bash and
        # shebang lines on the Linux target.
        _normalize_line_endings([
            os.path.join(staging_dir, "install.sh"),
            os.path.join(staging_dir, "opencanary.service"),
            *glob.glob(os.path.join(src_dest, "bin", "*")),
        ])

        # 5. Create .tar.gz archive
        output_path_abs = os.path.abspath(output_path)
        output_dir = os.path.dirname(output_path_abs)
        os.makedirs(output_dir, exist_ok=True)

        with tarfile.open(output_path_abs, "w:gz") as tar:
            for entry in os.listdir(staging_dir):
                entry_path = os.path.join(staging_dir, entry)
                tar.add(entry_path, arcname=entry)

        return output_path_abs

    finally:
        shutil.rmtree(staging_dir, ignore_errors=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Build the OpenCanary offline installation bundle."
    )
    parser.add_argument(
        "--source-dir",
        default="opencanary/opencanary-master",
        help="Path to the OpenCanary source tree (default: opencanary/opencanary-master)",
    )
    parser.add_argument(
        "--output",
        default="offline_bundle/opencanary-offline.tar.gz",
        help="Output path for the bundle archive (default: offline_bundle/opencanary-offline.tar.gz)",
    )
    parser.add_argument(
        "--python-version",
        default="3.10,3.11,3.12",
        help="Comma-separated target Python versions for wheel compatibility (default: 3.10,3.11,3.12)",
    )
    parser.add_argument(
        "--platform",
        default="manylinux2014_x86_64",
        help="Target platform tag for pip download (default: manylinux2014_x86_64)",
    )
    args = parser.parse_args()

    try:
        result = build_offline_bundle(
            source_dir=args.source_dir,
            output_path=args.output,
            python_versions=[v.strip() for v in args.python_version.split(",")],
            platform=args.platform,
        )
        print(f"Bundle built successfully: {result}")
    except FileNotFoundError as e:
        print(f"Error: {e}")
        exit(1)
    except subprocess.CalledProcessError as e:
        print(f"Error: pip download failed with exit code {e.returncode}")
        if e.stderr:
            print(e.stderr)
        exit(1)
