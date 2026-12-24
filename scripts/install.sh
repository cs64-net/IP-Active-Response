#!/usr/bin/env bash
# Offline OpenCanary installer. Needs no network, python3 or packages.
#
# Usage: bash install.sh [--config <file-or-json>] [--yes]
#   --config  configuration to install (default: ./opencanary.conf, or keep the
#             one already in /etc/opencanaryd)
#   --yes     do not prompt
#
# Exit codes: 1 not root, 2 unsupported system, 3 damaged bundle,
#             5 Python install failed, 6 package install failed,
#             7 configuration problem, 8 service failed

set -euo pipefail

PREFIX="/opt/opencanary"
VENV="${PREFIX}/venv"
CONFIG_DEST="/etc/opencanaryd/opencanary.conf"
SERVICE_DEST="/etc/systemd/system/opencanary.service"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

info()  { echo "[INFO] $*"; }
warn()  { echo "[WARN] $*"; }
fail()  { echo "[ERROR] $2" >&2; exit "$1"; }

CONFIG_ARG=""
ASSUME_YES=false
while [[ $# -gt 0 ]]; do
    case "$1" in
        --config) [[ $# -ge 2 ]] || fail 7 "--config needs a value"; CONFIG_ARG="$2"; shift 2 ;;
        --yes|-y) ASSUME_YES=true; shift ;;
        *) fail 7 "Unknown argument: $1" ;;
    esac
done

[[ "$(id -u)" -eq 0 ]] || fail 1 "Run as root (sudo bash install.sh)."

# ── System checks ──
ARCH="$(uname -m)"
case "${ARCH}" in
    x86_64|amd64) ARCH="x86_64" ;;
    aarch64|arm64) ARCH="aarch64" ;;
    *) fail 2 "Unsupported CPU: ${ARCH}. Supported: x86_64, aarch64." ;;
esac
PY_ARCHIVE="${SCRIPT_DIR}/python/${ARCH}.tar.gz"
[[ -f "${PY_ARCHIVE}" ]] || fail 2 "This bundle has no Python for ${ARCH}. Rebuild it with that architecture."

GLIBC="$(getconf GNU_LIBC_VERSION 2>/dev/null | awk '{print $2}' || true)"
[[ -n "${GLIBC}" ]] || fail 2 "A glibc-based Linux is required (Alpine/musl is not supported)."
if [[ "$(printf '%s\n' 2.17 "${GLIBC}" | sort -V | head -n1)" != "2.17" ]]; then
    fail 2 "glibc ${GLIBC} is too old; 2.17 or newer is required."
fi
OS_NAME="$( . /etc/os-release 2>/dev/null && echo "${PRETTY_NAME:-unknown}" || echo unknown )"
info "System: ${OS_NAME}, ${ARCH}, glibc ${GLIBC}"

if command -v sha256sum >/dev/null; then
    (cd "${SCRIPT_DIR}" && sha256sum --quiet -c SHA256SUMS) \
        || fail 3 "Bundle files are damaged. Copy the bundle again."
    info "Bundle checksums verified."
fi

# ── Python and packages ──
if command -v systemctl >/dev/null && [[ -d /run/systemd/system ]]; then
    systemctl stop opencanary 2>/dev/null || true
fi
info "Installing the bundled Python into ${PREFIX}..."
rm -rf "${VENV}" "${PREFIX}/python"
mkdir -p "${PREFIX}"
tar -xzf "${PY_ARCHIVE}" -C "${PREFIX}" --no-same-owner || fail 5 "Could not unpack Python."
"${PREFIX}/python/bin/python3" -m venv "${VENV}" || fail 5 "Could not create the virtual environment."

PIP=("${VENV}/bin/python" -m pip install --quiet --disable-pip-version-check
     --no-index --find-links "${SCRIPT_DIR}/wheels")
info "Installing packages..."
"${PIP[@]}" -r "${SCRIPT_DIR}/requirements-offline.txt" || fail 6 "Package installation failed."
# --no-deps: OpenCanary pins exact versions, the bundle carries compatible newer ones
"${PIP[@]}" --no-deps "${SCRIPT_DIR}"/wheels/opencanary-*.whl || fail 6 "OpenCanary installation failed."
"${VENV}/bin/python" -c "import opencanary, twisted; print('[INFO] OpenCanary', opencanary.__version__)" \
    || fail 6 "OpenCanary cannot be imported."

# ── Configuration ──
if [[ -z "${CONFIG_ARG}" && -f "${SCRIPT_DIR}/opencanary.conf" ]]; then
    CONFIG_ARG="${SCRIPT_DIR}/opencanary.conf"
fi
mkdir -p "$(dirname "${CONFIG_DEST}")"
if [[ -z "${CONFIG_ARG}" ]]; then
    [[ -f "${CONFIG_DEST}" ]] || fail 7 "No configuration. Use --config or put opencanary.conf next to install.sh."
    info "Keeping the existing ${CONFIG_DEST}."
elif [[ -f "${CONFIG_ARG}" ]]; then
    cp "${CONFIG_ARG}" "${CONFIG_DEST}"
else
    printf '%s\n' "${CONFIG_ARG}" > "${CONFIG_DEST}"
fi
chmod 600 "${CONFIG_DEST}"   # holds the alert token

if [[ "${ASSUME_YES}" == false && -t 0 ]]; then
    cat "${CONFIG_DEST}"
    read -r -p "Press Enter to use this configuration, or type e to edit it: " choice || choice=""
    if [[ "${choice}" == [eE] ]]; then
        "${EDITOR:-$(command -v nano || command -v vi)}" "${CONFIG_DEST}"
    fi
fi
"${VENV}/bin/python" -m json.tool "${CONFIG_DEST}" >/dev/null || fail 7 "${CONFIG_DEST} is not valid JSON."

# ── Warnings about things only the host can provide ──
"${VENV}/bin/python" - "${CONFIG_DEST}" <<'PY'
import json, shutil, socket, sys

config = json.load(open(sys.argv[1]))
tcp = ("ssh", "ftp", "http", "https", "telnet", "mysql", "mssql", "vnc", "rdp",
       "redis", "git", "httpproxy", "mongodb")
for name in tcp:
    if not config.get(f"{name}.enabled"):
        continue
    port = config.get(f"{name}.port")
    if not port:
        continue
    with socket.socket() as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind(("0.0.0.0", int(port)))
        except OSError:
            print(f"[WARN] Port {port} is already in use, so the {name} honeypot will not start. "
                  f"Move the real service or change {name}.port.")
if config.get("smb.enabled") and not shutil.which("smbd"):
    print("[WARN] SMB is enabled but Samba is not installed. The bundle cannot supply it; "
          "install Samba from your distro media and see the OpenCanary SMB guide.")
path = "/usr/sbin:/sbin:/usr/bin:/bin"
if config.get("portscan.enabled") and not shutil.which("iptables-legacy", path=path):
    print("[WARN] Port scan detection needs iptables-legacy, which is not installed.")
PY

if command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q "Status: active"; then
    warn "ufw is active. Allow the honeypot ports, e.g.: ufw allow 80/tcp"
elif command -v firewall-cmd >/dev/null && firewall-cmd --state >/dev/null 2>&1; then
    warn "firewalld is active. Allow the honeypot ports, e.g.: firewall-cmd --permanent --add-port=80/tcp && firewall-cmd --reload"
fi

# ── Service ──
if ! command -v systemctl >/dev/null || [[ ! -d /run/systemd/system ]]; then
    warn "systemd is not running. Start OpenCanary yourself with:"
    echo "  cd / && ${VENV}/bin/python ${VENV}/bin/twistd --nodaemon --pidfile= --python ${VENV}/bin/opencanary.tac"
    info "Installation complete."
    exit 0
fi

cp "${SCRIPT_DIR}/opencanary.service" "${SERVICE_DEST}"
chmod 644 "${SERVICE_DEST}"
systemctl daemon-reload || fail 8 "systemctl daemon-reload failed."
systemctl enable opencanary >/dev/null 2>&1 || fail 8 "Could not enable the service."
systemctl restart opencanary || fail 8 "Could not start the service."
sleep 3
if ! systemctl is-active --quiet opencanary; then
    journalctl -u opencanary -n 30 --no-pager || true
    fail 8 "The service stopped after starting. See the log above."
fi
info "OpenCanary is running and starts at boot. Logs: journalctl -u opencanary"
info "Installation complete."
