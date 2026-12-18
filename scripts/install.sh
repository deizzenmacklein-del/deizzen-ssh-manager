#!/usr/bin/env bash
# DEIZZEN ORBIT installer for Ubuntu 22.04 LTS and 24.04 LTS.
#
# This wrapper only performs the steps that need the distribution package
# manager. Host checks, directory creation, configuration, the virtual
# environment, database migration and verification live in
# `python3 -m deizzen.installer`, so they are covered by the test suite.
#
# It never installs Xray, Nginx, a tunnel relay or any other protocol service,
# never overwrites an existing configuration, and never deletes the database.
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
SOURCE_DIR="$(cd -- "${SCRIPT_DIR}/.." && pwd)"
PYTHON="${PYTHON:-python3}"
DOMAIN=""
TIMEZONE="UTC"
UPGRADE=0
DRY_RUN=0
INSTALL_PACKAGES=0
FORCE_CONFIG=0
ASSUME_YES=0

usage() {
    cat <<'TEXT'
Usage: sudo ./scripts/install.sh [options]

Options:
  --domain NAME        primary domain used in account receipts (can be set later)
  --timezone ZONE      application timezone (default: UTC)
  --upgrade            upgrade an existing install; keeps configuration and data
  --force-config       rewrite deizzen.yaml even when it already exists
  --install-packages   install missing distribution packages with apt-get
  --dry-run            run the preflight and print the plan; change nothing
  --yes                do not ask for confirmation
  --help               show this text

Supported hosts: Ubuntu 22.04 LTS and 24.04 LTS, x86_64 or aarch64.
TEXT
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --domain) DOMAIN="${2:-}"; shift 2 ;;
        --timezone) TIMEZONE="${2:-}"; shift 2 ;;
        --upgrade) UPGRADE=1; shift ;;
        --force-config) FORCE_CONFIG=1; shift ;;
        --install-packages) INSTALL_PACKAGES=1; shift ;;
        --dry-run) DRY_RUN=1; shift ;;
        --yes) ASSUME_YES=1; shift ;;
        --help|-h) usage; exit 0 ;;
        *) echo "unknown option: $1" >&2; usage >&2; exit 2 ;;
    esac
done

if [[ "${EUID}" -ne 0 ]]; then
    echo "error: run the installer with sudo" >&2
    exit 1
fi

if [[ -z "${DOMAIN}" ]] && [[ "${DRY_RUN}" -eq 0 ]] && [[ -t 0 ]]; then
    read -r -p "Enter your server domain (blank to set it later): " DOMAIN
fi

export PYTHONPATH="${SOURCE_DIR}/src"

preflight() {
    "${PYTHON}" -m deizzen.installer preflight --source "${SOURCE_DIR}"
}

echo "DEIZZEN ORBIT installer"
echo "  source : ${SOURCE_DIR}"
echo "  python : $("${PYTHON}" -c 'import sys; print("%d.%d" % sys.version_info[:2])')"
echo

if ! preflight; then
    if [[ "${INSTALL_PACKAGES}" -eq 1 ]]; then
        echo
        echo "Installing required distribution packages..."
        export DEBIAN_FRONTEND=noninteractive
        apt-get update
        # Core host tools only. Xray, Nginx and relay software are never
        # installed here; those are separate, explicit administrator actions.
        apt-get install -y --no-install-recommends \
            python3-venv python3-pip sqlite3 iproute2 passwd openssh-server ca-certificates tzdata
        echo
        if ! preflight; then
            echo "error: the host still fails the preflight checks" >&2
            exit 1
        fi
    else
        echo
        echo "error: the host failed the preflight checks." >&2
        echo "Fix the FAIL rows, or re-run with --install-packages to install the" >&2
        echo "distribution packages (python3-venv, iproute2, passwd, openssh-server, tzdata)." >&2
        exit 1
    fi
fi

if [[ "${DRY_RUN}" -eq 1 ]]; then
    args=(apply --source "${SOURCE_DIR}" --timezone "${TIMEZONE}" --dry-run)
    [[ -n "${DOMAIN}" ]] && args+=(--domain "${DOMAIN}")
    [[ "${UPGRADE}" -eq 1 ]] && args+=(--upgrade)
    [[ "${FORCE_CONFIG}" -eq 1 ]] && args+=(--force-config)
    exec "${PYTHON}" -m deizzen.installer "${args[@]}"
fi

if [[ "${UPGRADE}" -eq 0 ]] && [[ -f /etc/deizzen/deizzen.yaml ]] && [[ "${ASSUME_YES}" -eq 0 ]]; then
    echo
    echo "An existing DEIZZEN configuration was found at /etc/deizzen/deizzen.yaml."
    read -r -p "Upgrade the existing installation and keep its data? [y/N] " answer
    if [[ "${answer,,}" != "y" && "${answer,,}" != "yes" ]]; then
        echo "cancelled"
        exit 1
    fi
    UPGRADE=1
fi

args=(apply --source "${SOURCE_DIR}" --timezone "${TIMEZONE}")
[[ -n "${DOMAIN}" ]] && args+=(--domain "${DOMAIN}")
[[ "${UPGRADE}" -eq 1 ]] && args+=(--upgrade)
[[ "${FORCE_CONFIG}" -eq 1 ]] && args+=(--force-config)

"${PYTHON}" -m deizzen.installer "${args[@]}"

echo
echo "Verifying the installed tree..."
"${PYTHON}" -m deizzen.installer verify

echo
echo "Installation complete. Run 'deizzen diagnose' next."
echo "DEIZZEN did not install Xray, Nginx or a relay; add those only when needed."
