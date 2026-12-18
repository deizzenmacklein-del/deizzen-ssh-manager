#!/usr/bin/env bash
# DEIZZEN ORBIT installer for Ubuntu 22.04 LTS and 24.04 LTS.
#
# The wrapper performs only the steps that need the distribution package
# manager. Host checks, directories, configuration, the virtual environment,
# database migration and verification live in `python3 -m deizzen.installer`;
# the optional runtime components are installed by `deizzen setup`. Both are
# covered by the test suite.
#
# It never overwrites an unrelated service, never installs a component the
# administrator did not select, never deletes the database and never changes a
# production web server.
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
SOURCE_DIR="$(cd -- "${SCRIPT_DIR}/.." && pwd)"
PYTHON="${PYTHON:-python3}"
LAUNCHER="/usr/local/bin/deizzen"
DOMAIN=""
TIMEZONE="UTC"
UPGRADE=0
DRY_RUN=0
INSTALL_PACKAGES=1
FORCE_CONFIG=0
SET_DOMAIN=0
ASSUME_YES=0
LAUNCH=1
COMPONENTS_SET=0
WITH_XRAY=""
WITH_RELAY=""
WITH_SCHEDULE=""
WITH_DROPBEAR=""
SSH_WS_PORT=""
SSH_WS_LISTENER_PORT=""
TROJAN_PORT=""
VLESS_PORT=""
VMESS_PORT=""
DROPBEAR_PORT=""
TLS_CERT=""
TLS_KEY=""
ACME_EMAIL=""
ACME_WEBROOT=""
ACME_STANDALONE=0

usage() {
    cat <<'TEXT'
Usage: sudo ./scripts/install.sh [options]

Install the core console, then the runtime components you select.

Components (interactive prompts when none are given):
  --with-xray             install the pinned, checksum-verified Xray engine
  --with-relay            add the SSH-WebSocket relay and its sshd listener
  --with-dropbear         install the managed second SSH daemon (Dropbear)
  --with-schedule         install automatic sampling, expiry and health timers
  --with-all              all four components
  --no-components         core console only

TLS:
  --tls-cert PATH         existing certificate/full chain PEM
  --tls-key PATH          private key matching --tls-cert
  --acme-email ADDRESS    issue/renew with certbot using this ACME account
  --acme-standalone       let certbot bind port 80 (requires it to be free)
  --acme-webroot PATH     served webroot for the HTTP-01 challenge

Ports (defaults are checked against real listeners; a busy default is replaced):
  --ssh-ws-port N          public SSH-WebSocket port (default 80, or 8080 for ACME)
  --ssh-ws-listener-port N loopback sshd listener (default 10022)
  --trojan-port N          default 8443
  --vless-port N           default 8444
  --vmess-port N           default 8445
  --dropbear-port N        second SSH daemon, default 2222

Other:
  --domain NAME        primary domain used in account receipts (can be set later)
  --timezone ZONE      application timezone (default: UTC)
  --upgrade            upgrade an existing install; keeps configuration and data
  --force-config       rewrite deizzen.yaml even when it already exists
  --set-domain         replace an existing primary domain with --domain (explicit)
  --install-packages   install missing distribution packages (default)
  --no-install-packages
                       fail instead of installing packages
  --dry-run            run the preflight and print the plan; change nothing
  --yes                accept the defaults without interactive prompts
  --no-launch          do not print the dashboard after installation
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
        --set-domain) SET_DOMAIN=1; shift ;;
        --install-packages) INSTALL_PACKAGES=1; shift ;;
        --no-install-packages) INSTALL_PACKAGES=0; shift ;;
        --dry-run) DRY_RUN=1; shift ;;
        --yes) ASSUME_YES=1; shift ;;
        --no-launch) LAUNCH=0; shift ;;
        --with-xray) WITH_XRAY=1; COMPONENTS_SET=1; shift ;;
        --no-xray) WITH_XRAY=0; COMPONENTS_SET=1; shift ;;
        --with-relay) WITH_RELAY=1; COMPONENTS_SET=1; shift ;;
        --no-relay) WITH_RELAY=0; COMPONENTS_SET=1; shift ;;
        --with-dropbear) WITH_DROPBEAR=1; COMPONENTS_SET=1; shift ;;
        --no-dropbear) WITH_DROPBEAR=0; COMPONENTS_SET=1; shift ;;
        --with-schedule) WITH_SCHEDULE=1; COMPONENTS_SET=1; shift ;;
        --no-schedule) WITH_SCHEDULE=0; COMPONENTS_SET=1; shift ;;
        --with-all) WITH_XRAY=1; WITH_RELAY=1; WITH_DROPBEAR=1; WITH_SCHEDULE=1; COMPONENTS_SET=1; shift ;;
        --no-components) WITH_XRAY=0; WITH_RELAY=0; WITH_DROPBEAR=0; WITH_SCHEDULE=0; COMPONENTS_SET=1; shift ;;
        --ssh-ws-port) SSH_WS_PORT="${2:-}"; shift 2 ;;
        --ssh-ws-listener-port) SSH_WS_LISTENER_PORT="${2:-}"; shift 2 ;;
        --trojan-port) TROJAN_PORT="${2:-}"; shift 2 ;;
        --vless-port) VLESS_PORT="${2:-}"; shift 2 ;;
        --vmess-port) VMESS_PORT="${2:-}"; shift 2 ;;
        --dropbear-port) DROPBEAR_PORT="${2:-}"; shift 2 ;;
        --tls-cert) TLS_CERT="${2:-}"; shift 2 ;;
        --tls-key) TLS_KEY="${2:-}"; shift 2 ;;
        --acme-email) ACME_EMAIL="${2:-}"; shift 2 ;;
        --acme-webroot) ACME_WEBROOT="${2:-}"; shift 2 ;;
        --acme-standalone) ACME_STANDALONE=1; shift ;;
        --help|-h) usage; exit 0 ;;
        *) echo "unknown option: $1" >&2; usage >&2; exit 2 ;;
    esac
done

if [[ "${EUID}" -ne 0 ]]; then
    echo "error: run the installer with sudo" >&2
    exit 1
fi

if [[ "${SET_DOMAIN}" -eq 1 ]] && [[ -z "${DOMAIN}" ]]; then
    echo "error: --set-domain requires --domain NAME" >&2
    exit 2
fi
if [[ -n "${TLS_CERT}" || -n "${TLS_KEY}" ]] && [[ -z "${TLS_CERT}" || -z "${TLS_KEY}" ]]; then
    echo "error: --tls-cert and --tls-key must be supplied together" >&2
    exit 2
fi
if [[ -n "${ACME_WEBROOT}" && "${ACME_STANDALONE}" -eq 1 ]]; then
    echo "error: --acme-webroot and --acme-standalone cannot be combined" >&2
    exit 2
fi
if [[ "${ACME_STANDALONE}" -eq 1 && -z "${ACME_EMAIL}" ]]; then
    echo "error: --acme-standalone requires --acme-email ADDRESS" >&2
    exit 2
fi
if [[ -n "${ACME_WEBROOT}" && -z "${ACME_EMAIL}" ]]; then
    echo "error: --acme-webroot requires --acme-email ADDRESS" >&2
    exit 2
fi

if [[ -z "${DOMAIN}" ]] && [[ "${DRY_RUN}" -eq 0 ]] && [[ "${ASSUME_YES}" -eq 0 ]] && [[ -t 0 ]]; then
    read -r -p "Enter your server domain (blank to set it later): " DOMAIN
fi

if [[ "${COMPONENTS_SET}" -eq 0 ]]; then
    if [[ "${ASSUME_YES}" -eq 0 ]] && [[ -t 0 ]]; then
        echo
        echo "Optional runtime components (all are safe to re-run):"
        read -r -p "  Install the managed Xray engine for Trojan/VLESS/VMess? [Y/n] " answer
        case "${answer,,}" in n|no) WITH_XRAY=0 ;; *) WITH_XRAY=1 ;; esac
        read -r -p "  Install the SSH-WebSocket relay and its sshd listener? [Y/n] " answer
        case "${answer,,}" in n|no) WITH_RELAY=0 ;; *) WITH_RELAY=1 ;; esac
        read -r -p "  Install the managed Dropbear second SSH daemon? [Y/n] " answer
        case "${answer,,}" in n|no) WITH_DROPBEAR=0 ;; *) WITH_DROPBEAR=1 ;; esac
        read -r -p "  Install automatic sampling, expiry and health timers? [Y/n] " answer
        case "${answer,,}" in n|no) WITH_SCHEDULE=0 ;; *) WITH_SCHEDULE=1 ;; esac
    else
        # The default one-command install is the complete, working console.
        WITH_XRAY=1
        WITH_RELAY=1
        WITH_DROPBEAR=1
        WITH_SCHEDULE=1
    fi
fi
WITH_XRAY="${WITH_XRAY:-0}"
WITH_RELAY="${WITH_RELAY:-0}"
WITH_DROPBEAR="${WITH_DROPBEAR:-0}"
WITH_SCHEDULE="${WITH_SCHEDULE:-0}"

if [[ -z "${TLS_CERT}" && -z "${ACME_EMAIL}" ]] && [[ "${ASSUME_YES}" -eq 0 ]] && [[ -t 0 ]] && [[ "${DRY_RUN}" -eq 0 ]]; then
    echo
    read -r -p "Do you have an existing certificate fullchain path (blank to skip)? " TLS_CERT
    if [[ -n "${TLS_CERT}" ]]; then
        read -r -p "Private key path: " TLS_KEY
        if [[ -z "${TLS_KEY}" ]]; then
            echo "error: a private key path is required with a certificate" >&2
            exit 2
        fi
    else
        read -r -p "Issue a certificate with certbot using this email (blank to skip): " ACME_EMAIL
        if [[ -n "${ACME_EMAIL}" ]]; then
            read -r -p "  Let certbot bind port 80 itself (standalone)? [Y/n] " answer
            case "${answer,,}" in
                n|no)
                    read -r -p "  Served webroot for the HTTP-01 challenge: " ACME_WEBROOT
                    if [[ -z "${ACME_WEBROOT}" ]]; then
                        echo "error: a webroot is required when not using --acme-standalone" >&2
                        exit 2
                    fi
                    ;;
                *) ACME_STANDALONE=1 ;;
            esac
        fi
    fi
fi

if [[ -n "${ACME_EMAIL}" && -z "${ACME_WEBROOT}" ]]; then
    ACME_STANDALONE=1
fi

export PYTHONPATH="${SOURCE_DIR}/src"

PACKAGES=(python3-venv python3-pip sqlite3 iproute2 passwd openssh-server ca-certificates tzdata)
if [[ "${WITH_DROPBEAR}" -eq 1 ]]; then
    PACKAGES+=(dropbear-bin)
fi
if [[ -n "${ACME_EMAIL}" ]]; then
    PACKAGES+=(certbot)
fi

preflight() {
    "${PYTHON}" -m deizzen.installer preflight --source "${SOURCE_DIR}"
}

install_packages() {
    if ! command -v apt-get >/dev/null 2>&1; then
        echo "error: apt-get is not available; install the packages manually:" >&2
        echo "  ${PACKAGES[*]}" >&2
        exit 1
    fi
    if [[ "$(. /etc/os-release 2>/dev/null && printf '%s' "${ID:-}")" != "ubuntu" ]]; then
        echo "error: automatic package installation is only defined for Ubuntu" >&2
        echo "  install these packages first: ${PACKAGES[*]}" >&2
        exit 1
    fi
    echo
    echo "Installing required distribution packages..."
    export DEBIAN_FRONTEND=noninteractive
    apt-get update
    apt-get install -y --no-install-recommends "${PACKAGES[@]}"
}

echo "DEIZZEN ORBIT installer"
echo "  source : ${SOURCE_DIR}"
echo "  python : $("${PYTHON}" -c 'import sys; print("%d.%d" % sys.version_info[:2])')"
echo

if ! preflight; then
    if [[ "${INSTALL_PACKAGES}" -eq 1 ]]; then
        install_packages
        echo
        if ! preflight; then
            echo "error: the host still fails the preflight checks" >&2
            exit 1
        fi
    else
        echo
        echo "error: the host failed the preflight checks." >&2
        echo "Fix the FAIL rows, or re-run with --install-packages to install them." >&2
        exit 1
    fi
fi

if [[ "${DRY_RUN}" -eq 1 ]]; then
    args=(apply --source "${SOURCE_DIR}" --timezone "${TIMEZONE}" --dry-run)
    [[ -n "${DOMAIN}" ]] && args+=(--domain "${DOMAIN}")
    [[ "${UPGRADE}" -eq 1 ]] && args+=(--upgrade)
    [[ "${FORCE_CONFIG}" -eq 1 ]] && args+=(--force-config)
    [[ -n "${SSH_WS_PORT}" ]] && args+=(--ssh-ws-port "${SSH_WS_PORT}")
    [[ -n "${SSH_WS_LISTENER_PORT}" ]] && args+=(--ssh-ws-listener-port "${SSH_WS_LISTENER_PORT}")
    [[ -n "${TROJAN_PORT}" ]] && args+=(--trojan-port "${TROJAN_PORT}")
    [[ -n "${VLESS_PORT}" ]] && args+=(--vless-port "${VLESS_PORT}")
    [[ -n "${VMESS_PORT}" ]] && args+=(--vmess-port "${VMESS_PORT}")
    [[ -n "${DROPBEAR_PORT}" ]] && args+=(--dropbear-port "${DROPBEAR_PORT}")
    [[ -n "${ACME_EMAIL}" ]] && args+=(--http-challenge)
    exec "${PYTHON}" -m deizzen.installer "${args[@]}"
fi

if [[ "${UPGRADE}" -eq 0 ]] && [[ -f /etc/deizzen/deizzen.yaml ]]; then
    if [[ "${ASSUME_YES}" -eq 1 ]]; then
        UPGRADE=1
    else
        echo
        echo "An existing DEIZZEN configuration was found at /etc/deizzen/deizzen.yaml."
        read -r -p "Upgrade the existing installation and keep its data? [y/N] " answer
        if [[ "${answer,,}" != "y" && "${answer,,}" != "yes" ]]; then
            echo "cancelled"
            exit 1
        fi
        UPGRADE=1
    fi
fi

args=(apply --source "${SOURCE_DIR}" --timezone "${TIMEZONE}")
[[ -n "${DOMAIN}" ]] && args+=(--domain "${DOMAIN}")
[[ "${UPGRADE}" -eq 1 ]] && args+=(--upgrade)
[[ "${FORCE_CONFIG}" -eq 1 ]] && args+=(--force-config)
[[ -n "${SSH_WS_PORT}" ]] && args+=(--ssh-ws-port "${SSH_WS_PORT}")
[[ -n "${SSH_WS_LISTENER_PORT}" ]] && args+=(--ssh-ws-listener-port "${SSH_WS_LISTENER_PORT}")
[[ -n "${TROJAN_PORT}" ]] && args+=(--trojan-port "${TROJAN_PORT}")
[[ -n "${VLESS_PORT}" ]] && args+=(--vless-port "${VLESS_PORT}")
[[ -n "${VMESS_PORT}" ]] && args+=(--vmess-port "${VMESS_PORT}")
[[ -n "${DROPBEAR_PORT}" ]] && args+=(--dropbear-port "${DROPBEAR_PORT}")
[[ -n "${ACME_EMAIL}" ]] && args+=(--http-challenge)

"${PYTHON}" -m deizzen.installer "${args[@]}"

echo
echo "Verifying the installed tree..."
"${PYTHON}" -m deizzen.installer verify

SETUP_ARGS=()
[[ "${WITH_XRAY}" -eq 1 ]] && SETUP_ARGS+=(--xray)
[[ "${WITH_RELAY}" -eq 1 ]] && SETUP_ARGS+=(--relay)
[[ "${WITH_DROPBEAR}" -eq 1 ]] && SETUP_ARGS+=(--dropbear)
[[ "${WITH_SCHEDULE}" -eq 1 ]] && SETUP_ARGS+=(--schedule)
[[ -n "${TLS_CERT}" ]] && SETUP_ARGS+=(--tls-cert "${TLS_CERT}" --tls-key "${TLS_KEY}")
[[ -n "${ACME_EMAIL}" ]] && SETUP_ARGS+=(--acme-email "${ACME_EMAIL}")
[[ -n "${ACME_WEBROOT}" ]] && SETUP_ARGS+=(--acme-webroot "${ACME_WEBROOT}")
[[ "${ACME_STANDALONE}" -eq 1 ]] && SETUP_ARGS+=(--acme-standalone)

SETUP_STATUS=0

# The core tree exists now, so the launcher can read the effective domain.
DOMAIN_ACTION=0
if EXISTING_DOMAIN="$("${LAUNCHER}" domain show 2>/dev/null)"; then
    DOMAIN_READ=1
else
    DOMAIN_READ=0
    EXISTING_DOMAIN=""
fi
if [[ "${DOMAIN_READ}" -eq 0 ]]; then
    echo
    echo "Could not read the existing primary domain; it will not be changed."
    if [[ -n "${DOMAIN}" ]]; then
        echo "The supplied ${DOMAIN} was NOT applied. Run 'deizzen domain show' after fixing the configuration."
    fi
elif [[ -n "${DOMAIN}" ]]; then
    if [[ -z "${EXISTING_DOMAIN}" || "${EXISTING_DOMAIN}" == "No primary domain configured." ]]; then
        echo
        echo "No primary domain is configured; ${DOMAIN} will be applied."
        DOMAIN_ACTION=1
    elif [[ "${EXISTING_DOMAIN}" != "${DOMAIN}" ]]; then
        echo
        echo "The existing configuration uses the primary domain: ${EXISTING_DOMAIN}"
        echo "The domain supplied for this run is:              ${DOMAIN}"
        if [[ "${SET_DOMAIN}" -eq 1 ]]; then
            DOMAIN_ACTION=1
        elif [[ "${ASSUME_YES}" -eq 0 ]] && [[ -t 0 ]]; then
            read -r -p "Change the primary domain to ${DOMAIN}? [y/N] " answer
            case "${answer,,}" in
                y|yes) DOMAIN_ACTION=1 ;;
            esac
        fi
        if [[ "${DOMAIN_ACTION}" -eq 1 ]]; then
            echo "The existing domain will be replaced at your explicit request."
        else
            echo "KEEPING ${EXISTING_DOMAIN}; the supplied ${DOMAIN} was NOT applied."
            echo "Change it later with: sudo deizzen domain set ${DOMAIN}"
        fi
    fi
fi

NEEDS_AUTHORIZATION=0
if [[ "${#SETUP_ARGS[@]}" -gt 0 || "${DOMAIN_ACTION}" -eq 1 ]]; then
    NEEDS_AUTHORIZATION=1
fi
AUTHORIZED=1
AUTH_DETAIL="$("${LAUNCHER}" whoami --check 2>&1)" || AUTHORIZED=0
if [[ "${NEEDS_AUTHORIZATION}" -eq 1 ]] && [[ "${AUTHORIZED}" -eq 0 ]]; then
    echo
    echo "An administrator account is configured, so this work needs an authorized session."
    echo "Status: ${AUTH_DETAIL}"
    if [[ "${ASSUME_YES}" -eq 0 ]] && [[ -t 0 ]]; then
        if "${LAUNCHER}" login; then
            AUTH_DETAIL="$("${LAUNCHER}" whoami --check 2>&1)" || AUTHORIZED=0
            [[ "${AUTHORIZED}" -eq 1 ]] && echo "Authorized: ${AUTH_DETAIL}"
        fi
    fi
    if [[ "${AUTHORIZED}" -eq 0 ]]; then
        SETUP_STATUS=1
        echo "FAIL  administrator session: ${AUTH_DETAIL}" >&2
        if [[ "${#SETUP_ARGS[@]}" -gt 0 ]]; then
            echo "      Recovery: sudo deizzen login && sudo deizzen setup $(printf '%q ' "${SETUP_ARGS[@]}")" >&2
        fi
        if [[ "${DOMAIN_ACTION}" -eq 1 ]]; then
            echo "      Recovery for the domain: sudo deizzen login && sudo deizzen domain set ${DOMAIN}" >&2
        fi
    fi
fi
if [[ "${NEEDS_AUTHORIZATION}" -eq 0 ]]; then
    AUTHORIZED=1
fi

if [[ "${AUTHORIZED}" -eq 1 ]] && [[ "${DOMAIN_ACTION}" -eq 1 ]]; then
    if ! "${LAUNCHER}" domain set "${DOMAIN}"; then
        SETUP_STATUS=1
        echo "FAIL  primary domain: ${DOMAIN} was not applied." >&2
    fi
fi

if [[ "${AUTHORIZED}" -eq 1 ]] && [[ "${#SETUP_ARGS[@]}" -gt 0 ]]; then
    echo
    if ! "${LAUNCHER}" setup "${SETUP_ARGS[@]}"; then
        SETUP_STATUS=1
    fi
fi

echo
echo "Checking the configured domain (read-only; DEIZZEN never changes DNS)..."
"${LAUNCHER}" domain check || true

if [[ "${SETUP_STATUS}" -ne 0 ]]; then
    echo
    echo "The core installation succeeded, but requested component or domain work did not." >&2
    if [[ "${#SETUP_ARGS[@]}" -gt 0 ]]; then
        echo "Requested components: $(printf '%s ' "${SETUP_ARGS[@]}")" >&2
        echo "Recovery (safe to repeat): sudo deizzen login && sudo deizzen setup $(printf '%q ' "${SETUP_ARGS[@]}")" >&2
    fi
    if [[ "${DOMAIN_ACTION}" -eq 1 ]]; then
        echo "Recovery for the domain: sudo deizzen domain set ${DOMAIN}" >&2
    fi
    exit 1
fi

if [[ "${LAUNCH}" -eq 1 ]] && [[ -t 1 ]]; then
    echo
    "${LAUNCHER}" status || true
    echo
    echo "The console is ready. Run 'deizzen' to open the interactive menu."
fi

echo
echo "Installation complete. Run 'deizzen diagnose' for the full health report."
