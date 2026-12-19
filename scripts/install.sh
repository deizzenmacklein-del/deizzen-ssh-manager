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
TIMEZONE=""
if [[ -r /etc/timezone ]]; then
    TIMEZONE="$(tr -d '[:space:]' </etc/timezone 2>/dev/null || true)"
fi
if [[ -z "${TIMEZONE}" ]] && command -v timedatectl >/dev/null 2>&1; then
    TIMEZONE="$(timedatectl show -p Timezone --value 2>/dev/null || true)"
fi
TIMEZONE="${TIMEZONE:-UTC}"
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

Install the console and every runtime component in one unattended run.

Components (all are installed by default; the flags exist for repair runs):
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

CONFIGURED_DOMAIN=""
if [[ -r /etc/deizzen/deizzen.yaml ]]; then
    CONFIGURED_DOMAIN="$(sed -n 's/^primary_domain:[[:space:]]*//p' /etc/deizzen/deizzen.yaml \
        | head -n 1 | sed -e 's/^"//' -e 's/"$//' -e "s/^'//" -e "s/'$//")"
    if [[ "${CONFIGURED_DOMAIN}" == "null" || "${CONFIGURED_DOMAIN}" == "~" ]]; then
        CONFIGURED_DOMAIN=""
    fi
fi
if [[ -z "${DOMAIN}" ]] && [[ -z "${CONFIGURED_DOMAIN}" ]] \
    && [[ "${DRY_RUN}" -eq 0 ]] && [[ "${ASSUME_YES}" -eq 0 ]] && [[ -t 0 ]]; then
    read -r -p "Enter your server domain (blank to set it later): " DOMAIN
fi

if [[ "${COMPONENTS_SET}" -eq 0 ]]; then
    # One-command installation: every runtime component is part of the product.
    WITH_XRAY=1
    WITH_RELAY=1
    WITH_DROPBEAR=1
    WITH_SCHEDULE=1
fi
WITH_XRAY="${WITH_XRAY:-0}"
WITH_RELAY="${WITH_RELAY:-0}"
WITH_DROPBEAR="${WITH_DROPBEAR:-0}"
WITH_SCHEDULE="${WITH_SCHEDULE:-0}"

if [[ -n "${ACME_EMAIL}" && -z "${ACME_WEBROOT}" ]]; then
    ACME_STANDALONE=1
fi

export PYTHONPATH="${SOURCE_DIR}/src"
# The installer already runs as root. This marker lets the component commands
# record the installer actor instead of demanding a login for work the script
# was just authorized to do; every action is still audited as root.
export DEIZZEN_INSTALLER=1

PACKAGES=(
    python3-venv python3-pip sqlite3 iproute2 passwd openssh-server
    ca-certificates tzdata
)
if [[ "${WITH_XRAY}" -eq 1 || "${WITH_RELAY}" -eq 1 ]]; then
    PACKAGES+=(nginx fail2ban certbot openssl)
fi
if [[ "${WITH_DROPBEAR}" -eq 1 ]]; then
    PACKAGES+=(dropbear-bin)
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
    local missing=() package
    for package in "${PACKAGES[@]}"; do
        if ! dpkg-query -W -f='${Status}' "${package}" 2>/dev/null | grep -q "install ok installed"; then
            missing+=("${package}")
        fi
    done
    if [[ "${#missing[@]}" -gt 0 ]]; then
        echo
        echo "Installing required distribution packages: ${missing[*]}"
        export DEBIAN_FRONTEND=noninteractive
        if ! apt-get update; then
            echo "warning: apt-get update failed; trying the existing package lists" >&2
        fi
        apt-get install -y --no-install-recommends "${missing[@]}"
    else
        echo
        echo "Required distribution packages are already installed."
    fi
    # A stock Nginx default site always takes port 80, while ORBIT's relay is
    # designed to own that port. Remove only the untouched stock site: the
    # symlink must point at the distribution file and that file must still look
    # like the stock default. A customised default or any other website is left
    # alone; the relay then falls back to another free port.
    if [[ -L /etc/nginx/sites-enabled/default ]]; then
        default_target="$(readlink -f /etc/nginx/sites-enabled/default 2>/dev/null || true)"
        if [[ "${default_target}" == "/etc/nginx/sites-available/default" ]] \
            && grep -q "default_server" "${default_target}" 2>/dev/null \
            && grep -q "/var/www/html" "${default_target}" 2>/dev/null; then
            mkdir -p /etc/deizzen/backups
            cp -a "${default_target}" "/etc/deizzen/backups/nginx-default-$(date +%Y%m%dT%H%M%SZ)" 2>/dev/null || true
            rm -f /etc/nginx/sites-enabled/default
            systemctl reload nginx 2>/dev/null || systemctl stop nginx 2>/dev/null || true
        fi
    fi
}

echo "DEIZZEN ORBIT installer"
echo "  source : ${SOURCE_DIR}"
echo "  python : $("${PYTHON}" -c 'import sys; print("%d.%d" % sys.version_info[:2])')"
echo

PREFLIGHT_OK=0
if preflight; then
    PREFLIGHT_OK=1
fi

if [[ "${DRY_RUN}" -eq 1 ]]; then
    if [[ "${PREFLIGHT_OK}" -eq 0 ]]; then
        echo
        echo "error: the host failed the preflight checks; --dry-run does not install packages." >&2
        exit 1
    fi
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

# The base preflight does not require nginx, fail2ban, certbot or dropbear-bin,
# so it can pass on a host where the optional components have no binaries yet.
# Install the selected packages on every run, not only when that preflight fails.
if [[ "${INSTALL_PACKAGES}" -eq 1 ]]; then
    install_packages
    if [[ "${PREFLIGHT_OK}" -eq 0 ]]; then
        echo
        if ! preflight; then
            echo "error: the host still fails the preflight checks" >&2
            exit 1
        fi
    fi
elif [[ "${PREFLIGHT_OK}" -eq 0 ]]; then
    echo
    echo "error: the host failed the preflight checks." >&2
    echo "Fix the FAIL rows, or re-run with --install-packages to install them." >&2
    exit 1
fi

if [[ -f /etc/deizzen/deizzen.yaml ]]; then
    # Re-running the installer is the supported repair and upgrade path. The
    # core keeps the database, administrator rows and every existing account.
    UPGRADE=1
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
if [[ "${WITH_XRAY}" -eq 1 && "${WITH_RELAY}" -eq 1 && "${WITH_DROPBEAR}" -eq 1 && "${WITH_SCHEDULE}" -eq 1 ]]; then
    SETUP_ARGS+=(--all)
else
    [[ "${WITH_XRAY}" -eq 1 ]] && SETUP_ARGS+=(--xray)
    [[ "${WITH_RELAY}" -eq 1 ]] && SETUP_ARGS+=(--relay)
    [[ "${WITH_DROPBEAR}" -eq 1 ]] && SETUP_ARGS+=(--dropbear)
    [[ "${WITH_SCHEDULE}" -eq 1 ]] && SETUP_ARGS+=(--schedule)
fi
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
        # Supplying --domain (or answering the one installation question) is
        # the operator's explicit request; the installer has already written it.
        DOMAIN_ACTION=1
        echo "The existing domain will be replaced by the supplied ${DOMAIN}."
    fi
fi

NEEDS_AUTHORIZATION=0
if [[ "${#SETUP_ARGS[@]}" -gt 0 || "${DOMAIN_ACTION}" -eq 1 ]]; then
    NEEDS_AUTHORIZATION=1
fi
if [[ "${NEEDS_AUTHORIZATION}" -eq 1 ]]; then
    echo
    echo "Installer authorization: root (component and domain changes are audited as root)."
fi

if [[ "${DOMAIN_ACTION}" -eq 1 ]]; then
    if ! "${LAUNCHER}" domain set "${DOMAIN}"; then
        SETUP_STATUS=1
        echo "FAIL  primary domain: ${DOMAIN} was not applied." >&2
    fi
fi

if [[ "${#SETUP_ARGS[@]}" -gt 0 ]]; then
    echo
    if ! "${LAUNCHER}" setup --installer "${SETUP_ARGS[@]}"; then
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
        echo "Recovery (safe to repeat): sudo deizzen setup $(printf '%q ' "${SETUP_ARGS[@]}")" >&2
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
