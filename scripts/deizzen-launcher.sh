#!/usr/bin/env bash
# DEIZZEN launcher template.
#
# The installer copies this file to /usr/local/bin/deizzen and adjusts the paths
# below. Keep the launcher this small: it only locates the installation, exports
# the environment and hands over to the application. All behaviour lives in the
# Python package so it can be tested.
set -euo pipefail

DEIZZEN_HOME="${DEIZZEN_HOME:-/opt/deizzen}"
DEIZZEN_CONFIG="${DEIZZEN_CONFIG:-/etc/deizzen/deizzen.yaml}"
DEIZZEN_STATE_DIR="${DEIZZEN_STATE_DIR:-/var/lib/deizzen}"
DEIZZEN_LOG_DIR="${DEIZZEN_LOG_DIR:-/var/log/deizzen}"

if [ ! -x "${DEIZZEN_HOME}/venv/bin/python" ]; then
    echo "deizzen: no Python environment at ${DEIZZEN_HOME}/venv" >&2
    echo "deizzen: the installation is incomplete; re-run the installer" >&2
    exit 1
fi

export DEIZZEN_CONFIG DEIZZEN_STATE_DIR DEIZZEN_LOG_DIR
export PYTHONPATH="${DEIZZEN_HOME}/src${PYTHONPATH:+:${PYTHONPATH}}"

exec "${DEIZZEN_HOME}/venv/bin/python" -m deizzen "$@"
