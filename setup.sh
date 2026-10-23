#!/usr/bin/env bash
# One-shot setup script — run as root on the Ubuntu monitoring server.
# Creates the osv-monitor user, installs files, wires up systemd and logrotate.
set -euo pipefail

INSTALL_DIR="/opt/osv-monitor"
SERVICE_USER="osv-monitor"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [[ "${EUID}" -ne 0 ]]; then
    echo "ERROR: run as root (sudo ./setup.sh)" >&2
    exit 1
fi

echo "=== OSV Monitor setup ==="

# Create unprivileged user
if ! id "${SERVICE_USER}" &>/dev/null; then
    echo "Creating user ${SERVICE_USER}..."
    useradd --system --no-create-home --shell /usr/sbin/nologin "${SERVICE_USER}"
fi

# Create directory tree
echo "Creating directory tree at ${INSTALL_DIR}..."
mkdir -p "${INSTALL_DIR}"/{bin,repos,state,reports,logs}

# Copy source files
echo "Installing files..."
for f in run-scan.sh sync-lockfiles.sh install-osv-scanner.sh; do
    install -m 0750 -o "${SERVICE_USER}" -g "${SERVICE_USER}" "${SCRIPT_DIR}/${f}" "${INSTALL_DIR}/${f}"
done
install -m 0750 -o "${SERVICE_USER}" -g "${SERVICE_USER}" "${SCRIPT_DIR}/parse_and_notify.py" "${INSTALL_DIR}/parse_and_notify.py"
install -m 0750 -o "${SERVICE_USER}" -g "${SERVICE_USER}" "${SCRIPT_DIR}/node_engine.py" "${INSTALL_DIR}/node_engine.py"
for f in projects.yaml.example .env.example; do
    install -m 0640 -o "${SERVICE_USER}" -g "${SERVICE_USER}" "${SCRIPT_DIR}/${f}" "${INSTALL_DIR}/${f}"
done

# projects.yaml — instance-specific, never shipped in the repo
if [[ ! -f "${INSTALL_DIR}/projects.yaml" ]]; then
    echo ""
    echo "ACTION REQUIRED: create ${INSTALL_DIR}/projects.yaml from the example:"
    echo "  sudo -u ${SERVICE_USER} cp ${INSTALL_DIR}/projects.yaml.example ${INSTALL_DIR}/projects.yaml"
    echo "  sudo -u ${SERVICE_USER} vi ${INSTALL_DIR}/projects.yaml"
fi

# .env — secrets, never shipped in the repo
if [[ ! -f "${INSTALL_DIR}/.env" ]]; then
    # Create an empty .env with correct perms so the user can populate it
    install -m 0600 -o "${SERVICE_USER}" -g "${SERVICE_USER}" /dev/null "${INSTALL_DIR}/.env"
    echo ""
    echo "ACTION REQUIRED: populate ${INSTALL_DIR}/.env before starting the timer."
    echo "  sudo -u ${SERVICE_USER} vi ${INSTALL_DIR}/.env"
    echo "  (reference: ${INSTALL_DIR}/.env.example)"
fi

# Fix ownership of all directories
chown -R "${SERVICE_USER}:${SERVICE_USER}" "${INSTALL_DIR}"
chmod 750 "${INSTALL_DIR}"
chmod 700 "${INSTALL_DIR}/state"

# Install OSV-Scanner binary
echo "Installing OSV-Scanner..."
bash "${INSTALL_DIR}/install-osv-scanner.sh"

# Install systemd units
echo "Installing systemd units..."
install -m 0644 "${SCRIPT_DIR}/systemd/osv-monitor.service" /etc/systemd/system/osv-monitor.service
install -m 0644 "${SCRIPT_DIR}/systemd/osv-monitor.timer"   /etc/systemd/system/osv-monitor.timer
systemctl daemon-reload
systemctl enable osv-monitor.timer

# Install logrotate
echo "Installing logrotate config..."
install -m 0644 "${SCRIPT_DIR}/logrotate/osv-monitor" /etc/logrotate.d/osv-monitor

echo ""
echo "=== Setup complete ==="
echo "Next steps:"
echo "  1. Copy and edit projects.yaml:"
echo "       sudo -u ${SERVICE_USER} cp ${INSTALL_DIR}/projects.yaml.example ${INSTALL_DIR}/projects.yaml"
echo "       sudo -u ${SERVICE_USER} vi ${INSTALL_DIR}/projects.yaml"
echo "  2. Populate .env with git tokens and Telegram credentials:"
echo "       sudo -u ${SERVICE_USER} vi ${INSTALL_DIR}/.env"
echo "  3. Verify git access: sudo -u ${SERVICE_USER} bash ${INSTALL_DIR}/sync-lockfiles.sh"
echo "  4. Run a manual test: sudo -u ${SERVICE_USER} bash ${INSTALL_DIR}/run-scan.sh"
echo "  5. Start the timer:  sudo systemctl start osv-monitor.timer"
echo "  6. Check status:     sudo systemctl list-timers osv-monitor.timer"
