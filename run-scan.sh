#!/usr/bin/env bash
# OSV-Monitor orchestrator — entry point for systemd/cron/manual runs.
# Exit 0 = run completed (vulns may or may not have been found).
# Exit 1 = operational failure (the monitor itself broke).
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LOCKFILE_RUN="${SCRIPT_DIR}/.run.lock"
LOG_FILE="${SCRIPT_DIR}/logs/osv-monitor.log"
PROJECTS_YAML="${SCRIPT_DIR}/projects.yaml"
REPORTS_DIR="${SCRIPT_DIR}/reports"
REPOS_DIR="${SCRIPT_DIR}/repos"

# Prefer local bin/ copy; fall back to system PATH (useful on macOS for manual testing)
if [[ -x "${SCRIPT_DIR}/bin/osv-scanner" ]]; then
    OSV_BIN="${SCRIPT_DIR}/bin/osv-scanner"
elif command -v osv-scanner &>/dev/null; then
    OSV_BIN="$(command -v osv-scanner)"
else
    OSV_BIN="${SCRIPT_DIR}/bin/osv-scanner"  # will error clearly below
fi

log() { echo "[$(date -u '+%Y-%m-%dT%H:%M:%SZ')] run: $*" | tee -a "${LOG_FILE}"; }
err() { log "ERROR: $*"; }

# Single-instance guard — cross-platform (flock on Linux, mkdir fallback on macOS)
LOCKFILE_DIR="${LOCKFILE_RUN}.d"
if command -v flock &>/dev/null; then
    exec 200>"${LOCKFILE_RUN}"
    if ! flock -n 200; then
        echo "Another osv-monitor run is in progress. Exiting." >&2
        exit 0
    fi
else
    if ! mkdir "${LOCKFILE_DIR}" 2>/dev/null; then
        echo "Another osv-monitor run is in progress. Exiting." >&2
        exit 0
    fi
    trap 'rmdir "${LOCKFILE_DIR}" 2>/dev/null || true' EXIT
fi

# Load .env
ENV_FILE="${SCRIPT_DIR}/.env"
if [[ -f "${ENV_FILE}" ]]; then
    set -a
    # shellcheck source=/dev/null
    source "${ENV_FILE}"
    set +a
else
    err ".env not found at ${ENV_FILE}; create it from .env.example"
    exit 1
fi

# Validate required vars
for VAR in TELEGRAM_BOT_TOKEN TELEGRAM_CHAT_ID; do
    if [[ -z "${!VAR:-}" ]]; then
        err "Required env var ${VAR} is not set in .env"
        exit 1
    fi
done

log "=== OSV Monitor run started ==="

# Sync lockfiles
log "Syncing lockfiles..."
if ! bash "${SCRIPT_DIR}/sync-lockfiles.sh"; then
    SYNC_FAILURES=$?
    err "${SYNC_FAILURES} project(s) failed to sync — continuing with available lockfiles"
fi

# Parse enabled projects from projects.yaml
PROJECTS_JSON="$(python3 - "${PROJECTS_YAML}" <<'PYEOF'
import sys, json
try:
    import yaml
except ImportError:
    import subprocess
    subprocess.check_call([sys.executable, "-m", "pip", "install", "--quiet", "pyyaml"])
    import yaml
path = sys.argv[1]
with open(path) as f:
    data = yaml.safe_load(f)
projects = [p for p in data.get("projects", []) if p.get("enabled", True)]
print(json.dumps(projects))
PYEOF
)"

TOTAL=0
CLEAN=0
WITH_FINDINGS=0
ERRORS=0
REPORT_FILES=()
NODE_VERSION_ARGS=()

while IFS= read -r project; do
    NAME="$(echo "${project}" | python3 -c "import sys,json; p=json.load(sys.stdin); print(p['name'])")"
    LOCKFILES_JSON="$(echo "${project}" | python3 -c "import sys,json; p=json.load(sys.stdin); print(json.dumps(p.get('lockfiles',['package-lock.json'])))")"
    TOTAL=$((TOTAL + 1))

    PROJECT_REPORT="${REPORTS_DIR}/${NAME}.json"
    REPORT_FILES+=("${NAME}:${PROJECT_REPORT}")

    # Collect all lockfile paths for this project
    LOCKFILE_ARGS=()
    LOCKFILE_PATHS=()
    while IFS= read -r lf; do
        LF_PATH="${REPOS_DIR}/${NAME}/${lf}"
        if [[ -f "${LF_PATH}" ]]; then
            LOCKFILE_ARGS+=("--lockfile=${LF_PATH}")
            LOCKFILE_PATHS+=("${LF_PATH}")
        else
            err "Lockfile not found: ${LF_PATH} (skipping)"
        fi
    done < <(echo "${LOCKFILES_JSON}" | python3 -c "
import sys, json
for lf in json.load(sys.stdin):
    print(lf)
")

    if [[ ${#LOCKFILE_ARGS[@]} -eq 0 ]]; then
        err "No lockfiles available for ${NAME} — skipping scan"
        ERRORS=$((ERRORS + 1))
        continue
    fi

    # Pinned Node.js runtime (engines.node) → SBOM scanned alongside the lockfiles
    NODE_SBOM="${REPORTS_DIR}/${NAME}.node.cdx.json"
    NODE_VERSIONS="$(python3 "${SCRIPT_DIR}/node_engine.py" \
        --sbom-out="${NODE_SBOM}" "${LOCKFILE_PATHS[@]}" 2>> "${LOG_FILE}")" || {
        err "${NAME}: could not extract engines.node — Node runtime not checked"
        NODE_VERSIONS=""
    }
    while IFS= read -r nv; do
        [[ -z "${nv}" ]] && continue
        log "  ${NAME}: checking pinned Node.js ${nv}"
        NODE_VERSION_ARGS+=("--node-version=${NAME}:${nv}")
    done <<< "${NODE_VERSIONS}"
    if [[ -n "${NODE_VERSIONS}" && -f "${NODE_SBOM}" ]]; then
        LOCKFILE_ARGS+=("--lockfile=${NODE_SBOM}")
    fi

    log "Scanning ${NAME}..."

    if [[ ! -x "${OSV_BIN}" ]]; then
        err "osv-scanner not found (checked bin/ and PATH). Install it or run install-osv-scanner.sh."
        exit 1
    fi

    set +e
    "${OSV_BIN}" scan \
        "${LOCKFILE_ARGS[@]}" \
        --format json \
        > "${PROJECT_REPORT}" \
        2>> "${LOG_FILE}"
    OSV_RC=$?
    set -e

    case "${OSV_RC}" in
        0)
            log "  ${NAME}: clean (no vulnerabilities)"
            CLEAN=$((CLEAN + 1))
            ;;
        1)
            log "  ${NAME}: vulnerabilities found (will filter/notify)"
            WITH_FINDINGS=$((WITH_FINDINGS + 1))
            ;;
        128)
            err "${NAME}: no packages found (lockfile empty or unrecognised format)"
            ERRORS=$((ERRORS + 1))
            # Send operator alert
            python3 "${SCRIPT_DIR}/parse_and_notify.py" \
                --operator-alert "⚠️ osv-monitor: no packages found in <b>${NAME}</b> lockfile (exit 128). Check lockfile format." \
                2>> "${LOG_FILE}" || true
            continue
            ;;
        *)
            err "${NAME}: scanner exited with code ${OSV_RC} (internal error)"
            ERRORS=$((ERRORS + 1))
            python3 "${SCRIPT_DIR}/parse_and_notify.py" \
                --operator-alert "⚠️ osv-monitor: scanner internal error for <b>${NAME}</b> (exit ${OSV_RC}). Check logs." \
                2>> "${LOG_FILE}" || true
            continue
            ;;
    esac

done < <(echo "${PROJECTS_JSON}" | python3 -c "
import sys, json
for p in json.load(sys.stdin):
    print(json.dumps(p))
")

# Run notifier on all collected reports
if [[ ${#REPORT_FILES[@]} -gt 0 ]]; then
    log "Running parse_and_notify.py..."
    REPORT_ARGS=()
    for rf in "${REPORT_FILES[@]}"; do
        REPORT_ARGS+=("--report=${rf}")
    done
    python3 "${SCRIPT_DIR}/parse_and_notify.py" \
        --projects-yaml="${PROJECTS_YAML}" \
        "${REPORT_ARGS[@]}" \
        ${NODE_VERSION_ARGS[@]+"${NODE_VERSION_ARGS[@]}"} \
        2>> "${LOG_FILE}"
fi

SUMMARY="run complete: ${TOTAL} projects, ${CLEAN} clean, ${WITH_FINDINGS} with findings, ${ERRORS} errors"
log "${SUMMARY}"
log "=== OSV Monitor run finished ==="
