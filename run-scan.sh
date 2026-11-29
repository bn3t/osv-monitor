#!/usr/bin/env bash
# OSV-Monitor orchestrator — entry point for systemd/cron/manual runs.
# Exit 0 = run completed (vulns may or may not have been found).
# Exit 1 = operational failure (the monitor itself broke).
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# Paths default to the script directory (the /opt/osv-monitor server install).
# Override them to run from elsewhere, e.g. a test setup.
DATA_DIR="${OSV_MONITOR_DATA_DIR:-${SCRIPT_DIR}}"
PROJECTS_YAML="${OSV_MONITOR_CONFIG:-${SCRIPT_DIR}/projects.yaml}"
# Set to /dev/stderr to log to the console only
LOG_FILE="${OSV_MONITOR_LOG_FILE:-${DATA_DIR}/logs/osv-monitor.log}"
LOCKFILE_RUN="${DATA_DIR}/.run.lock"
STATE_DIR="${DATA_DIR}/state"
REPORTS_DIR="${DATA_DIR}/reports"
REPOS_DIR="${DATA_DIR}/repos"
export OSV_MONITOR_DATA_DIR="${DATA_DIR}" OSV_MONITOR_CONFIG="${PROJECTS_YAML}" OSV_MONITOR_LOG_FILE="${LOG_FILE}"

mkdir -p "${STATE_DIR}" "${REPORTS_DIR}" "${REPOS_DIR}"
[[ "${LOG_FILE}" == /dev/* ]] || mkdir -p "$(dirname "${LOG_FILE}")"

# Prefer local bin/ copy; fall back to system PATH (useful on macOS for manual testing)
if [[ -x "${SCRIPT_DIR}/bin/osv-scanner" ]]; then
    OSV_BIN="${SCRIPT_DIR}/bin/osv-scanner"
elif command -v osv-scanner &>/dev/null; then
    OSV_BIN="$(command -v osv-scanner)"
else
    OSV_BIN="${SCRIPT_DIR}/bin/osv-scanner"  # will error clearly below
fi

log() {
    local line
    line="[$(date -u '+%Y-%m-%dT%H:%M:%SZ')] run: $*"
    echo "${line}"
    [[ "${LOG_FILE}" == /dev/* ]] || echo "${line}" >> "${LOG_FILE}"
}
LAST_ERROR=""
err() { LAST_ERROR="$*"; log "ERROR: $*"; }

html_escape() {
    local s="$1"
    s="${s//&/&amp;}"; s="${s//</&lt;}"; s="${s//>/&gt;}"
    printf '%s' "${s}"
}

# Send an operator alert to Telegram (HTML). Never fails the run.
operator_alert() {
    python3 "${SCRIPT_DIR}/parse_and_notify.py" --operator-alert "$1" \
        2>> "${LOG_FILE}" || true
}

# Single-instance guard — cross-platform (flock on Linux, mkdir fallback on macOS)
LOCKFILE_DIR="${LOCKFILE_RUN}.d"
LOCK_DIR_HELD=""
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
    LOCK_DIR_HELD=1
fi

# A run that stops with an error (missing scanner, unreadable config, …) still
# alerts on Telegram, as long as the Telegram credentials are available.
on_exit() {
    local rc=$?
    if [[ ${rc} -ne 0 && -n "${TELEGRAM_BOT_TOKEN:-}" && -n "${TELEGRAM_CHAT_ID:-}" ]]; then
        operator_alert "⚠️ osv-monitor: run failed (exit ${rc}): $(html_escape "${LAST_ERROR:-see the logs}")"
    fi
    if [[ -n "${LOCK_DIR_HELD}" ]]; then
        rmdir "${LOCKFILE_DIR}" 2>/dev/null || true
    fi
}
trap on_exit EXIT

# Load .env when present; otherwise the variables must already be in the environment.
ENV_FILE="${SCRIPT_DIR}/.env"
if [[ -f "${ENV_FILE}" ]]; then
    set -a
    # shellcheck source=/dev/null
    source "${ENV_FILE}"
    set +a
fi

# Validate required vars
for VAR in TELEGRAM_BOT_TOKEN TELEGRAM_CHAT_ID; do
    if [[ -z "${!VAR:-}" ]]; then
        err "Required env var ${VAR} is not set (in .env or the environment)"
        exit 1
    fi
done

if [[ ! -f "${PROJECTS_YAML}" ]]; then
    err "projects.yaml not found at ${PROJECTS_YAML}; create it from projects.yaml.example"
    exit 1
fi

log "=== OSV Monitor run started ==="

# Sync lockfiles. sync-lockfiles.sh writes one "name<TAB>reason" line per
# project it could not fetch (e.g. an expired token); they become one alert.
SYNC_FAILURES_FILE="${DATA_DIR}/.sync-failures"
: > "${SYNC_FAILURES_FILE}"
export OSV_MONITOR_SYNC_FAILURES="${SYNC_FAILURES_FILE}"
log "Syncing lockfiles..."
SYNC_RC=0
bash "${SCRIPT_DIR}/sync-lockfiles.sh" || SYNC_RC=$?
if [[ -s "${SYNC_FAILURES_FILE}" ]]; then
    err "$(wc -l < "${SYNC_FAILURES_FILE}" | tr -d ' ') project(s) failed to sync — continuing with available lockfiles"
    MSG="⚠️ osv-monitor: could not fetch the lockfiles of:"
    while IFS=$'\t' read -r FAILED_NAME FAILED_REASON; do
        MSG+=$'\n'"• <b>$(html_escape "${FAILED_NAME}")</b>: $(html_escape "${FAILED_REASON}")"
    done < "${SYNC_FAILURES_FILE}"
    MSG+=$'\n\n'"These projects are scanned from their last fetched copy, or skipped if there is none."
    operator_alert "${MSG}"
elif [[ ${SYNC_RC} -ne 0 ]]; then
    err "sync-lockfiles.sh failed (exit ${SYNC_RC}) — continuing with available lockfiles"
    operator_alert "⚠️ osv-monitor: lockfile sync failed (exit ${SYNC_RC}). Check the logs."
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

    # Capture the exit code without `set -e`: it used to be switched on here
    # and stayed on for every later project.
    OSV_RC=0
    "${OSV_BIN}" scan \
        "${LOCKFILE_ARGS[@]}" \
        --format json \
        > "${PROJECT_REPORT}" \
        2>> "${LOG_FILE}" || OSV_RC=$?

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
        --state-dir="${STATE_DIR}" \
        "${REPORT_ARGS[@]}" \
        ${NODE_VERSION_ARGS[@]+"${NODE_VERSION_ARGS[@]}"} \
        2>> "${LOG_FILE}"
fi

SUMMARY="run complete: ${TOTAL} projects, ${CLEAN} clean, ${WITH_FINDINGS} with findings, ${ERRORS} errors"
log "${SUMMARY}"
log "=== OSV Monitor run finished ==="
