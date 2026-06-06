#!/usr/bin/env bash
# Sparse-checkout only the configured lockfiles from each project's git remote.
# Reads projects.yaml; supports GitHub, GitLab, and self-hosted git forges via
# HTTPS token auth. Token env var is auto-detected from the hostname or set
# explicitly per-project via the `token_env` field in projects.yaml.
# Soft-fails per project so one broken repo doesn't abort the whole run.
set -uo pipefail
export GIT_TERMINAL_PROMPT=0

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Load .env if present (for manual/sudo invocations outside systemd)
if [[ -f "${SCRIPT_DIR}/.env" ]]; then
    set -a
    # shellcheck source=/dev/null
    source "${SCRIPT_DIR}/.env"
    set +a
fi
REPOS_DIR="${SCRIPT_DIR}/repos"
PROJECTS_YAML="${SCRIPT_DIR}/projects.yaml"
LOG_FILE="${SCRIPT_DIR}/logs/osv-monitor.log"

log() { echo "[$(date -u '+%Y-%m-%dT%H:%M:%SZ')] sync: $*" | tee -a "${LOG_FILE}"; }

if ! command -v python3 &>/dev/null; then
    log "ERROR: python3 required to parse projects.yaml"
    exit 1
fi

# Resolve which env var holds the token for a given git URL.
# Priority: explicit per-project token_env > hostname-based auto-detect.
# Auto-detect rules:
#   github.com          → GITHUB_TOKEN
#   gitlab.com or
#   any host with gitlab in the name → GITLAB_TOKEN
#   anything else       → GIT_TOKEN  (generic fallback)
resolve_token_env() {
    local git_url="$1"
    local explicit_token_env="${2:-}"
    if [[ -n "${explicit_token_env}" ]]; then
        echo "${explicit_token_env}"
        return
    fi
    local host
    host="$(echo "${git_url}" | sed -E 's|https?://([^/]+)/.*|\1|; s|git@([^:]+):.*|\1|')"
    case "${host}" in
        github.com|*.github.com)       echo "GITHUB_TOKEN" ;;
        gitlab.com|*gitlab*)           echo "GITLAB_TOKEN" ;;
        *)                             echo "GIT_TOKEN"    ;;
    esac
}

# Inject a token into an HTTPS URL using the oauth2 credential format,
# which is accepted by both GitHub and GitLab.
# SSH URLs are passed through unchanged (rely on ssh-agent / deploy key).
inject_token() {
    local git_url="$1"
    local token="$2"
    if [[ -n "${token}" && "${git_url}" == https://* ]]; then
        echo "https://oauth2:${token}@${git_url#https://}"
    else
        echo "${git_url}"
    fi
}

# Parse projects.yaml with Python (no yq dependency)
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

FAILED=0

while IFS= read -r project; do
    NAME="$(echo "${project}" | python3 -c "import sys,json; p=json.load(sys.stdin); print(p['name'])")"
    GIT_URL="$(echo "${project}" | python3 -c "import sys,json; p=json.load(sys.stdin); print(p['git_url'])")"
    BRANCH="$(echo "${project}" | python3 -c "import sys,json; p=json.load(sys.stdin); print(p.get('branch','main'))")"
    LOCKFILES="$(echo "${project}" | python3 -c "import sys,json; p=json.load(sys.stdin); print('\n'.join(p.get('lockfiles',['package-lock.json'])))")"
    TOKEN_ENV_OVERRIDE="$(echo "${project}" | python3 -c "import sys,json; p=json.load(sys.stdin); print(p.get('token_env',''))")"

    REPO_DIR="${REPOS_DIR}/${NAME}"

    # Resolve token
    TOKEN_ENV="$(resolve_token_env "${GIT_URL}" "${TOKEN_ENV_OVERRIDE}")"
    TOKEN="${!TOKEN_ENV:-}"

    if [[ -z "${TOKEN}" && "${GIT_URL}" == https://* ]]; then
        log "ERROR: ${TOKEN_ENV} is not set; cannot clone ${NAME} over HTTPS without a token"
        FAILED=$((FAILED + 1))
        continue
    fi

    AUTH_URL="$(inject_token "${GIT_URL}" "${TOKEN}")"

    log "Syncing ${NAME} (branch: ${BRANCH}, auth: ${TOKEN_ENV:-none})..."

    if [[ ! -d "${REPO_DIR}/.git" ]]; then
        log "  Cloning ${NAME} (sparse, depth 1)..."
        if ! git clone \
            --filter=blob:none \
            --no-checkout \
            --depth 1 \
            --branch "${BRANCH}" \
            "${AUTH_URL}" \
            "${REPO_DIR}" >> "${LOG_FILE}" 2>&1; then
            log "ERROR: clone failed for ${NAME}"
            FAILED=$((FAILED + 1))
            continue
        fi
        git -C "${REPO_DIR}" sparse-checkout init --cone >> "${LOG_FILE}" 2>&1
        SPARSE_PATHS=()
        while IFS= read -r lf; do
            SPARSE_PATHS+=("${lf}")
        done <<< "${LOCKFILES}"
        git -C "${REPO_DIR}" sparse-checkout set "${SPARSE_PATHS[@]}" >> "${LOG_FILE}" 2>&1
        git -C "${REPO_DIR}" checkout >> "${LOG_FILE}" 2>&1
    else
        log "  Fetching ${NAME}..."
        # Refresh the remote URL so a rotated token takes effect immediately
        git -C "${REPO_DIR}" remote set-url origin "${AUTH_URL}" >> "${LOG_FILE}" 2>&1
        if ! git -C "${REPO_DIR}" fetch --depth 1 origin "${BRANCH}" >> "${LOG_FILE}" 2>&1; then
            log "ERROR: fetch failed for ${NAME}"
            FAILED=$((FAILED + 1))
            continue
        fi
        if ! git -C "${REPO_DIR}" reset --hard "origin/${BRANCH}" >> "${LOG_FILE}" 2>&1; then
            log "ERROR: reset failed for ${NAME}"
            FAILED=$((FAILED + 1))
            continue
        fi
    fi

    # Verify lockfiles exist after sync
    while IFS= read -r lf; do
        if [[ ! -f "${REPO_DIR}/${lf}" ]]; then
            log "WARNING: lockfile not found after sync: ${REPO_DIR}/${lf}"
        else
            log "  OK: ${lf}"
        fi
    done <<< "${LOCKFILES}"

done < <(echo "${PROJECTS_JSON}" | python3 -c "
import sys, json
for p in json.load(sys.stdin):
    print(json.dumps(p))
")

exit "${FAILED}"
