# OSV Monitor

Scheduled CVE scanner for npm projects. Fetches `package-lock.json` from git, runs [OSV-Scanner](https://github.com/google/osv-scanner), and sends new HIGH/CRITICAL findings to Telegram.

## Architecture

```
systemd timer (07:30 UTC daily)
  → run-scan.sh
      → sync-lockfiles.sh   (git fetch lockfiles via HTTPS token)
      → osv-scanner --format json  (per project)
      → parse_and_notify.py (filter → dedup → Telegram)
```

State is persisted in `state/state.json` so each advisory alerts exactly once.

## Configuration files (not in git)

| File | Purpose |
|------|---------|
| `projects.yaml` | Which repos to scan — copy from `projects.yaml.example` and edit |
| `.env` | Secrets (git tokens, Telegram credentials) — copy from `.env.example` and edit |

Both files are instance-specific and gitignored. The repo only ships `*.example` templates.

## Initial server setup

```bash
sudo bash setup.sh
```

Then configure the two local-only files:

```bash
# 1. Projects inventory (what to scan)
sudo -u osv-monitor cp /opt/osv-monitor/projects.yaml.example /opt/osv-monitor/projects.yaml
sudo -u osv-monitor vi /opt/osv-monitor/projects.yaml

# 2. Secrets (git tokens + Telegram)
sudo -u osv-monitor vi /opt/osv-monitor/.env
# reference: /opt/osv-monitor/.env.example
```

## Running manually

```bash
# As the osv-monitor service user
sudo -u osv-monitor bash /opt/osv-monitor/run-scan.sh

# Dry-run (prints Telegram messages to stdout, sends nothing)
cd /opt/osv-monitor
source .env
python3 parse_and_notify.py \
  --projects-yaml=projects.yaml \
  --report=missive:reports/missive.json \
  --dry-run
```

## Adding a project

1. Open `projects.yaml` (instance-specific, not committed):
   ```bash
   vi /opt/osv-monitor/projects.yaml
   ```
2. Add a new entry under `projects:`:

```yaml
  # GitHub (token auto-detected from hostname → GITHUB_TOKEN in .env)
  - name: my-new-app
    git_url: https://github.com/your-org/my-new-app.git
    branch: main
    lockfiles:
      - package-lock.json
    enabled: true

  # GitLab (token auto-detected → GITLAB_TOKEN in .env)
  - name: my-gitlab-app
    git_url: https://gitlab.com/your-group/my-gitlab-app.git
    branch: main
    lockfiles:
      - package-lock.json
    enabled: true

  # Self-hosted: explicit token_env required
  - name: my-internal-app
    git_url: https://git.example.com/team/repo.git
    branch: main
    lockfiles:
      - package-lock.json
    token_env: GIT_TOKEN
    enabled: true
```

3. Test git access:

```bash
sudo -u osv-monitor bash /opt/osv-monitor/sync-lockfiles.sh
```

No restart needed — the timer picks it up on the next run.

## Changing the severity threshold

Edit `projects.yaml` — `defaults` section:

```yaml
defaults:
  severity_threshold_cvss: 7.0          # CVSS score floor
  severity_labels: [CRITICAL, HIGH]     # GHSA labels
```

Restart is not required; takes effect on next run.

## Checking timer status

```bash
systemctl list-timers osv-monitor.timer
journalctl -u osv-monitor.service -n 50
```

## Reading logs

```bash
tail -f /opt/osv-monitor/logs/osv-monitor.log
```

Each run ends with a one-line summary:

```
run complete: 3 projects, 2 clean, 1 with findings, 0 errors
```

## Rotating the GitHub token

1. Generate a new fine-grained PAT with **Contents: Read** on the three repos.
2. `sudo -u osv-monitor vi /opt/osv-monitor/.env` — update `GITHUB_TOKEN`.
3. The next scheduled run will use the new token automatically.

## Rotating the Telegram bot token

1. Revoke the old token via @BotFather (`/revoke`), get the new one.
2. `sudo -u osv-monitor vi /opt/osv-monitor/.env` — update `TELEGRAM_BOT_TOKEN`.

## Resetting dedup state (re-alert everything)

```bash
sudo -u osv-monitor truncate -s 0 /opt/osv-monitor/state/state.json
# or to reset a single project:
sudo -u osv-monitor python3 -c "
import json, pathlib
p = pathlib.Path('/opt/osv-monitor/state/state.json')
s = json.loads(p.read_text())
del s['missive']
p.write_text(json.dumps(s, indent=2))
"
```

## Upgrading OSV-Scanner

```bash
sudo -u osv-monitor OSV_VERSION=v2.x.y bash /opt/osv-monitor/install-osv-scanner.sh --update
```
