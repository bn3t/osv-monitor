# OSV Monitor

Scheduled CVE scanner for npm projects. Fetches `package-lock.json` from git, runs [OSV-Scanner](https://github.com/google/osv-scanner), and sends new HIGH/CRITICAL findings to Telegram. The pinned Node.js runtime (`engines.node`) is checked too.

## Architecture

```
systemd timer (07:30 UTC daily)
  → run-scan.sh
      → sync-lockfiles.sh   (git fetch lockfiles via HTTPS token)
      → node_engine.py      (engines.node → CycloneDX SBOM, per project)
      → osv-scanner --format json  (lockfiles + Node SBOM, per project)
      → parse_and_notify.py (filter → dedup → Telegram)
```

State is persisted in `state/state.json` so each advisory alerts exactly once.

## Node.js runtime check

If a project pins its Node.js version in `package.json` (e.g. for Railpack):

```json
"engines": { "node": "24.22.1" }
```

npm copies it into `package-lock.json` (`packages[""].engines.node`), so no extra file is fetched. `node_engine.py` turns it into a one-component CycloneDX SBOM (`reports/<name>.node.cdx.json`, purl `pkg:bitnami/node@<version>`) that OSV-Scanner scans together with the lockfiles. OSV covers the Node.js runtime through Bitnami's `node` advisories, so these findings use the same severity filter, dedup and alert format as npm packages (shown as **Runtime: Node.js x.y.z**).

- Only exact versions are checked. A range such as `">=20"` is logged and skipped.
- Regenerate the lockfile (`npm install`) after changing `engines.node`, or the monitor sees the old value.
- When the pinned major line passes its end-of-life date ([Node.js release schedule](https://github.com/nodejs/Release/blob/main/schedule.json)), a one-time ⏳ alert is sent per project and major line.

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
  --report=my-app:reports/my-app.json \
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

## Dev dependencies

By default, findings in dev-only dependencies are not alerted. OSV-Scanner labels each package from the lockfile's `dev` / `devOptional` flags, and anything labelled `dev` is skipped and logged as `SKIPPED (dev dependency)`. Turn it off globally or per project:

```yaml
defaults:
  ignore_dev_dependencies: false   # alert on everything

projects:
  - name: my-app
    ignore_dev_dependencies: false  # this project only
```

- Malicious-package advisories (`MAL-*`) are always alerted, dev or not. Dev tools run on laptops and in CI at install and build time.
- `devOptional` packages (dev, and also an optional dependency of a production package) count as dev. npm does not install optional peers in production, but a true `optionalDependency` shared with dev tools would also be skipped.
- Skipped findings are not recorded in `state.json`, so switching the setting off alerts on them at the next run.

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

If a token expires or loses access, the run sends one ⚠️ alert that names each project it could not fetch and the reason, for example `fetch refused: GITHUB_TOKEN may have expired or lost access to the repo`. A project that was fetched before is then scanned from its last fetched copy, so its results may be out of date until the token is fixed. A lockfile path in `projects.yaml` that doesn't exist on the branch also triggers this alert. If a run stops with an error (for example, the scanner is missing), it sends a `run failed` alert.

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
del s['my-app']
p.write_text(json.dumps(s, indent=2))
"
```

## Upgrading OSV-Scanner

```bash
sudo -u osv-monitor OSV_VERSION=v2.x.y bash /opt/osv-monitor/install-osv-scanner.sh --update
```

Use v2.7.1 or later: older releases (e.g. v2.3.8) reject the `pkg:bitnami/node` SBOM, so the Node.js runtime check silently finds nothing.

## License

[MIT](LICENSE) © 2026 Bernard Niset
