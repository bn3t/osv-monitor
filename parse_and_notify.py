#!/usr/bin/env python3
"""
OSV-Scanner v2 JSON parser, severity filter, deduplicator, and Telegram notifier.

Usage:
  parse_and_notify.py --projects-yaml=projects.yaml \
      --report=my-app:/opt/osv-monitor/reports/my-app.json \
      --report=my-other-app:/opt/osv-monitor/reports/my-other-app.json \
      [--node-version=my-app:24.22.1] \
      [--dry-run] [--notify-resolved]

  parse_and_notify.py --operator-alert "HTML message"  (send raw operator alert)
"""
import argparse
import html
import json
import math
import os
import re
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path


def _load_dotenv(env_path: Path) -> None:
    """Load KEY=VALUE pairs from a .env file into os.environ (won't override existing vars)."""
    if not env_path.exists():
        return
    with env_path.open() as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, _, value = line.partition("=")
            key = key.strip()
            value = value.strip().strip('"').strip("'")
            if key and key not in os.environ:
                os.environ[key] = value

_load_dotenv(Path(__file__).parent / ".env")

# ---------------------------------------------------------------------------
# CVSS vector → numeric base score (subset: handles V3.x vectors)
# ---------------------------------------------------------------------------

def _cvss3_base_score(vector: str) -> float | None:
    """Approximate CVSS v3 base score from vector string."""
    try:
        parts = vector.split("/")
        if not parts[0].startswith("CVSS:3"):
            return None
        m = {}
        for part in parts[1:]:
            k, v = part.split(":")
            m[k] = v

        AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
        AC = {"L": 0.77, "H": 0.44}
        PR_US = {"N": 0.85, "L": 0.62, "H": 0.27}
        PR_CS = {"N": 0.85, "L": 0.68, "H": 0.50}
        UI = {"N": 0.85, "R": 0.62}
        S = m.get("S", "U")
        PR_map = PR_CS if S == "C" else PR_US
        C_map = I_map = A_map = {"N": 0.0, "L": 0.22, "H": 0.56}

        av = AV.get(m.get("AV", "N"), 0.85)
        ac = AC.get(m.get("AC", "L"), 0.77)
        pr = PR_map.get(m.get("PR", "N"), 0.85)
        ui = UI.get(m.get("UI", "N"), 0.85)
        c = C_map.get(m.get("C", "N"), 0.0)
        i = I_map.get(m.get("I", "N"), 0.0)
        a = A_map.get(m.get("A", "N"), 0.0)

        exploitability = 8.22 * av * ac * pr * ui
        iss = 1 - (1 - c) * (1 - i) * (1 - a)

        if iss == 0:
            return 0.0

        if S == "U":
            impact = 6.42 * iss
        else:
            impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15

        if impact <= 0:
            return 0.0

        raw = min(10.0, impact + exploitability)
        # Ceiling to 1 decimal
        return math.ceil(raw * 10) / 10
    except (AttributeError, IndexError, TypeError, ValueError):
        # Malformed vector string — treat as "no numeric score available".
        return None


LABEL_SCORE = {"CRITICAL": 9.0, "HIGH": 7.0, "MODERATE": 4.0, "LOW": 0.1}


def _extract_severity(vuln: dict) -> tuple[float | None, str]:
    """Return (cvss_score, label) from a vulnerability dict."""
    score = None
    label = "UNKNOWN"

    # Try CVSS vectors
    for sev in vuln.get("severity", []):
        sev_score = sev.get("score", "")
        if sev_score.startswith("CVSS:"):
            computed = _cvss3_base_score(sev_score)
            if computed is not None:
                score = max(score or 0.0, computed)

    # Try database_specific severity label
    db_sev = (
        vuln.get("database_specific", {}).get("severity", "")
        or vuln.get("database_specific", {}).get("cvss_score", "")
    )
    if isinstance(db_sev, str) and db_sev.upper() in LABEL_SCORE:
        label = db_sev.upper()
        if score is None:
            score = LABEL_SCORE[label]
    elif isinstance(db_sev, (int, float)):
        score = max(score or 0.0, float(db_sev))

    # Derive label from score if still unknown
    if label == "UNKNOWN" and score is not None:
        if score >= 9.0:
            label = "CRITICAL"
        elif score >= 7.0:
            label = "HIGH"
        elif score >= 4.0:
            label = "MODERATE"
        else:
            label = "LOW"

    return score, label


def _version_key(version: str) -> tuple[int, ...]:
    """Numeric sort key for a dotted version ("24.9.0" < "24.13.0")."""
    return tuple(int(p) for p in re.findall(r"\d+", version.split("-")[0])[:3])


def _pick_fixed(fixed_versions: list[str], current: str) -> str | None:
    """Fixed version to report: the first fix after `current` on the same major
    line (Node advisories list a fix per release line), else the highest fix."""
    if not fixed_versions:
        return None
    cur = _version_key(current)
    same_line = [v for v in fixed_versions
                 if cur and _version_key(v)[:1] == cur[:1] and _version_key(v) > cur]
    return min(same_line, key=_version_key) if same_line else max(fixed_versions, key=_version_key)


def _is_node_runtime(finding: dict) -> bool:
    # node_engine.py feeds engines.node to OSV-Scanner as Bitnami's `node` package
    return finding.get("package_ecosystem") == "Bitnami" and finding.get("package_name") == "node"


# ---------------------------------------------------------------------------
# OSV JSON v2 parser
# ---------------------------------------------------------------------------

def parse_report(report_path: Path, project_name: str) -> list[dict]:
    """Parse OSV-Scanner v2 JSON; return list of finding dicts."""
    if not report_path.exists():
        return []
    try:
        with report_path.open() as f:
            data = json.load(f)
    except (json.JSONDecodeError, OSError) as e:
        print(f"WARNING: could not parse {report_path}: {e}", file=sys.stderr)
        return []

    findings = []
    seen_group_ids: set[str] = set()

    for result in data.get("results", []):
        for pkg_entry in result.get("packages", []):
            pkg = pkg_entry.get("package", {})
            pkg_name = pkg.get("name", "")
            pkg_version = pkg.get("version", "")
            pkg_ecosystem = pkg.get("ecosystem", "npm")
            # From the lockfile's dev/optional flags: ["dev"], ["dev", "optional"], or [] for prod
            dependency_groups: list[str] = pkg_entry.get("dependency_groups") or []

            vulns_by_id: dict[str, dict] = {
                v["id"]: v for v in pkg_entry.get("vulnerabilities", [])
            }

            for group in pkg_entry.get("groups", []):
                group_ids: list[str] = group.get("ids", [])
                if not group_ids:
                    continue

                primary_id = group_ids[0]
                all_ids = set(group_ids + group.get("aliases", []))

                # Skip if we've already emitted this group (across packages)
                if all_ids & seen_group_ids:
                    continue
                seen_group_ids |= all_ids

                # Aggregate severity across all vulns in this group
                best_score: float | None = None
                best_label = "UNKNOWN"
                aliases: list[str] = []
                fixed_versions: list[str] = []
                summary = ""

                for vid in group_ids:
                    vuln = vulns_by_id.get(vid, {})
                    sc, lb = _extract_severity(vuln)
                    if sc is not None and (best_score is None or sc > best_score):
                        best_score = sc
                        best_label = lb
                    aliases += vuln.get("aliases", [])
                    if not summary:
                        summary = vuln.get("summary", "")

                    # Extract fixed version from affected ranges
                    for affected in vuln.get("affected", []):
                        for rng in affected.get("ranges", []):
                            for event in rng.get("events", []):
                                fv = event.get("fixed")
                                if fv:
                                    fixed_versions.append(fv)

                # group max_severity numeric hint
                group_max = group.get("max_severity")
                if group_max is not None:
                    try:
                        gms = float(group_max)
                        if best_score is None or gms > best_score:
                            best_score = gms
                    except (ValueError, TypeError):
                        pass

                # Re-derive label if score updated
                if best_score is not None:
                    if best_score >= 9.0:
                        best_label = "CRITICAL"
                    elif best_score >= 7.0:
                        best_label = "HIGH"
                    elif best_score >= 4.0:
                        best_label = "MODERATE"
                    else:
                        best_label = "LOW"

                # Deduplicate aliases
                aliases = sorted(set(aliases) - set(group_ids))
                fixed_versions = sorted(set(fixed_versions), key=_version_key)

                findings.append({
                    "project": project_name,
                    "package_name": pkg_name,
                    "package_version": pkg_version,
                    "package_ecosystem": pkg_ecosystem,
                    "primary_id": primary_id,
                    "all_ids": sorted(all_ids),
                    "aliases": aliases,
                    "cvss_score": best_score,
                    "severity_label": best_label,
                    "fixed_versions": fixed_versions,
                    "fixed_version": _pick_fixed(fixed_versions, pkg_version),
                    "summary": summary,
                    "dependency_groups": dependency_groups,
                })

    return findings


# ---------------------------------------------------------------------------
# Severity filter
# ---------------------------------------------------------------------------

def passes_filter(finding: dict, threshold_cvss: float, severity_labels: list[str]) -> bool:
    sc = finding.get("cvss_score")
    label = finding.get("severity_label", "UNKNOWN")
    if sc is not None and sc >= threshold_cvss:
        return True
    if label in severity_labels:
        return True
    # Include UNKNOWN if no severity data at all (be safe)
    return label == "UNKNOWN" and sc is None


def is_skipped_dev_finding(finding: dict) -> bool:
    """Dev-only dependency finding that may be skipped. Malicious-package advisories
    (MAL-*) are never skipped: dev tools run at install and build time."""
    if "dev" not in finding.get("dependency_groups", []):
        return False
    return not any(fid.startswith("MAL-") for fid in finding["all_ids"])


# ---------------------------------------------------------------------------
# State management
# ---------------------------------------------------------------------------

def load_state(state_path: Path) -> dict:
    if state_path.exists():
        try:
            with state_path.open() as f:
                return json.load(f)
        except (json.JSONDecodeError, OSError):
            return {}
    return {}


def save_state(state_path: Path, state: dict) -> None:
    tmp = state_path.with_suffix(".tmp")
    with tmp.open("w") as f:
        json.dump(state, f, indent=2)
    os.replace(tmp, state_path)


def is_new_finding(finding: dict, state: dict) -> bool:
    project = finding["project"]
    alerted = state.get(project, {}).get("alerted", {})
    for fid in finding["all_ids"]:
        if fid in alerted:
            return False
    return True


def record_finding(finding: dict, state: dict) -> None:
    project = finding["project"]
    if project not in state:
        state[project] = {"alerted": {}}
    alerted = state[project]["alerted"]
    entry = {
        "first_seen": datetime.now(timezone.utc).isoformat(),
        "cvss": finding.get("cvss_score"),
        "severity": finding.get("severity_label"),
        "package": f"{finding['package_name']}@{finding['package_version']}",
    }
    if finding.get("fixed_version"):
        entry["fixed"] = finding["fixed_version"]
    for fid in finding["all_ids"]:
        alerted[fid] = entry


# ---------------------------------------------------------------------------
# Telegram sender
# ---------------------------------------------------------------------------

def _tg_request(bot_token: str, method: str, payload: dict, dry_run: bool) -> bool:
    if dry_run:
        print(f"[DRY RUN] Telegram {method}:\n{json.dumps(payload, indent=2)}")
        return True
    url = f"https://api.telegram.org/bot{bot_token}/{method}"
    body = json.dumps(payload).encode()
    req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            result = json.loads(resp.read())
            return result.get("ok", False)
    except urllib.error.HTTPError as e:
        body_err = e.read().decode(errors="replace")
        print(f"ERROR: Telegram HTTP {e.code}: {body_err}", file=sys.stderr)
        return False
    except (OSError, ValueError) as e:
        # Network failure (URLError subclasses OSError) or bad JSON in the reply.
        print(f"ERROR: Telegram request failed: {e}", file=sys.stderr)
        return False


TG_MAX_CHARS = 4096
SEVERITY_EMOJI = {"CRITICAL": "🔴", "HIGH": "🟠", "MODERATE": "🟡", "LOW": "🟢", "UNKNOWN": "⚪"}


def _format_finding(finding: dict) -> str:
    emoji = SEVERITY_EMOJI.get(finding["severity_label"], "⚪")
    project_display = html.escape(finding["project"].replace("-", " ").title())
    pkg = html.escape(f"{finding['package_name']}@{finding['package_version']}")
    primary = html.escape(finding["primary_id"])
    label = html.escape(finding["severity_label"])
    score_str = f" (CVSS {finding['cvss_score']:.1f})" if finding.get("cvss_score") is not None else ""
    osv_url = f"https://osv.dev/{html.escape(finding['primary_id'])}"

    if _is_node_runtime(finding):
        package_line = f"<b>Runtime:</b> Node.js {html.escape(finding['package_version'])} (engines.node)"
    else:
        package_line = f"<b>Package:</b> {pkg} ({html.escape(finding['package_ecosystem'])})"

    lines = [
        f"{emoji} <b>{project_display}</b> — new vulnerability",
        package_line,
        f"<b>Advisory:</b> {primary}",
    ]

    aliases = [a for a in finding.get("aliases", []) if a != finding["primary_id"]]
    if aliases:
        lines[-1] += f" ({html.escape(', '.join(aliases[:3]))})"

    lines.append(f"<b>Severity:</b> {label}{html.escape(score_str)}")

    if finding.get("fixed_version"):
        lines.append(f"<b>Fixed in:</b> {html.escape(finding['fixed_version'])}")
    else:
        lines.append("<b>Fixed in:</b> no fix available")

    if finding.get("summary"):
        lines.append(f"<i>{html.escape(finding['summary'][:120])}</i>")

    lines.append(f'<a href="{osv_url}">Details</a>')
    return "\n".join(lines)


def send_findings(findings: list[dict], bot_token: str, chat_id: str, dry_run: bool) -> bool:
    if not findings:
        return True

    messages: list[str] = []
    current_parts: list[str] = []
    current_len = 0

    for f in findings:
        block = _format_finding(f)
        # +2 for the separator "\n\n"
        needed = len(block) + (2 if current_parts else 0)
        if current_len + needed > TG_MAX_CHARS and current_parts:
            messages.append("\n\n".join(current_parts))
            current_parts = []
            current_len = 0
        current_parts.append(block)
        current_len += needed

    if current_parts:
        messages.append("\n\n".join(current_parts))

    ok = True
    for msg in messages:
        success = _tg_request(bot_token, "sendMessage", {
            "chat_id": chat_id,
            "text": msg,
            "parse_mode": "HTML",
            "disable_web_page_preview": True,
        }, dry_run)
        if not success:
            ok = False
        if not dry_run:
            time.sleep(0.5)  # Telegram rate limit courtesy pause
    return ok


def send_operator_alert(message: str, bot_token: str, chat_id: str, dry_run: bool) -> None:
    _tg_request(bot_token, "sendMessage", {
        "chat_id": chat_id,
        "text": message,
        "parse_mode": "HTML",
        "disable_web_page_preview": True,
    }, dry_run)


# ---------------------------------------------------------------------------
# Node.js end-of-life check
# ---------------------------------------------------------------------------

NODE_SCHEDULE_URL = "https://raw.githubusercontent.com/nodejs/Release/main/schedule.json"


def fetch_node_schedule() -> dict | None:
    """Node.js release schedule: {"v24": {"end": "2028-04-30", ...}, ...}."""
    try:
        with urllib.request.urlopen(NODE_SCHEDULE_URL, timeout=15) as resp:
            return json.loads(resp.read())
    except (OSError, ValueError) as e:
        print(f"WARNING: could not fetch Node.js release schedule: {e}", file=sys.stderr)
        return None


def check_node_eol(node_versions: list[tuple[str, str]], schedule: dict, state: dict,
                   today: str) -> list[str]:
    """Return one alert per (project, major line) newly past its end-of-life date,
    recording it in state so it is sent only once."""
    alerts = []
    for project, version in node_versions:
        major = f"v{version.split('.')[0]}"
        end = schedule.get(major, {}).get("end")
        if not end or today < end:
            continue
        alerted = state.setdefault(project, {"alerted": {}}).setdefault("node_eol_alerted", {})
        if major in alerted:
            print(f"KNOWN: [{project}] Node.js {major} end of life (already alerted, skipping)",
                  file=sys.stderr)
            continue
        alerted[major] = datetime.now(timezone.utc).isoformat()
        print(f"NEW: [{project}] Node.js {version} is end of life since {end}", file=sys.stderr)
        project_display = html.escape(project.replace("-", " ").title())
        alerts.append(
            f"⏳ <b>{project_display}</b> — Node.js end of life\n"
            f"<b>Runtime:</b> Node.js {html.escape(version)} (engines.node)\n"
            f"Node.js {html.escape(major)} reached end of life on {html.escape(end)} and "
            f"no longer receives security fixes. Upgrade to a supported release line."
        )
    return alerts


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main() -> int:
    parser = argparse.ArgumentParser(description="OSV-Scanner result notifier")
    data_dir = Path(os.environ.get("OSV_MONITOR_DATA_DIR") or Path(__file__).parent)
    parser.add_argument("--projects-yaml",
                        default=os.environ.get("OSV_MONITOR_CONFIG") or str(Path(__file__).parent / "projects.yaml"))
    parser.add_argument("--report", action="append", default=[], metavar="NAME:PATH",
                        help="Scan report in the form project-name:/path/to/report.json")
    parser.add_argument("--node-version", action="append", default=[], metavar="NAME:VERSION",
                        help="Pinned Node.js version (engines.node) to check for end of life")
    parser.add_argument("--state-dir", default=str(data_dir / "state"))
    parser.add_argument("--dry-run", action="store_true",
                        help="Print messages to stdout instead of sending to Telegram")
    parser.add_argument("--notify-resolved", action="store_true",
                        help="Also notify when a previously-alerted finding is no longer present")
    parser.add_argument("--operator-alert", metavar="HTML",
                        help="Send a raw operator alert message and exit")
    args = parser.parse_args()

    bot_token = os.environ.get("TELEGRAM_BOT_TOKEN", "")
    chat_id = os.environ.get("TELEGRAM_CHAT_ID", "")

    if not args.dry_run:
        missing = [v for v in ("TELEGRAM_BOT_TOKEN", "TELEGRAM_CHAT_ID") if not os.environ.get(v)]
        if missing:
            print(f"ERROR: missing env var(s): {', '.join(missing)}", file=sys.stderr)
            return 1

    # Operator alert shortcut
    if args.operator_alert:
        send_operator_alert(args.operator_alert, bot_token, chat_id, args.dry_run)
        return 0

    # Load config
    try:
        import yaml  # type: ignore
    except ImportError:
        import subprocess
        subprocess.check_call([sys.executable, "-m", "pip", "install", "--quiet", "pyyaml"])
        import yaml  # type: ignore

    with open(args.projects_yaml) as f:
        config = yaml.safe_load(f)

    defaults = config.get("defaults", {})
    threshold_cvss: float = float(defaults.get("severity_threshold_cvss", 7.0))
    severity_labels: list[str] = [s.upper() for s in defaults.get("severity_labels", ["CRITICAL", "HIGH"])]
    ignore_dev_default = bool(defaults.get("ignore_dev_dependencies", True))
    projects_by_name = {p["name"]: p for p in config.get("projects", []) if "name" in p}

    state_dir = Path(args.state_dir)
    state_dir.mkdir(parents=True, exist_ok=True)
    state_path = state_dir / "state.json"
    state = load_state(state_path)

    all_new_findings: list[dict] = []

    for report_arg in args.report:
        if ":" not in report_arg:
            print(f"WARNING: invalid --report argument (expected name:path): {report_arg}", file=sys.stderr)
            continue
        project_name, report_path_str = report_arg.split(":", 1)
        report_path = Path(report_path_str)

        findings = parse_report(report_path, project_name)
        filtered = [f for f in findings if passes_filter(f, threshold_cvss, severity_labels)]

        if projects_by_name.get(project_name, {}).get("ignore_dev_dependencies", ignore_dev_default):
            for finding in filtered:
                if is_skipped_dev_finding(finding):
                    print(f"SKIPPED (dev dependency): [{project_name}] {finding['primary_id']} "
                          f"{finding['package_name']}@{finding['package_version']} "
                          f"{finding['severity_label']}", file=sys.stderr)
            filtered = [f for f in filtered if not is_skipped_dev_finding(f)]

        new_findings = []
        for finding in filtered:
            if is_new_finding(finding, state):
                new_findings.append(finding)
                record_finding(finding, state)
                print(f"NEW: [{project_name}] {finding['primary_id']} "
                      f"{finding['package_name']}@{finding['package_version']} "
                      f"{finding['severity_label']} "
                      f"(CVSS {finding.get('cvss_score')})", file=sys.stderr)
            else:
                print(f"KNOWN: [{project_name}] {finding['primary_id']} (already alerted, skipping)",
                      file=sys.stderr)

        if args.notify_resolved:
            project_state = state.get(project_name, {}).get("alerted", {})
            current_ids = {fid for f in findings for fid in f["all_ids"]}
            for alerted_id in list(project_state.keys()):
                if alerted_id not in current_ids:
                    print(f"RESOLVED: [{project_name}] {alerted_id}", file=sys.stderr)
                    del project_state[alerted_id]
                    # Send a brief resolved note
                    send_operator_alert(
                        f"✅ <b>{html.escape(project_name)}</b>: {html.escape(alerted_id)} no longer detected",
                        bot_token, chat_id, args.dry_run,
                    )

        all_new_findings.extend(new_findings)

    node_versions = []
    for node_arg in args.node_version:
        if ":" not in node_arg:
            print(f"WARNING: invalid --node-version argument (expected name:version): {node_arg}",
                  file=sys.stderr)
            continue
        project_name, version = node_arg.split(":", 1)
        node_versions.append((project_name, version))

    if node_versions:
        schedule = fetch_node_schedule()
        if schedule is not None:
            today = datetime.now(timezone.utc).date().isoformat()
            for alert in check_node_eol(node_versions, schedule, state, today):
                send_operator_alert(alert, bot_token, chat_id, args.dry_run)

    # Send alerts for all new findings
    if all_new_findings:
        ok = send_findings(all_new_findings, bot_token, chat_id, args.dry_run)
        if not ok:
            send_operator_alert(
                "⚠️ osv-monitor: failed to deliver some Telegram alerts. Check logs.",
                bot_token, chat_id, args.dry_run,
            )
        # Persist state only after successful (or dry-run) send
        save_state(state_path, state)
        print(f"Alerted on {len(all_new_findings)} new finding(s). State updated.", file=sys.stderr)
    else:
        # Still save state in case resolved entries were removed
        save_state(state_path, state)
        print("No new findings above threshold.", file=sys.stderr)

    return 0


if __name__ == "__main__":
    sys.exit(main())
