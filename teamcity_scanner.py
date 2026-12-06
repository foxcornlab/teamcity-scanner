#!/usr/bin/env python3
"""Detection-only triage for JetBrains TeamCity CVE-2026-136858.

`CVE-2026-136858` is an authentication bypass during build-agent
registration in TeamCity On-Premises (`CWE-639`, `CVSS 3.1 9.1`,
`AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N`). An unauthenticated attacker
who can reach the server over `HTTP(S)` can impersonate an existing
authorized build agent, intercept the builds assigned to it, read
the secrets those builds carry, and tamper with build results and
artifacts. `JetBrains` disclosed it on `2 Dec 2026`; researcher
`Jiawei Guo` reported it privately on `24 Nov 2026`. `watchTowr`
observed exploitation attempts against its `Attacker Eye` honeypots
on `3 Dec 2026`, one day after disclosure. All TeamCity
On-Premises versions are affected; the fix is in `2026.1.7`,
`2026.2.3` and `2026.3`, and a security patch plugin covers
`2021.2` and later. TeamCity Cloud is patched by the vendor.

This tool grades a TeamCity version against those three fixed
releases, reads the version out of a local install's server log,
fingerprints a live server from its login page with plain `GET`s,
and hunts a server log for the takeover-attempt line the `JetBrains`
advisory names. Nothing here registers an agent, sends an agent
token, posts a form, or sends a payload of any kind.

Exit codes: `0` patched / not affected / mitigated / no hits,
`1` vulnerable or takeover-attempt lines found, `2` unknown,
`3` usage error.
"""

import argparse
import gzip
import json
import os
import re
import socket
import ssl
import sys
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urlparse

VERSION = "1.0.0"
CVE = "CVE-2026-136858"
CVSS = "9.1"

# (year, minor) -> first patched patch number on that line.
FIXED_FLOORS = {(2026, 1): 7, (2026, 2): 3, (2026, 3): 0}
# The security patch plugin covers TeamCity 2021.2 and later only.
PLUGIN_MIN_VERSION = (2021, 2, 0)
# TeamCity switched to year-based versions at 2017.1; anything with a
# first component below 2017 is a legacy 9.x / 10.x style version.
YEAR_VERSION_START = 2017

# The advisory's takeover-attempt line in teamcity-server.log.
# Entries with an empty token ("") are expected and are not evidence
# of anything; only a non-empty token counts.
IOC_RE = re.compile(
    r'of the existing agent, but different authorization token "([^"]*)"'
)
STARTUP_VERSION_RE = re.compile(
    r"TeamCity version:\s*(\d+(?:\.\d+){1,2})\s*\(build\s+(\d+)\)"
)
# The login page carries the version in its footer/title, e.g.
# "TeamCity 2026.1.6 (build 123456)".
LOGIN_VERSION_RE = re.compile(r"TeamCity\s+(\d{4}\.\d+(?:\.\d+)?)")

DEFAULT_LOG_PATHS = [
    "/opt/TeamCity/logs/teamcity-server.log",
    "/opt/teamcity/logs/teamcity-server.log",
    os.path.expanduser("~/TeamCity/logs/teamcity-server.log"),
    r"C:\ProgramData\JetBrains\TeamCity\logs\teamcity-server.log",
]

USER_AGENT = "teamcity-scanner/%s (detection-only version check)" % VERSION


class Version:
    """A parsed TeamCity version: year.minor[.patch].

    `explicit_patch` is False for a bare `2026.1` style string, which
    cannot be graded on the 2026.1 / 2026.2 lines because the patch
    number is the whole question there. `legacy` is True for the
    pre-2017 `9.x` / `10.x` numbering.
    """

    def __init__(self, text):
        self.text = text.strip()
        parts = self.text.split(".")
        self.numbers = [int(p) for p in parts]
        self.legacy = self.numbers[0] < YEAR_VERSION_START
        self.explicit_patch = len(parts) >= 3
        while len(self.numbers) < 3:
            self.numbers.append(0)
        self.tuple = tuple(self.numbers[:3])

    def __str__(self):
        return self.text

    def line(self):
        return self.tuple[:2]


def parse_version(text):
    """Parse a version string, or return None if it is not one."""
    if not text:
        return None
    match = re.search(r"(\d+(?:\.\d+){1,2})", text.strip())
    if not match:
        return None
    try:
        return Version(match.group(1))
    except ValueError:
        return None


def grade_version(version, patch_plugin=False):
    """Grade a parsed version against the fixed releases.

    Returns (verdict, reason). Verdicts: PATCHED, VULNERABLE,
    MITIGATED, UNKNOWN. MITIGATED means the version is below a
    fixed release but the operator asserts the JetBrains security
    patch plugin is installed.
    """
    if version is None:
        return "UNKNOWN", "no version to grade"
    if version.legacy:
        return (
            "VULNERABLE",
            "%s is a pre-2017 legacy release; every On-Premises "
            "version before 2026.1.7 / 2026.2.3 / 2026.3 is "
            "affected, and the patch plugin does not cover "
            "releases before 2021.2, so this server must upgrade"
            % version,
        )
    floor = FIXED_FLOORS.get(version.line())
    if floor is not None:
        if version.line() == (2026, 3):
            # 2026.3 is itself the fixed release; any 2026.3.x is
            # at or past it.
            return (
                "PATCHED",
                "%s is at or past the fixed 2026.3 release"
                % version,
            )
        if not version.explicit_patch:
            return (
                "UNKNOWN",
                "bare version %s has no patch number; 2026.1.7 "
                "and 2026.2.3 are the fixed releases on these "
                "lines, so a bare %s cannot be graded"
                % (version, version),
            )
        if version.tuple[2] >= floor:
            return (
                "PATCHED",
                "%s is at or past the fixed release %d.%d.%d"
                % (version, version.tuple[0], version.tuple[1], floor),
            )
        reason = (
            "%s is below the fixed release %d.%d.%d on its line; "
            "upgrade to %d.%d.%d, 2026.2.3 or 2026.3"
            % (
                version,
                version.tuple[0],
                version.tuple[1],
                floor,
                version.tuple[0],
                version.tuple[1],
                floor,
            )
        )
        return _plugin_or_vulnerable(version, reason, patch_plugin)
    if version.line() > (2026, 3):
        return (
            "PATCHED",
            "%s is on a later release line than 2026.3, which "
            "shipped with the fix" % version,
        )
    reason = (
        "%s is below the fixed releases 2026.1.7 / 2026.2.3 / "
        "2026.3; upgrade to 2026.3, or install the security "
        "patch plugin (2021.2 and later)" % version
    )
    return _plugin_or_vulnerable(version, reason, patch_plugin)


def _plugin_or_vulnerable(version, reason, patch_plugin):
    if not patch_plugin:
        return "VULNERABLE", reason
    if version.tuple < PLUGIN_MIN_VERSION:
        return (
            "VULNERABLE",
            "%s; the security patch plugin covers 2021.2 and "
            "later only, so --patch-plugin does not apply to "
            "this version" % reason,
        )
    return (
        "MITIGATED",
        "%s; graded MITIGATED because the operator asserts the "
        "JetBrains security patch plugin for %s is installed. "
        "The plugin fixes only this CVE, so still upgrade to a "
        "fixed release for the other fixes it carries"
        % (reason, CVE),
    )


def is_cloud_host(hostname):
    """TeamCity Cloud instances live under *.teamcity.com and are
    patched by the vendor whatever version they report."""
    return hostname.lower().endswith(".teamcity.com")


def extract_login_version(html):
    """Pull the version string off a TeamCity login page, if shown."""
    match = LOGIN_VERSION_RE.search(html or "")
    return match.group(1) if match else None


def looks_like_teamcity(html, headers):
    """Best-effort product fingerprint from a fetched page."""
    markers = 0
    if headers.get("TeamCity-Node-Id"):
        markers += 1
    body = html or ""
    if "TeamCity" in body:
        markers += 1
    if "login" in body.lower() and "teamcity" in body.lower():
        markers += 1
    return markers >= 2


def http_get(url, timeout=10, insecure=False):
    """One plain GET. Returns (status, headers, body) or raises."""
    context = None
    if insecure:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(
            request, timeout=timeout, context=context
        ) as response:
            return (
                response.status,
                dict(response.headers),
                response.read().decode("utf-8", "replace"),
            )
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers), exc.read().decode("utf-8", "replace")
    except (urllib.error.URLError, socket.timeout, OSError) as exc:
        raise ConnectionError(str(exc)) from exc


def probe_url(base_url, timeout=10, insecure=False, patch_plugin=False,
              cloud=False):
    """Fingerprint a live TeamCity server from its login page.

    Two plain GETs only: `/login.html` for the version, then
    `/app/agents` just to note whether the agent endpoint answers
    from this network position. No agent registration, no token,
    no POST, no payload.
    """
    base = base_url.rstrip("/")
    hostname = urlparse(base).hostname or ""
    result = {"url": base_url, "hostname": hostname}
    if cloud or is_cloud_host(hostname):
        result["verdict"] = "NOT-AFFECTED"
        result["reason"] = (
            "%s is a TeamCity Cloud instance; JetBrains patched "
            "Cloud on 2 Dec 2026 and no customer action is needed"
            % hostname
        )
        return result
    try:
        status, headers, body = http_get(
            base + "/login.html", timeout=timeout, insecure=insecure
        )
    except ConnectionError as exc:
        result["verdict"] = "UNKNOWN"
        result["reason"] = "could not reach %s: %s" % (base, exc)
        return result
    result["login_status"] = status
    if status != 200:
        # A 401 here still proves a TeamCity-shaped server in some
        # setups; anything else is not enough to call it TeamCity.
        result["verdict"] = "UNKNOWN"
        result["reason"] = (
            "%s/login.html answered HTTP %d; no version disclosed"
            % (base, status)
        )
        return result
    version_text = extract_login_version(body)
    if not looks_like_teamcity(body, headers):
        result["verdict"] = "UNKNOWN"
        result["reason"] = (
            "%s does not look like a TeamCity login page" % base
        )
        return result
    if version_text is None:
        # Confirm it really is TeamCity before calling it hidden:
        # /app/rest/server answers 401 when auth is required.
        try:
            rest_status, _, _ = http_get(
                base + "/app/rest/server", timeout=timeout,
                insecure=insecure,
            )
            result["rest_status"] = rest_status
        except ConnectionError:
            result["rest_status"] = None
        result["verdict"] = "UNKNOWN"
        result["reason"] = (
            "TeamCity login page at %s does not disclose a "
            "version; grade it locally from teamcity-server.log"
            % base
        )
        return result
    version = parse_version(version_text)
    result["version"] = version_text
    verdict, reason = grade_version(version, patch_plugin)
    result["verdict"] = verdict
    result["reason"] = reason
    result["agents_endpoint"] = agents_endpoint_reachable(
        base, timeout=timeout, insecure=insecure
    )
    return result


def agents_endpoint_reachable(base, timeout=10, insecure=False):
    """Whether GET /app/agents answers from this network position.

    Informational only: it shows the agent endpoint is reachable,
    which is the precondition the advisory's reverse-proxy
    mitigation addresses. It is a plain GET with no parameters, so
    it registers no agent and sends no token.
    """
    try:
        status, _, _ = http_get(
            base + "/app/agents", timeout=timeout, insecure=insecure
        )
        return {"reachable": True, "http_status": status}
    except ConnectionError as exc:
        return {"reachable": False, "error": str(exc)}


def read_version_from_log_file(path):
    """Read the version off a teamcity-server.log startup line.

    Returns (version_text, build) or (None, None). The newest
    startup line wins: the log restarts on every server start, so
    the last one is the running version.
    """
    version_text = None
    build = None
    opener = gzip.open if str(path).endswith(".gz") else open
    with opener(path, "rt", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            match = STARTUP_VERSION_RE.search(line)
            if match:
                version_text, build = match.group(1), match.group(2)
    return version_text, build


def find_server_log(local_dir):
    """Locate teamcity-server.log under a TeamCity install or data dir."""
    root = Path(local_dir)
    if root.is_file():
        return root
    for candidate in (
        root / "logs" / "teamcity-server.log",
        root / "teamcity-server.log",
    ):
        if candidate.is_file():
            return candidate
    return None


def grade_local(local_dir=None, patch_plugin=False):
    """Grade a local install from its server log."""
    result = {}
    if local_dir:
        log_path = find_server_log(local_dir)
        if log_path is None:
            result["verdict"] = "UNKNOWN"
            result["reason"] = (
                "no teamcity-server.log found under %s "
                "(looked in logs/ and the directory itself)"
                % local_dir
            )
            return result
    else:
        log_path = None
        for candidate in DEFAULT_LOG_PATHS:
            if os.path.isfile(candidate):
                log_path = Path(candidate)
                break
        if log_path is None:
            result["verdict"] = "UNKNOWN"
            result["reason"] = (
                "no teamcity-server.log found in the usual "
                "locations; pass --local-dir"
            )
            return result
    result["log"] = str(log_path)
    version_text, build = read_version_from_log_file(log_path)
    if version_text is None:
        result["verdict"] = "UNKNOWN"
        result["reason"] = (
            "no 'TeamCity version: X (build N)' startup line in %s"
            % log_path
        )
        return result
    result["version"] = version_text
    result["build"] = build
    version = parse_version(version_text)
    verdict, reason = grade_version(version, patch_plugin)
    result["verdict"] = verdict
    result["reason"] = reason
    return result


def hunt_log_file(path):
    """Hunt one log file for the advisory's takeover-attempt line.

    Returns (attempts, empty_token_lines): attempts are
    (line_number, line) pairs with a non-empty token; the empty
    token lines are counted separately and disregarded, as the
    advisory says they are expected.
    """
    attempts = []
    empty = 0
    opener = gzip.open if str(path).endswith(".gz") else open
    with opener(path, "rt", encoding="utf-8", errors="replace") as handle:
        for number, line in enumerate(handle, start=1):
            match = IOC_RE.search(line)
            if match:
                if match.group(1):
                    attempts.append((number, line.rstrip("\n")))
                else:
                    empty += 1
    return attempts, empty


def hunt_log_dir(log_dir):
    """Hunt every teamcity-server.log* file in a directory."""
    root = Path(log_dir)
    files = sorted(root.glob("teamcity-server.log*"))
    if not files:
        return None, 0, 0
    all_attempts = []
    empty_total = 0
    for path in files:
        try:
            attempts, empty = hunt_log_file(path)
        except OSError:
            continue
        empty_total += empty
        for number, line in attempts:
            all_attempts.append((str(path), number, line))
    return all_attempts, empty_total, len(files)


def grade_inventory(entries, timeout=10, insecure=False,
                    patch_plugin=False):
    """Grade a fleet JSON list. Each entry has a host plus one of
    url / version / local_dir / log."""
    results = []
    for entry in entries:
        host = entry.get("host") or entry.get("url") or "?"
        result = {"host": host}
        if "url" in entry:
            probed = probe_url(
                entry["url"], timeout=timeout, insecure=insecure,
                patch_plugin=patch_plugin,
            )
            result.update(probed)
        elif "version" in entry:
            version = parse_version(entry["version"])
            verdict, reason = grade_version(version, patch_plugin)
            result["version"] = entry["version"]
            result["verdict"] = verdict
            result["reason"] = reason
        elif "local_dir" in entry:
            graded = grade_local(
                entry["local_dir"], patch_plugin=patch_plugin
            )
            result.update(graded)
        elif "log" in entry:
            attempts, empty = hunt_log_file(entry["log"])
            result["verdict"] = "VULNERABLE" if attempts else "UNKNOWN"
            result["attempts"] = [
                {"line": n, "text": t} for n, t in attempts
            ]
            result["empty_token_lines"] = empty
            result["reason"] = (
                "%d takeover-attempt line(s) in %s"
                % (len(attempts), entry["log"])
                if attempts
                else "no takeover-attempt lines in %s" % entry["log"]
            )
        else:
            result["verdict"] = "UNKNOWN"
            result["reason"] = (
                "entry needs one of url / version / local_dir / log"
            )
        results.append(result)
    return results


ADVISORY = """\
%(cve)s — JetBrains TeamCity On-Premises authentication bypass
(CWE-639), CVSS 3.1 %(cvss)s, disclosed 2 Dec 2026.
Unauthenticated attackers who can reach the server can impersonate
an authorized build agent, intercept its builds, read build
secrets and tamper with results and artifacts. watchTowr observed
exploitation attempts on 3 Dec 2026; agent IDs start at "1", so
guessing an active agent ID is no real barrier.
Fixed in 2026.1.7, 2026.2.3 and 2026.3. A security patch plugin
covers 2021.2 and later (auto-install from 2026.2.2 when enabled).
TeamCity Cloud is patched by the vendor.
Log check (teamcity-server.log): search for
  of the existing agent, but different authorization token "<token>"
A non-empty token may indicate a takeover attempt; empty tokens
are expected and can be disregarded.
Not in CISA KEV as of 6 Dec 2026. No public Nuclei template found
for this CVE (canonical path 404, checked 6 Dec 2026).
""" % {"cve": CVE, "cvss": CVSS}


def render(result, as_json=False):
    """Render one result as text or JSON."""
    if as_json:
        return json.dumps(result, indent=2, sort_keys=True)
    lines = []
    for key in ("host", "url", "hostname", "version", "build", "log"):
        if result.get(key):
            lines.append("%s: %s" % (key, result[key]))
    lines.append("verdict: %s" % result.get("verdict", "UNKNOWN"))
    if result.get("reason"):
        lines.append("reason: %s" % result["reason"])
    if result.get("agents_endpoint"):
        info = result["agents_endpoint"]
        if info.get("reachable"):
            lines.append(
                "note: /app/agents answers from here "
                "(HTTP %s); restrict it to agent IPs per the "
                "advisory if this server is exposed"
                % info.get("http_status")
            )
        else:
            lines.append("note: /app/agents not reachable from here")
    if result.get("attempts") is not None:
        lines.append("takeover attempts: %d" % len(result["attempts"]))
        for attempt in result["attempts"]:
            if isinstance(attempt, dict):
                where = attempt.get("file", "")
                lines.append("  %sline %s: %s" % (
                    (where + ":") if where else "",
                    attempt["line"], attempt["text"]))
            else:
                lines.append("  %s:%s: %s" % attempt)
    if result.get("empty_token_lines"):
        lines.append(
            "empty-token lines (expected, disregarded): %d"
            % result["empty_token_lines"]
        )
    return "\n".join(lines)


def exit_code_for(verdict):
    return {
        "PATCHED": 0,
        "NOT-AFFECTED": 0,
        "MITIGATED": 0,
        "VULNERABLE": 1,
        "UNKNOWN": 2,
    }.get(verdict, 2)


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Detection-only triage for TeamCity %s." % CVE
    )
    parser.add_argument("--version", help="grade a version string")
    parser.add_argument("--version-file", help="read a version from a file")
    parser.add_argument("--local", action="store_true",
                        help="grade the install on this host")
    parser.add_argument("--local-dir",
                        help="TeamCity install or data directory")
    parser.add_argument("--log", help="hunt one teamcity-server.log file")
    parser.add_argument("--log-dir",
                        help="hunt every teamcity-server.log* in a dir")
    parser.add_argument("--url", help="probe a live TeamCity base URL")
    parser.add_argument("--inventory-json", help="grade a fleet JSON file")
    parser.add_argument("--patch-plugin", action="store_true",
                        help="assert the JetBrains security patch "
                             "plugin is installed (2021.2+)")
    parser.add_argument("--cloud", action="store_true",
                        help="treat the target as TeamCity Cloud")
    parser.add_argument("--insecure", action="store_true",
                        help="skip TLS verification for --url")
    parser.add_argument("--timeout", type=int, default=10,
                        help="HTTP timeout in seconds (default 10)")
    parser.add_argument("--list", action="store_true",
                        help="print the advisory summary and exit")
    parser.add_argument("--json", action="store_true",
                        help="machine-readable output")
    args = parser.parse_args(argv)

    if args.list:
        print(ADVISORY)
        return 0

    results = []
    if args.version or args.version_file:
        text = args.version
        if args.version_file:
            text = Path(args.version_file).read_text(
                encoding="utf-8", errors="replace"
            ).strip()
        version = parse_version(text)
        if version is None:
            print("could not parse a version from: %s" % text,
                  file=sys.stderr)
            return 3
        verdict, reason = grade_version(version, args.patch_plugin)
        results.append({"version": text, "verdict": verdict,
                        "reason": reason})
    if args.local or args.local_dir:
        results.append(grade_local(args.local_dir, args.patch_plugin))
    if args.url:
        results.append(probe_url(
            args.url, timeout=args.timeout, insecure=args.insecure,
            patch_plugin=args.patch_plugin, cloud=args.cloud,
        ))
    if args.log:
        attempts, empty = hunt_log_file(args.log)
        results.append({
            "log": args.log,
            "verdict": "VULNERABLE" if attempts else "UNKNOWN",
            "attempts": [{"line": n, "text": t} for n, t in attempts],
            "empty_token_lines": empty,
            "reason": (
                "%d takeover-attempt line(s) in %s"
                % (len(attempts), args.log)
                if attempts
                else "no takeover-attempt lines in %s; version "
                     "grade still needed" % args.log
            ),
        })
    if args.log_dir:
        attempts, empty, files = hunt_log_dir(args.log_dir)
        if attempts is None:
            results.append({
                "verdict": "UNKNOWN",
                "reason": "no teamcity-server.log* files in %s"
                          % args.log_dir,
            })
        else:
            results.append({
                "log_dir": args.log_dir,
                "verdict": "VULNERABLE" if attempts else "UNKNOWN",
                "attempts": [
                    {"file": f, "line": n, "text": t}
                    for f, n, t in attempts
                ],
                "empty_token_lines": empty,
                "reason": (
                    "%d takeover-attempt line(s) across %d log file(s)"
                    % (len(attempts), files)
                    if attempts
                    else "no takeover-attempt lines in %d log file(s)"
                         % files
                ),
            })
    if args.inventory_json:
        try:
            entries = json.loads(Path(args.inventory_json).read_text(
                encoding="utf-8"))
        except (OSError, ValueError) as exc:
            print("could not read inventory: %s" % exc, file=sys.stderr)
            return 3
        results.extend(grade_inventory(
            entries, timeout=args.timeout, insecure=args.insecure,
            patch_plugin=args.patch_plugin,
        ))

    if not results:
        parser.print_usage(sys.stderr)
        print("nothing to grade: pass --version, --local, --url, "
              "--log or --inventory-json", file=sys.stderr)
        return 3

    worst = 0
    for result in results:
        print(render(result, args.json))
        print()
        worst = max(worst, exit_code_for(result.get("verdict", "UNKNOWN")))
    return worst


if __name__ == "__main__":
    sys.exit(main())
