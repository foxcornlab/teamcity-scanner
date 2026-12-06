# `teamcity-scanner`

Detection-only triage for `JetBrains TeamCity` `CVE-2026-136858` — an authentication bypass during build-agent registration, `CVSS 3.1 9.1`, disclosed `2 Dec 2026`. An unauthenticated attacker who can reach a `TeamCity On-Premises` server over `HTTP(S)` can impersonate an existing authorized build agent, intercept the builds assigned to it, read the secrets those builds carry, and tamper with build results and artifacts. Downstream builds that consume those artifacts can then run attacker-supplied code. `watchTowr` observed exploitation attempts against its `Attacker Eye` honeypots on `3 Dec 2026`, one day after disclosure. Grades your server against the three fixed releases (`2026.1.7`, `2026.2.3`, `2026.3`), reads the version out of a local install's server log, fingerprints a live server from its login page with plain `GET`s, and hunts the server log for the takeover-attempt line the `JetBrains` advisory names. Nothing here registers an agent, sends an agent token, posts a form, or sends a payload of any kind.

## `What it checks`

| `Field` | `Value` |
| --- | --- |
| `Flaw` | `CVE-2026-136858` — authentication bypass during agent registration (`CWE-639`), reported by `Jiawei Guo` (`24 Nov 2026`, private report) |
| `CVSS` | `9.1` (`CVSS 3.1`, `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N`) — `JetBrains` CNA record, published `2 Dec 2026 21:18 UTC` |
| `Affected` | Every `TeamCity On-Premises` version before `2026.3`, `2026.2.3` and `2026.1.7` |
| `Fixed` | `2026.1.7`, `2026.2.3`, `2026.3`; security patch plugin covers `2021.2` and later (auto-install from `2026.2.2` when enabled) |
| `Exploitation` | `watchTowr` observed attempts `3 Dec 2026`; not in `CISA KEV` as of `6 Dec 2026` |
| `Cloud` | `TeamCity Cloud` patched by the vendor, no customer action needed |

## `Usage`

```bash
# grade a version string
python3 teamcity_scanner.py --version "2026.1.6"
python3 teamcity_scanner.py --version "2026.1.7 (build 123789)"

# a local install: version from the teamcity-server.log startup line
python3 teamcity_scanner.py --local-dir /opt/TeamCity

# the install on this host (usual /opt locations)
python3 teamcity_scanner.py --local

# a live server: one plain GET of the login page, which discloses
# the version in its footer; plus a plain GET of /app/agents that
# only notes whether the agent endpoint answers from here
python3 teamcity_scanner.py --url http://ci.example.com:8111

# hunt the server log for the advisory's takeover-attempt line
python3 teamcity_scanner.py --log /opt/TeamCity/logs/teamcity-server.log
python3 teamcity_scanner.py --log-dir /opt/TeamCity/logs

# the patch plugin is installed on this 2026.1.6 server, so grade
# it MITIGATED instead of VULNERABLE (plugin covers 2021.2+ only)
python3 teamcity_scanner.py --version "2026.1.6" --patch-plugin

# a whole fleet at once
python3 teamcity_scanner.py --inventory-json fleet.json

# machine output / the advisory summary
python3 teamcity_scanner.py --version "2026.1.6" --json
python3 teamcity_scanner.py --list
```

`--url` does two plain `GET`s. First it fetches `/login.html` and reads the version from the page footer (`TeamCity 2026.1.6 (build 123456)`), the same string `Shodan` and the public fingerprint guides read. If the page is `TeamCity` but shows no version, it checks `/app/rest/server` (which answers `401` when auth is required) to confirm the product, then grades `UNKNOWN` and says to grade locally. Then it `GET`s `/app/agents` with no parameters — it registers nothing and sends no token — only to note whether the agent endpoint answers from your network position, which is the precondition the advisory's reverse-proxy mitigation addresses. `--local-dir` reads the newest `TeamCity version: X (build N)` startup line from `logs/teamcity-server.log`, because the log restarts on every server start and the last line is the running version. `--log` / `--log-dir` grep for the advisory's line, `of the existing agent, but different authorization token "<token>"`, and flag only non-empty tokens; empty-token lines are counted and disregarded, as the advisory says they are expected.

Exit codes: `0` patched / not affected / mitigated / no hits, `1` vulnerable or takeover-attempt lines found, `2` unknown, `3` usage error.

## `Traps`

* The one-patch-behind trap. `2026.1.6` and `2026.2.2` are both vulnerable; the fix is one release further on each line, `2026.1.7` and `2026.2.3`. Do not stop at "close to the fix".
* The `2026.2.2` auto-patch trap. From `2026.2.2`, `TeamCity` can install the security patch automatically — but only when automatic security patch installation is enabled. The version alone cannot prove the plugin is installed, so `2026.2.2` grades `VULNERABLE` unless you pass `--patch-plugin` to record that it is.
* The bare-version trap. `2026.1` with no patch number grades `UNKNOWN` on the `2026.1` / `2026.2` lines, because the patch number is the whole question there. `2026.3` is the exception: it is itself the fixed release, so a bare `2026.3` grades `PATCHED`.
* The plugin trap, both ways. The patch plugin fixes only `CVE-2026-136858`, so a `MITIGATED` server still needs the upgrade for the other fixes a fixed release carries. And the plugin covers `2021.2` and later only: `--patch-plugin` on `2020.2.3` or a legacy `9.x` / `10.x` server is ignored and the server stays `VULNERABLE` — those must upgrade.
* The Cloud trap. A `*.teamcity.com` host grades `NOT-AFFECTED` whatever version it reports, because `JetBrains` patched Cloud on `2 Dec 2026`. Do not chase a Cloud version number.
* The hidden-version trap. The login page does not always disclose the version, and the `About` dialog that shows it needs a login. A remote probe that finds `TeamCity` but no version grades `UNKNOWN` — that is the probe saying it cannot see enough, not a clean bill of health.
* The empty-token trap. Log lines with an empty token (`""`) are expected agent-registration noise. Only a non-empty token may indicate a takeover attempt; this tool counts the empty ones and flags only the rest.
* The agent-ID trap. `watchTowr` notes agent IDs start at `1`, so "the attacker would need to guess an active agent ID" is no defence. Treat any reachable vulnerable server as exposed.

## `Thanks to`

* `Jiawei Guo` — reported `CVE-2026-136858` to `JetBrains` under coordinated disclosure
* `JetBrains` — the advisory, the fixed releases, the patch plugin, and the log check
* `watchTowr` — the `3 Dec 2026` exploitation observations
* `CISA` / `NVD` — the records this scanner grades against

> Educational and defensive use only. This tool grades versions, reads local install files, and probes with plain `GET`s. It never registers an agent, sends a token, or exploits anything. Run it only against systems you own or are authorised to test.

> Research by `Vineeth Kumar` (`foxcornlab`). Found a bug or want a feature, open an `issue`.
