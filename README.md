# win-baseline

Offline Windows hardening comparator. It reads configuration that was **exported** from a
machine (secedit INF, `.reg`, `auditpol /backup` CSV, GPO backup `Registry.pol` and
`GptTmpl.inf`), merges the sources with documented Group Policy precedence, and compares the
effective values with a baseline written as data (TOML or JSON).

- **Read-only by design.** It never reads a live registry, never runs `secedit`, `auditpol` or
  `reg`, and never changes a setting. Remediation output is a *draft* for a person to review.
- **Stdlib only** at runtime (Python 3.11+). Runs the same on Windows and Linux: it only parses files.
- **Own parsers** for every format, including the binary PReg format of `Registry.pol`.
- **Provenance** for every setting: which file and layer set it, which ones it overrode, and who deleted it.
- **Outputs:** text, JSON, CSV, SARIF 2.1.0, and a self-contained HTML report (no external requests, light and dark).

![Overview of the HTML report](docs/report-overview.png)

## Install

```
python -m pip install -e ".[dev]"
```

## Usage

```
# Compare a folder of exports with the bundled illustrative baseline
win-baseline check --snapshot exports/WS-01

# Or name files and GPO backup folders directly; LAYER is local, site, domain or ou
win-baseline check --source exports/secedit.inf --source exports/hklm.reg \
                   --source exports/audit.csv --source domain=exports/gpo-backup

# Other formats, your own baseline, CI gate, remediation drafts
win-baseline check --snapshot exports/WS-01 --baseline my-baseline.toml --format sarif -o out/ws01.sarif
win-baseline check --snapshot exports/WS-01 --format html -o out/ws01.html
win-baseline check --snapshot exports/WS-01 --fail-on high --drafts out/drafts

# Merged settings with provenance
win-baseline show --snapshot exports/WS-01 --format json

# Drift between two snapshots (optionally with control status changes)
win-baseline drift --before-snapshot exports/2026-11 --after-snapshot exports/2026-12 --with-baseline

# What got stricter or looser between two baselines
win-baseline baseline-diff baselines/v1.toml baselines/v2.toml

# Synthetic machines and the eval
win-baseline generate --out out/synthetic --seed 1 --machines 6 --compliant 1
win-baseline eval --seeds 1 2 3
```

`python -m win_baseline ...` works the same way.

### Getting exports (on the machine you are assessing, by you)

win-baseline does not run these. They are the usual Windows commands that produce its inputs:

| Input | Typical command | Notes |
|---|---|---|
| Security template | `secedit /export /cfg secedit.inf` (add `/mergedpolicy` to include domain policy) | UTF-16 LE with BOM |
| Registry | `reg export HKLM\SOFTWARE\Policies policies.reg` or Registry Editor export | version 5 (UTF-16) and REGEDIT4 both read |
| Advanced audit policy | `auditpol /backup /file:audit.csv` | per-user rows are skipped |
| GPO backup | Group Policy Management backup folder | `Registry.pol`, `GptTmpl.inf`, `audit.csv` are found anywhere inside |

A snapshot folder can carry a `sources.json` manifest that names each file and its layer:

```json
{"name": "WS-01", "sources": [
  {"layer": "local", "path": "local/secedit.inf"},
  {"layer": "local", "path": "local/machine.reg"},
  {"layer": "local", "path": "local/audit.csv"},
  {"layer": "domain", "path": "gpo/{GUID}"}
]}
```

Manifest paths must be relative; absolute paths (Windows or POSIX) and `..` are refused. Reports
show paths relative to the snapshot folder, never absolute local paths.

## How it decides

**Setting paths.** Every value becomes one path:
`reg:HKLM\System\CurrentControlSet\Control\Lsa!LmCompatibilityLevel`,
`secedit:System Access!MinimumPasswordLength`, `right:SeDebugPrivilege`, `audit:Logon`.
Matching is case-insensitive and hive aliases (`HKEY_LOCAL_MACHINE`, `MACHINE`, `HKLM`) are equal,
so the same value from an INF `[Registry Values]` line, a `.reg` file and a `Registry.pol` merges into one setting.

**Precedence.** Layers apply local, then site, then domain, then OU; a later layer overwrites an
earlier one. This follows the order Microsoft documents for Group Policy ("Local policy settings,
Site policy settings, Domain policy settings, OU policy settings", for example on the
[Debug programs](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/debug-programs)
page). Within a layer, later files win; within a file, entries apply top to bottom, so a value
written after `**DelVals` survives it. Deletions (`[-key]`, `"v"=-`, `**del.v`, `**DelVals`,
`**DeleteValues`, `**DeleteKeys`) remove values from lower layers and show up in provenance.

**User rights.** Principals are compared as SIDs. `*S-1-5-32-544` and `Administrators` are the
same principal (well-known SIDs from Microsoft's
[Security identifiers](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-security-identifiers)
page). Names that cannot be resolved offline stay as names. A right absent from a secedit export
counts as held by nobody.

**Statuses.**

| Status | Meaning |
|---|---|
| pass | effective value meets the expectation |
| fail | effective value does not meet it |
| missing | a source of the right kind was given, but the setting is absent or a higher layer deleted it |
| unknown | no source of that kind was given, or the value is the wrong type for the comparison |

Area and overall scores are severity-weighted pass rates (high 3, medium 2, low 1) over controls
that are not unknown.

## Baselines as data

```toml
[baseline]
name = "my baseline"
version = "1"

[[control]]
id = "ORG-NTLM-01"
area = "Credential storage and NTLM"
title = "Only NTLMv2 is sent"
setting = "reg:HKLM\\System\\CurrentControlSet\\Control\\Lsa!LmCompatibilityLevel"
op = "at_least"            # equals | at_least | at_most | between | one_of | bits_all
expected = 5               #   | contains_sids | only_sids | excludes_sids
severity = "high"
rationale = "Why it matters, in your words."
reference = "https://learn.microsoft.com/..."
value_type = "REG_DWORD"   # optional, used for .reg drafts
```

`between` takes `[low, high]`; `one_of` takes a list; `bits_all` is for audit settings
(1 success, 2 failure, 3 both); the SID ops take SIDs or well-known names.

### The bundled example baseline is illustrative

`src/win_baseline/data/example_baseline.toml` has 28 controls across password policy, account
lockout, SMB signing, LM hash storage and NTLM, UAC, audit subcategories, Remote Desktop (NLA,
secure RPC), AutoRun, PowerShell logging and user rights. **It is not an official benchmark.**
It is not derived from the CIS Benchmarks or the Microsoft Security Baselines; ids, wording and
values were written for this project. Each control links a Microsoft Learn page that describes
what the setting does, and the rationale says when the exact registry value name is this
project's reading rather than something the page states.

## Remediation drafts

`check --drafts DIR` writes `remediation-draft.reg`, `remediation-draft.inf`,
`remediation-draft-audit.csv` and `DRAFTS-README.txt` for controls that failed or are missing.
Every file is marked DRAFT. The audit CSV leaves the subcategory GUID empty on purpose: copy it
from your own `auditpol /backup` file. Nothing is ever applied by this tool. A test layers the
drafts back on top of a synthetic snapshot (offline) and checks that the registry, secedit and
user-rights controls they cover then pass.

## Eval

`win-baseline eval --seeds 1 2 3` generates 10 synthetic machines per seed (2 fully compliant,
8 with 1 to 8 seeded deviations) in a temporary folder, runs the comparator and scores it against
each machine's `truth.json`. Deviations are placed in seven scenarios, several of which only come
out right if precedence works: a GPO value overriding a compliant local one (`gpo_bad`), a GPO
fixing a bad local value (`masked`), and a GPO `**del.` removing a local value (`gpo_delete`).
The files also vary on purpose: REGEDIT4 and version 5 `.reg`, randomly cased key paths,
`HKEY_LOCAL_MACHINE` vs `MACHINE` vs relative `Registry.pol` keys, names vs SIDs in user rights,
long hex values with line continuations.

| Mode | Precision | Recall | Exact status | False positives on compliant machines |
|---|---:|---:|---:|---:|
| With precedence (default) | 100.0% | 100.0% | 100.0% (840/840) | 0 |
| Ablation: `--no-precedence` | 41.2% | 58.1% | 82.6% | 16 |

Per seed with precedence: seed 1 TP 46 / FP 0 / FN 0, seed 2 TP 31 / 0 / 0, seed 3 TP 40 / 0 / 0.
Every control scored 100% precision and recall (28 controls, 2 to 8 true deviations each).

**Read this honestly:** the generator and the comparator were written together, so 100% shows the
parsers, merge and comparisons are consistent with each other on these formats, not that the
tool is right about real machines. The ablation row is the useful signal: it shows the eval does
catch a broken merge. Real exports will contain things the generator does not produce.

## Tests

```
python -m pytest -q
python -m ruff check .
```

Tests write only to pytest's `tmp_path`. They cover UTF-16 BOM handling, every `.reg` value type,
line continuations, REGEDIT4 single-byte strings, PReg parsing from hand-built bytes and malformed
files, SID vs name in user rights, precedence and deletions, manifest path safety, SARIF shape,
self-contained HTML, write-then-read round trips for every format, deterministic generation and
repository hygiene (no em dashes, no local paths, synthetic SIDs only). No `.inf`, `.reg` or
`.pol` fixtures are committed; tests generate them.

## Screenshots

| | |
|---|---|
| ![Controls, dark theme](docs/report-controls-dark.png) | ![Sources and precedence](docs/report-sources.png) |
| ![Remediation drafts](docs/report-drafts.png) | ![Overview](docs/report-overview.png) |

Rendered with headless Microsoft Edge from a synthetic machine (`generate --seed 2`).

## Limits

- Exports only. Settings outside the given files are invisible; a value set by a GPO you did not
  include will look different from what the machine really applies.
- Precedence is modelled as local < site < domain < OU with file order inside a layer. Enforced
  links, block inheritance, security filtering, WMI filters, loopback processing and the order of
  several GPOs linked to the same container are not modelled; put sources in the order you want.
- `secedit /export /mergedpolicy` output already reflects domain policy. If you also pass the GPO
  backup, the two will agree or the GPO layer will win.
- Advanced audit settings are matched by subcategory **name** in English, not by GUID. Legacy
  `[Event Audit]` categories are parsed but not related to advanced subcategories.
- Missing means "not in the exports". The tool does not know Windows defaults per edition and
  build, so it does not guess them.
- User-right names other than well-known groups cannot be resolved to SIDs offline.
- `.reg` files: `hex(N)` types other than 0, 1, 2, 3, 4, 5, 7 and b are kept as raw bytes.
- Several registry value names in the example baseline (noted in each rationale) are this
  project's reading and were not confirmed against a Microsoft page; check them before use.

## References read for this project

- Registry Policy File Format: https://learn.microsoft.com/en-us/previous-versions/windows/desktop/policy/registry-policy-file-format
- secedit /export: https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/secedit-export
- auditpol /backup: https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/auditpol-backup
- Windows registry for advanced users (value types): https://learn.microsoft.com/en-us/troubleshoot/windows-server/performance/windows-registry-advanced-users
- Security identifiers: https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-security-identifiers
- The per-setting pages linked from each control in the example baseline.

## Related projects

- [gpo-lint](https://github.com/chasebuilds/gpo-lint): offline Group Policy auditor

## License

MIT, see [LICENSE](LICENSE).
