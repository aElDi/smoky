# Community rules

smoky's own rules for what users reported: misses of the downloaded rule packs, and their false positives. Everything here is built into `smoky.exe` and `smoky-cli.exe` and changes only with a smoky release: nothing is downloaded separately, so nothing unreviewed reaches users.

| Path | What | Used by |
|---|---|---|
| `yara/*.yar` | YARA rules for misses | file scan, system check (files and process memory) |
| `sigma/*.yml` | Sigma rules, correlations included, for misses in event logs | system check, "Event logs from another computer", `smoky-cli logs` |
| `false-positives.toml` | rules of the downloaded packs (YARA Forge, SigmaHQ, ClamAV) to ignore | all of the above |

Reports come through the issue forms: [false positive](https://github.com/digital-bombyx/smoky/issues/new?template=false-positive.yml) and [missed detection](https://github.com/digital-bombyx/smoky/issues/new?template=missed-detection.yml). The app opens the first one, prefilled, from a finding ("Report a false positive").

## A YARA rule

```yara
rule SMOKY_Example_Stealer
{
    meta:
        author = "your name or nickname"
        description = "Example stealer: config block with the C2 list"
        reference = "https://github.com/digital-bombyx/smoky/issues/123"
        score = 80
    strings:
        $cfg = { 45 58 41 4D 50 4C 45 }
        $s1 = "example-c2-panel" ascii wide
    condition:
        uint16(0) == 0x5A4D and all of them
}
```

- `meta` needs `author`, `description`, `reference` (the issue, or a public report) and `score`: 80 and above is an ALERT, which moves the file to quarantine; below 80 is a WARN. A valid trusted signature lowers the level, as for other rules.
- Rule names are unique across all files here and smoky's built-in rules. Start them with `SMOKY_`.
- Keep rules specific: a string every installer has makes a false positive on thousands of computers. Test the rule against clean files (System32, popular installers) before the pull request.
- The rules are compiled with [YARA-X](https://virustotal.github.io/yara-x/).

## A Sigma rule

A regular [Sigma rule](https://sigmahq.io/docs/basics/rules.html) or [correlation](https://sigmahq.io/docs/meta/correlations.html) with `logsource.product: windows`. Every document needs a new `id` (a UUID), `level`, `author` and `references` with the issue. `critical` is an ALERT, `high` a WARN, lower levels only an INFO. Rules with aggregations (`| count() by`) aren't supported: use a correlation instead.

To change a noisy SigmaHQ rule, add its id to `false-positives.toml` and a better version here with its own id.

## A false positive

```toml
[[yara]]
rule = "SIGNATURE_BASE_Example_Rule"     # as in the finding details
sha256 = ["<64 hex characters>"]         # optional: only these files
issue = 123
reason = "Matches the installer of Example App 2.1, signed by Example Ltd."

[[sigma]]
id = "00000000-0000-0000-0000-000000000000"
issue = 124
reason = "Fires on every Windows Update run."
```

- `[[yara]]` also works for ClamAV signature names. With `sha256` the rule is ignored only for these files, which is the safer choice: without it the rule is off everywhere. Inside archives and in process memory only entries without `sha256` apply.
- `[[sigma]]` turns the rule off completely.
- Ignored matches aren't hidden silently: the report has an INFO finding with the count and the list, so a wrong entry can be noticed.

## Checks

`cargo test` checks every file here (CI runs it on every pull request): YARA rules compile and have the required `meta`, Sigma rules load into smoky's engine and have the required fields, names and ids are unique, and every `false-positives.toml` entry has an `issue`, a `reason` and valid hashes. New files are picked up at build time; there is nothing else to register.

Community rules are licensed like smoky (GPL-3.0). By sending a rule you agree to that.
