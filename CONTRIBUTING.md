# Contributing to smoky

Thanks for helping. Bug reports, false-positive reports, rules and code are all welcome.

## Reporting problems

- **Security vulnerabilities:** privately, see [SECURITY.md](SECURITY.md).
- **False positives:** use the [false positive form](https://github.com/digital-bombyx/smoky/issues/new?template=false-positive.yml), or "Report a false positive" on the finding in the app, which fills in the version, the rule and the file hash. Say what the program really is; for triage findings attach the relevant part of `scan.json`. Remove user names and paths you don't want to share.
- **Missed malware or attacks:** use the [missed detection form](https://github.com/digital-bombyx/smoky/issues/new?template=missed-detection.yml): the file's SHA-256 and, if it's public, a link to MalwareBazaar or VirusTotal, or the log events for an attack. Don't attach live samples to issues.
- **Rules:** a fix for a false positive or a miss is usually a pull request to [`rules/community/`](rules/community/README.md).
- **Bugs:** give the smoky version, whether you used the installer or the portable build, your Windows version, and the steps to reproduce.

## Working on something from the roadmap

Want to take on an item from the [roadmap](README.md#️-roadmap), or already working on one? Open an issue first, or comment on the existing one: name the item and roughly how you plan to do it. That way the maintainer and other contributors can see it's taken, two people don't build the same thing, and we can agree on the approach before you write much code. If you have to stop, say so in the issue so someone else can pick it up.

## Building

You need Windows, Rust stable with the MSVC toolchain, and Node.js 20 or newer (CI uses 22).

```powershell
cargo run --release -p smoky-cli -- triage     # CLI from source (run as administrator)
cd apps\smoky-ui; npm install; npm run tauri dev   # the app with hot reload
pwsh -File .\scripts\build-portable.ps1        # dist\smoky-portable\, with ClamAV
```

`scripts/fetch-clamav.ps1` downloads the official ClamAV Windows build. It checks the pinned SHA-256 and puts the files smoky needs into `target\clamav\`. `build-portable.ps1` and the CI installer step call it. You don't need it for a plain `cargo build`.

## Before a pull request

Run the same checks as CI:

```powershell
cargo fmt --all
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cd apps\smoky-ui; npx tsc --noEmit -p .
```

Analysis (`smoky-analysis`, `smoky-core`) doesn't depend on Windows, so its tests also run on Linux: `cargo test --workspace --exclude smoky-ui`.

## Guidelines

- **Logic goes in the crates.** The UI (`apps/smoky-ui`) and the CLI (`apps/smoky-cli`) stay thin: both call `smoky-app`, so they behave the same.
- **Collectors collect, analysis judges.** `smoky-collectors` reads the system and doesn't decide what is suspicious. `smoky-analysis` turns facts into findings.
- **Rules are data.** Process lists, whitelists and MITRE techniques live in [`rules/default.toml`](rules/default.toml), and a new technique usually needs no code. Add a test for every new rule or heuristic, including a case that must *not* fire.
- **False positives matter as much as detections.** A finding needs a reason the user can understand. Signed software from known vendors should stay quiet unless there is a strong indicator.
- **On demand only.** smoky has no background service, tray icon or real-time protection, and features that add them won't be merged.
- **Read-only MCP.** The MCP server must not delete, restore, quarantine or change anything.
- **Two languages.** Every UI string has English and Russian versions in `apps/smoky-ui/src/i18n.tsx`. Keep the README and README.ru.md in sync.
- **Third-party code.** Don't link GPL-2.0-only code such as libclamav into smoky: ClamAV runs as a separate process. New dependencies must be compatible with GPL-3.0.
- **Comments** in the code are mostly in Russian. You can write new ones in English.

## License

By contributing, you agree that your contribution is licensed under the [GPL-3.0](LICENSE) together with the additional terms in [NOTICE](NOTICE).
