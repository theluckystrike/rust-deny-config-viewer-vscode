# Rust Cargo Deny & Config View for VS Code

Inspect `deny.toml`, `rust-toolchain.toml`, `clippy.toml`, `.clippy.toml`, `Cross.toml` and `.cargo/config.toml` files offline without running `cargo`, `cargo-deny`, `rustup` or signing in to any cloud account. Rust workspaces often ship with `wildcards = "allow"`, `unlicensed = "allow"`, `unknown-registry = "allow"`, unpinned `nightly` toolchains, missing `msrv` values in Clippy, or `:latest` Cross Docker images. This extension parses those TOML configs locally in plain JavaScript with zero network or CLI calls.

![Rust Cargo Deny & Config View showing advisories, SPDX licenses, crate bans and hygiene findings](images/screenshot.png)

## Works in VS Code, Cursor, Windsurf and VSCodium

Install from Open VSX in Cursor, Windsurf, VSCodium, Positron or any VS Code-compatible editor. Everything runs locally on your machine with no telemetry and no Rust or Cargo toolchain required.

## What it opens

- `deny.toml`: `[advisories]` (vulnerability, unmaintained, yanked, notice, ignore list), `[licenses]` (allow, deny, copyleft, unlicensed, confidence threshold), `[bans]` (multiple-versions, wildcards, deny and skip crates), and `[sources]` (unknown-registry, unknown-git, allow-registry, allow-git).
- `rust-toolchain.toml`: `[toolchain]` channel, profile, components (`rustfmt`, `clippy`, `rust-src`), compilation targets, and local path overrides.
- `clippy.toml` and `.clippy.toml`: `msrv`, `cognitive-complexity-threshold`, `too-many-arguments-threshold`, `disallowed-methods`, `disallowed-types`, `disallowed-macros`, and `doc-valid-idents`.
- `Cross.toml`: `[build]` default-target, `pre-build` hooks, passthrough env vars, and `[target.<triple>]` container images, `zig`, and `xargo` flags.
- `.cargo/config.toml`: `[build]` targets, `rustflags`, and job counts, `[net]` offline and git-fetch settings, `[source]` vendoring and registry mirrors, `[target.<triple>]` linkers and runners, and `[env]` overrides.
- Any matching file via the Command Palette or Explorer context menu, with nothing to install and zero cloud or CLI calls.

## The free part

- Summary bar: shows format (`cargo-deny Policy`, `Rust Toolchain Config`, `Clippy Config`, `Cross Build Config`, or `Cargo Config`), line count, total entries, policy rules, toolchain targets, hygiene checks, and static findings.
- Entries table: lists every advisory rule, SPDX license, banned crate, toolchain component, Clippy threshold, Cross target, or Cargo flag with section, value, and finding status.
- Policy & Licenses view: shows advisory policies, SPDX license allow/deny lists, crate ban rules, and source registry checks side by side.
- Toolchain & Build view: lists Rust channel, targets, components, Clippy thresholds, Cross images, and Cargo linkers/rustflags.
- Hygiene Audit view: flags `wildcards = "allow"`, `unlicensed = "allow"`, `unknown-registry = "allow"`, `unknown-git = "allow"`, `vulnerability = "allow"`, `yanked = "allow"`, unpinned `channel = "nightly"`, missing `msrv`, unpinned `:latest` Cross images, and plaintext `http://` registries.

## The Pro tools, with 1 free try

Pro adds the audit, diff and export steps: generate a Markdown Rust policy and toolchain audit for one file or a folder, compare two Rust config files in Markdown, or export Markdown and CSV inventories locally. Your first try of each Pro tool is free. Zovo Pro is USD 19 once, and the team licence is USD 59.

## Why not plain text

Rust supply-chain rules and build settings live across several TOML files (`deny.toml`, `rust-toolchain.toml`, `clippy.toml`, `Cross.toml`, `.cargo/config.toml`). Reading raw TOML makes it easy to miss an `allow` policy on unknown registries, an unpinned nightly channel, or an ignored CVE. A local viewer puts policies, targets and hygiene checks in one table.

## More tools by Zovo

See full docs and install options at [vscode.zovo.one/extensions/zovo-rust-deny-config-viewer/](https://vscode.zovo.one/extensions/zovo-rust-deny-config-viewer/), browse all Open VSX tools at [vscode.zovo.one/open-vsx/](https://vscode.zovo.one/open-vsx/), or explore [Zovo Pro](https://vscode.zovo.one/pro/).
