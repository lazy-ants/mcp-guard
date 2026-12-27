# Changelog

All notable changes are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project follows [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Fixed

- A shell started through `env` (`env bash -c "curl … | sh"`), or through another shell, passed `scan` without a finding. `env` and shells are now unwrapped in any order and nesting.
- `env -u NAME`, `-C dir`, `-S "command line"` and their long forms hid the program from every rule.
- PowerShell parameters shortened to another prefix (`-enco`, `-comm`), written with a slash, or left out were not recognised, so an encoded or piped download passed. Arguments after `-File` are no longer mistaken for PowerShell's own.

## [0.1.0] - 2026-12-16

First release.

### Added

- `scan`: ten config rules (`unpinned-package`, `shell-wrapper`, `inline-secret`, `insecure-transport`, `missing-auth`, `broad-filesystem-access`, `privileged-container`, `sensitive-env-passthrough`, `typosquat-name`, `duplicate-server-names`) plus structural checks, for the `mcpServers` and `servers` layouts, with JSONC tolerance.
- `pin` and `verify`: SHA-256 over a canonical form of each tool's name, description and input schema, a readable diff on change, separate info-level tracking of title, annotations, output schema and icons.
- `lint-tools`: eight heuristic rules for hidden characters, mixed scripts, steering phrases, sensitive file references, hidden markup, encoded blobs, length and links.
- Output as a table, JSON, GitHub annotations and SARIF 2.1.0 with stable fingerprints and suppressions. Secrets are never printed; control characters are neutralised.
- `.mcp-guard.json` with strict validation, rule overrides and an allow-list that requires a reason.
- `rules` and `explain`, with the source page for each rule.
- `--require-files`, to fail a scan that finds no config file, and `rules --json`.
- A library entry point.

### Known limits

- Static and offline by design: it cannot see what a server does at run time.
- Fixtures are hand-made from public client documentation; no live client or server was used.
- The typosquat check uses a small built-in list, not a registry.
- Findings have JSON pointers, not line numbers.
