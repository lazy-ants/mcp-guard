# Changelog

All notable changes are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project follows [Semantic Versioning](https://semver.org/).

## [0.3.0] - 2027-01-02

A scan can report entries that 0.2.0 let through, so a CI job may start to fail after the upgrade.

### Fixed

- A URL with a stray `%` in its user name or password (`https://user:100%@host`) ended the whole scan with an internal error, and nothing in any file was reported.
- A secret written as the default of a variable (`${DB_PASSWORD:-the-password}`) passed as a reference.
- A path that reaches a home directory or the root through `.` or `..` (`/home/me/projects/..`, `~/..`) was not reported.
- `uvx --from "git+https://host/repo@<commit>#subdirectory=src/git"` was reported as unpinned although the commit is fixed.
- `lint-tools` did not read `outputSchema` and `annotations`, so hidden or steering text there went unnoticed.

## [0.2.0] - 2026-12-30

A scan can report entries that 0.1.0 let through, so a CI job may start to fail after the upgrade.

### Fixed

- `docker run`: joined short options (`-itv /:/host`), attached values (`-v/:/host`), options before `run` (`--context x run`) and options missing from the list (`--log-opt`) hid the image or the options after them. `--use-api-socket` is reported.
- `sudo`, `doas`, `nohup`, `timeout`, `nice`, `exec` and similar programs hid the program they start. `sudo`, `rm -rf` and an upload with `curl` are reported without a shell around them too.
- A whole command line in the `command` field (`"npx -y some-server"`) was taken for one program name.
- `bash -c -e "…"`, `bash -Cc "…"` and `npx -c "…"` hid the shell text. A `-c` after a script file is not the shell's option.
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
