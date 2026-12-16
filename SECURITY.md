# Security policy

## Supported versions

The latest release receives security fixes.

## Reporting a vulnerability

Please do not open a public issue. Use GitHub's private vulnerability reporting: open the **Security** tab of this repository and choose **Report a vulnerability**.

Include the version, the command you ran, and a minimal input file that shows the problem. You can expect an acknowledgement within a few working days.

## What counts

`mcp-guard` reads files that may come from people you do not trust. These are security relevant:

- **Execution or network access.** Any path by which a scan, pin, verify or lint run starts a process, evaluates input, or makes a network request. It is meant to do none of these.
- **Writes.** Anything written other than the lock file you asked `pin` to write. `pin` must not overwrite or follow a symlink without `--force`.
- **Secret exposure.** A credential found in a config appearing in output, JSON, SARIF, an error message or a log line. Only a length and a short fingerprint may be shown.
- **Resource limits.** An input that makes the tool use unbounded memory or time: huge or deeply nested files, many servers, hostile glob patterns or strings that make a rule hang.
- **Output injection.** Names or text in an input that forge extra lines in the table or annotation output, move the terminal cursor, or hide a finding.
- **Hash collisions in `verify`.** Two different tool definitions that the canonical form treats as the same.

## Out of scope

- A finding that is missing or wrong. Report it as an ordinary bug with a minimal fixture. The `lint-tools` rules are heuristics and will miss paraphrased text.
- A hostile config or server that the tool correctly reports.
- Anything that needs you to run the server or package that a config names.
