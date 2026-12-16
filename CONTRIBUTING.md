# Contributing

Thanks for helping. The tool is small on purpose: no runtime dependencies, strict types, offline, read-only, and every rule backed by tests.

## Setup

```
git clone https://github.com/lazy-ants/mcp-guard
cd mcp-guard
npm ci
npm run typecheck && npm test && npm run build
```

You need Node 20 or newer. A runtime dependency needs a strong reason. A test fails if the product code imports anything that touches the network or starts a process, and that is a promise the README makes.

## Adding a rule

1. For a config rule, add `src/rules/<rule-id>.ts` exporting a rule with its `info` (`id`, default `severity`, `summary`, `rationale`, `source`, `fix`) and register it in `src/rules/index.ts`. For a tool-text rule, add the check and its `RuleInfo` to `src/lint.ts`. The config validator, `rules`, `explain` and SARIF read the catalog, so nothing else needs editing.
2. `source` is the official page that makes the claim, or `heuristic`. Read the page before you cite it, and do not cite a blog post as if it were a specification.
3. A finding message names the server and the problem. It must never contain a secret value: use `fingerprint` from `src/redact.ts`.
4. Write tests: what is flagged, what is accepted (include look-alike but harmless input), boundaries, and a hostile input. A rule must stay quiet when it cannot know the answer. A false alarm costs more trust than a missed finding.
5. If a rule does arithmetic or hashing, check it against reference values computed outside this code. A test that repeats the implementation proves nothing.
6. Add it to the table in the README and to `CHANGELOG.md`.

## Tests

- `node:test` with `tsx`. No network, no spawning servers.
- Fixtures are hand-made from the clients' public documentation. If a real client writes something different, a minimal file that reproduces it is the best bug report.
- A bug fix comes with a test that fails without it.
- Typecheck runs with `strict`, `noUncheckedIndexedAccess` and `exactOptionalPropertyTypes`.

## Pull requests

Keep them small and focused. Say what behaviour changes and how you checked it.
