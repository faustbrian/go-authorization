# Contributing

## Before Editing

1. Read [`AGENTS.md`](AGENTS.md) and the affected package's docs.
2. Run the focused Go tests for the affected package.
3. Identify dependants among this repository's modules (`.`, `integration/contracts`).
4. Preserve unrelated work and generated/corpus provenance.

## Changes

Keep commits focused and conventional. Update every affected changelog with
the behavior and migration impact. Public API changes require compatibility
evidence and documentation. Specification behavior requires a decision record,
fixture coverage, and interoperability evidence.

New direct dependencies and dependency updates must follow the
[dependency governance policy](AGENTS.md#dependencies-and-supply-chain). Package-local
update bots are forbidden; the root policy owns every module and action update.

Specification-backed changes must follow the
[specification governance contract](AGENTS.md#design), update
the affected stable decision entries, and complete the Specification Decisions
section of the pull request template. An unresolved interpretation or stale
source pin is release-blocking; peer behavior cannot silently select policy.

Mutation testing is optional and local, not a prerequisite for ordinary edits
or pull requests.

Do not add package-local workflows, permanent replacements, machine-specific
paths, bypass flags, broad mutation exclusions, or aggregate quality metrics
that hide a failing package.

## Verification

Use the Go version in `.go-version` from this standalone repository; no
sibling checkout is required. Start with deterministic tests (including fuzz
seeds):

```bash
GOWORK=off go test ./...
GOWORK=off go test ./policy -run '^$' -fuzz '^FuzzDecode$' -fuzztime=2s -timeout=2m
```

The second command is an explicit active fuzz smoke for the changed parser.
Choose the actual affected package and native fuzz target for other changes.

`scripts/check.sh` runs the same checks as CI for the root module and
`integration/contracts`: `go vet`, `go test` (with `-race` for the root
module), the glippy lint configured in `.glippy.toml`, govulncheck and gosec.
Tool versions are pinned in `tools/go.mod`, so the Go toolchain is the only
prerequisite. Run one step with `scripts/check.sh test` (or `vet`, `lint`,
`vuln`, `gosec`). `API_BASE=<commit> scripts/check.sh api` fails on
incompatible root-module API changes since that commit; CI runs it against
the pull request's base. CI provides PostgreSQL and Valkey service containers
and runs a short fuzz smoke for each decoder fuzz target.

Direct backend tests use `POSTGRES_URL` and `VALKEY_ADDRESS` and skip when absent.
The `integration/contracts` module intentionally checks its existing public
compatibility bindings; run it directly with:

```bash
(cd integration/contracts && GOWORK=off go test -mod=readonly ./...)
```

Report unavailable or failing commands; partial results are not release-ready.

glippy accepts the existing findings recorded in each module's
`.glippy-baseline.json`; new findings fail. Fix a finding, or suppress it
inline with `//glippy:ignore <rule> <reason>`. Secret scanning runs gitleaks
with `.gitleaks.toml`; reviewed false positives go in `.gitleaksignore` as
exact finding fingerprints.

## Adding A Module

Follow [repository structure policy](AGENTS.md#repository-structure). New modules
require an explicit purpose, ownership boundary, dependency review, full
quality gates, documentation, changelog, license, security policy and
compatibility plan.
