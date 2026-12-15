# API and package reference

[Documentation index](README.md) · [Repository entry](../README.md)

The Go API is the source of truth. Run `go doc` on a package for every exported
field and method; the checked-in API baseline detects incompatible changes.

## Core package

`github.com/faustbrian/go-authorization/v4` defines the shared contract:

- `Request`, `Subject`, `Resource`, and `Environment` carry typed inputs.
- `Value` constructors create closed string, bool, integer, float, time, IP,
  null, and string-set attributes. Accessors never coerce types.
- `Evaluator` is the I/O-free model boundary. `Authorizer` is the application
  decision boundary.
- `Decision` returns `Outcome`, `Reason`, bounded matched IDs, revision, and
  bounded trace. Truncation flags make incomplete explanations explicit. Only
  `Allow` is an authorization grant.
- `PolicyDefinition` and `NewSnapshot` create an immutable revision. Definitions
  can carry priority, activation windows, and non-sensitive metadata; snapshot
  revisions must be positive.
- `NewEngine`, `Decide`, `DecideBatch`, and `ReplaceSnapshot` provide coherent,
  bounded evaluation and optimistic atomic activation.
- `Combine` implements deny-overrides, allow-overrides, first-applicable, and
  priority-order semantics independently of the engine.
- `NewInstrumented` decorates an authorizer with failure-isolated decision
  events.
- `EvaluatorFunc` and `AuthorizerFunc` adapt functions to `Evaluator` and
  `Authorizer`. Calling a nil one returns `ErrNilFunction` instead of
  panicking; inside a snapshot, Engine reports it as an evaluation failure.

## One-function rules

`github.com/faustbrian/go-authorization/v4/rule` runs an application rule
over a typed subject and resource without a snapshot or model:

- `Check(ctx, subject, resource, rule)` returns nil only when the rule returns
  `Allow()`. The zero `Verdict` refuses.
- `Forbid(reason)` and `Hide(reason)` return a `*Denial` whose `HTTPStatus()`
  is 403 or 404; it unwraps to `ErrDenied`, and its `Error()` text is fixed and
  omits the reason.
- A rule error or panic is `ErrRuleFailed`, without the rule's text; only a
  cancellation or deadline identity is kept. A nil context or rule is
  `ErrInvalidCheck`. A context that has ended before or while the rule runs
  returns its error, even when the rule allowed.
- Check uses no Engine, snapshot or audit events.

Errors are stable sentinels or typed wrappers. `ValidationError` identifies the
invalid field. `PolicyEvaluationError` identifies the failed policy, redacts
the underlying error text from its message, and supports `errors.Is` and
`errors.As`. Invalid requests, context cancellation, evaluator errors, invalid
outcomes, and evaluator panics all fail closed.

## Policy models

- `acl` indexes explicit subject or group grants and denies and can list a
  bounded set of concrete resource IDs.
- `rbac` validates roles, tenant-local inheritance, permissions, assignments,
  and assignment administration through `Manager`.
- `abac` provides a closed condition tree for equality, ordering, membership,
  sets, strings, CIDR, missing, null, and boolean composition.

Each model has `New`, `Evaluate`, `EvaluateBatch`, `Limits`, strict bounded
version-one documents, `EncodeDocument`, `DecodeDocument`, and a portable-policy
`Decoder`. Model evaluators return `NotApplicable`; the root engine supplies
default deny.

## Policy lifecycle

- `policy` validates and encodes the versioned manifest envelope, compiles
  registered model documents, diffs snapshots, dry-runs candidates, and
  synchronizes a repository into an engine. `Synchronizer.Decide` enforces a
  configurable maximum age for authoritative repository verification.
- `postgres` implements `policy.Repository` with one atomic manifest row and
  optimistic revisions. It exports SQL and `migrations` forms of the schema.
- `valkey` publishes a monotonic durable revision and uses pub/sub only as a
  wakeup hint.
- `adapters/cache` configures an explicit typed `cache` manifest cache with
  exact revision loading. It is never a source of truth.

## Application adapters

- `authn` maps a structurally compatible authenticated principal into a typed
  subject without coupling the core engine to authentication middleware.
- `adapters/http` is the `net/http` package.
- `adapters/jsonrpc` supplies native `jsonrpc` fail-closed middleware.
- `adapters/slog` emits bounded `log/slog` records and accepts `log` loggers.
- `adapters/otel` records bounded OpenTelemetry metrics and spans and accepts
  providers managed by `telemetry`.
- `authorizationtest` supplies deterministic builders, evaluator fixtures,
  assertions, canonical decision JSON, and an authorizer conformance suite.

## Stability

Exported Go symbols follow semantic versioning. The portable manifest format
and each model document version are separate compatibility contracts. See
[compatibility and governance](compatibility.md) before changing either.

Choose the next guide in the [documentation index](README.md)
or return to the [repository entry](../README.md) for installation and ownership.
