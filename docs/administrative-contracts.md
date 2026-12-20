# Administrative operation contracts

The root package supplies the exact `AuthorizationService` interface with only
`AdminPermissionCheck` and `AdminUserRoleSet`. It does not implement that service,
create a store, authenticate subjects or replace `Engine`, `Authorizer` or the
revision-fenced `NewDecisionService`. The executable
[permission-check example](../administrative_contracts_example_test.go) uses the
existing evaluator and separately authorizes the requesting actor before the
independent requested subject. Its companion role-set example demonstrates only
retry/unknown-result custody, not a persisted administrative mutation.

## Permission check

`AdminPermissionCheckRequest.Actor` is the independently authenticated requesting
administrator. `Context.Request.Subject` is the subject whose requested action
and resource are evaluated; they must never be conflated. `Validate` requires
both complete subjects and the existing valid `DecisionContext`, including a
positive policy revision and at most 128 valid UTF-8 correlation bytes.

The consuming authority must separately authorize Actor to perform this check
in the exact tenant, then use its existing policy evaluator. The result contains
only `Decision`: `Validate(expectedRevision)` requires an exact positive revision
and explicit Allow or Deny. NotApplicable, unknown outcomes and stale revisions
fail closed. Validation of caller-built values is not authenticity evidence.
No idempotency key, conflict or commit outcome belongs to this read operation.

## User role set

`AdminUserRoleSetRequest` separates complete Actor from the exact complete user
Target. They may identify the same user, but that grants no self-administration
permission. `RoleIDs` is the complete role set, with at most 128 entries;
`PermissionIDs` is the complete direct statement-ID set, with at most 256.
Both use strict bytewise increasing order, rejecting duplicates/unsorted input
instead of silently rewriting intent. Empty sets explicitly clear assignments.
`ExpectedVersion` is positive. Role names, prefixes and wildcard-looking labels
never imply permission.

Actor/target groups and typed attributes remain caller-owned trusted fact
projections. Consumers must authenticate their sources and enforce stricter
cardinality and encoded-byte admission before constructing a request.
`Clone` owns all maps and slices; immutable `Value` operands and `IdempotencyKey`
may be shared. Keep request storage stable during validation/digest calls and
shared values immutable during concurrent reads. The primitive owns no locks,
goroutines, clocks, transactions or cancellation lifetime.

The consuming service authenticates and authorizes Actor under current policy,
binds tenant and target, checks the expected version, and atomically applies
complete assignments, invalidation and required durable effects. Persistent
idempotency/journal storage and reconciliation remain that owner's work.

`AdminUserRoleSetResult.Validate(request)` requires an explicit positive-revision
policy decision. Deny carries no projection or authority version. Allow carries
the exact target identity's valid complete projection at `AuthorityVersion`,
strictly greater than `ExpectedVersion`. Projection revision equals that authority
version; `Decision.Revision` is an independent policy generation and need not equal
it. The projection may contain resolved role statements/current facts rather than
only the direct statement IDs in the request. Validation neither resolves those
references nor certifies atomic persistence or fact authority.

## Retry and command custody

`NewIdempotencyKey` copies exactly 1..256 bytes into immutable unexported string
storage without trimming or character normalization. Its zero value is invalid.
All fmt verbs and slog redact, while JSON/text serialization reject. Only a
keyed digest may be retained; discard transient raw references. There is no
physical-erasure promise.

`Digest` and `AdminUserRoleSetRequest.BindingDigest` require a 32..64 byte secret
authority key and use standard-library HMAC-SHA256 with distinct domain labels.
The latter binds the complete actor and target (including ordered groups and
typed facts), canonical ordered roles/statements, expected version and exact
opaque key. Length framing preserves field boundaries; sorted attribute keys
make map iteration irrelevant. Value kinds are not coerced; nil and empty
containers have identical empty semantics. These private versioned retry bindings
are not portable signed policy, scope assertions or mutation receipts.

Tenant is not an implicit field in this primitive contract. The owner must scope
authority keys and retained lookup namespaces to the actual tenant/authority and
retain the necessary key-version metadata. It must not reuse one unscoped lookup
as cross-tenant authorization. Any persisted-policy, binding/key-rotation or
assignment representation migration requires that owner's explicit versioned
migration and mixed-version/rollback evidence; no such migration runs here.

`NewCommandID` validates exactly 22 canonical unpadded base64url characters
encoding 16 bytes that are not all zero; it does not generate an attempt or grant
authority. Unknown mutation outcomes carry the stable original CommandID and must
be reconciled before another mutation attempt, not retried with a fresh command.

## Closed errors

Permission-check errors have exactly seven tags: InvalidInput, Unauthenticated,
Forbidden, RateLimited, Unavailable, Cancelled and DeadlineExceeded. Role-set
errors additionally have Conflict and UnknownCommit. Zero and unknown tags are
invalid. Constructors reject every extraneous/missing payload: only RateLimited
has a 1-second..1-hour `RetryAfter`, and only role-set UnknownCommit has a canonical
nonzero `CommandID`. Messages and fmt formatting never include request facts,
opaque keys or command contents; classify via `errors.As` and `Kind`, and obtain
the original command only through its explicit getter.

Cancellation and deadline tags unwrap to the standard context errors; applicable
input/conflict/dependency tags retain the existing root sentinel identities.
For a mutation whose commit may already have happened, the owner must preserve
UnknownCommit instead of collapsing that uncertainty into cancellation, timeout
or a new attempt. Nil/zero typed errors expose invalid Kind 0, not a valid tag.

This profile adds no identity/organization dependency, administrative endpoint,
persistence adapter, automatic retry or versioned permission-statement mutation.
