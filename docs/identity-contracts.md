# Identity role and permission contracts

The root package supplies additive value contracts for identity and organization
consumers. It does not own users, membership, policy storage, assignment mutations
or another policy engine. Existing `rbac`, `abac`, `Engine` and the revision-fenced
`NewDecisionService` remain the evaluation authority.

## Identities and admission

`NewPermissionID` and `NewRoleID` accept 1..128 printable, non-space ASCII bytes
(`!` through `~`). Comparison is exact and case-sensitive. There is no trimming,
prefix matching, numeric conversion or wildcard expansion: `document.*` is only
a literal label. `NewStatementID` accepts exactly 22 canonical unpadded base64url
characters encoding 16 bytes, including zero unused trailing bits. It validates
an identity; it neither generates randomness nor grants permission.

The defined string types permit direct conversion for serialization. Validate
public literals after reading them back: a conversion is not admission. Errors
are stable sentinels, never interpolations of supplied identities or operands.
All zero-value identities, roles, conditions and projections are invalid.

## Roles and statements

`NewRole` requires a positive version and a valid UTF-8 name of 1..128 bytes.
It normalizes the name to NFC and rejects controls or surrounding whitespace;
the normalized name must also fit 128 bytes. It copies at most 256 statement
IDs, supplied in strict bytewise increasing order. Unsorted or duplicate IDs
are rejected instead of silently rewritten. The constructor and `Clone` own
independent slices. `Validate` checks direct literals without modifying them.

`Role.Replace` preserves RoleID, replaces the complete name and statement set,
checks the exact expected version and requires a strictly greater next version.
It is an immutable value operation, not a database write or compare-and-swap:
the transaction owner must fence persistent replacement with the same version.
A display name such as `Administrator` never implies additional permissions.

A `PermissionStatement` requires a valid permission identity, nonempty action
and resource type. An empty resource ID intentionally denotes the whole type.
Conditions form a conjunction. Their order is attribute, operator, value kind,
then value; strings and string-set elements use bytewise order, false precedes
true, addresses use `netip.Addr.Compare`, and numbers/times use `Value.Compare`.
The set must be strictly increasing and cannot exceed 64 conditions.
`Clone` owns the condition slice; existing `Value` operands are immutable.

`Condition.Match` receives one already selected trusted fact. It does not guess
whether a fact belongs to the subject, resource, environment or request; that
binding belongs to the evaluator composing the statement. Operators are closed:

| Operator | Operands |
| --- | --- |
| Equal / NotEqual | Present values of exactly the same kind; explicit null is distinct from missing |
| Contains | A string-set actual operand and an exact string condition operand; no substring matching |
| Less / Greater | Same-kind strings, integers, finite floats or times |

An unspecified operator, missing fact, invalid IP or incompatible kind returns
false and `ErrInvalidPermissionStatement`. In particular, a missing value cannot
grant through `NotEqual`. Value strings, sets and input attributes are not byte
capped by these contracts. Consumers must apply stricter entry/cardinality and
encoded-size admission before constructing policy or request values.

## Composition through existing authority

The executable [`ExampleNewRole`](../identity_contracts_example_test.go) resolves
exact current statement references into the existing tenant-scoped RBAC model,
then composes it through `Engine` and `NewDecisionService`. It proves an assigned
subject can read in its tenant while the same subject is denied in another.
Missing statement references fail with `ErrStatementNotFound`; they must never
turn into a permissive empty/default role.

The example's statement is unconditional. RBAC alone does not enforce these
conditions. For conditional statements, an existing ABAC/evaluator composition
must enforce every condition as part of the grant; do not install an unconditional
RBAC allow alongside an unrelated ABAC allow and assume they form a conjunction.
Resolve roles, assignments and statements from one trusted current authority
view, carrying its revision into the existing `DecisionContext`. That service
copies requests and decisions, rejects stale revisions, errors, invalid outcomes
and NotApplicable, and observes cancellation before and after the dependency.
The service owns no stores, workers or locks; its borrowed authorizer must be
cooperative and safe for concurrent calls.

## Projections and mutation admission

`SubjectProjection.Validate` requires a complete subject, a positive revision,
at most 128 exact role identities and 256 statement identities. Both sets must
be sorted and duplicate-free. `Clone` copies the subject's group slice and
attribute map as well as both sets. Exported fields remain caller-owned; clone
at ownership boundaries, validate after edits and keep shared values immutable
for concurrent readers. A projection is not an authentication assertion.

Assignment dispositions admit Reject only for zero assignments, Remove for the
complete impact, or Reassign with one explicit replacement role. Impact cannot
be truncated or exceed 10,000 assignments/subjects, and distinct subject count
cannot exceed assignment count. Role dispositions similarly admit Reject,
Detach or explicit Replace with at most 256 affected roles. Unspecified/unknown
dispositions are invalid. Validation performs no mutation or role lookup; the
owning transaction must resolve the replacement, affect every counted reference
and enforce tenant isolation atomically.

The [administrative permission-check/role-set contracts](administrative-contracts.md)
add exact storage-neutral operation values and error vocabularies. They do not
implement administrative persistence or authenticate an administrator.
The [versioned permission-statement envelope](versioned-statements.md) adds
identity-preserving value replacement with exact version admission; its durable
mutation remains store-owned. These value contracts do not implement those
administrative flows.
