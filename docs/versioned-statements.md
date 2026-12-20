# Versioned permission statements

`VersionedPermissionStatement` is a storage-neutral envelope containing exactly
`StatementID`, `Statement` and `Version`. It owns no repository, administrator
authentication, tenant lookup, mutation workflow or second evaluator. Existing
RBAC/ABAC/Engine and decision-service behavior remain unchanged.

## Identity and validation

The zero envelope is invalid. `Validate` requires a positive uint64 version,
a canonical 22-character `StatementID` admitted by `NewStatementID`, and exact
byte equality with the inner `Statement.PermissionID`, its sole stable identity.
No hash, conversion between incompatible identities, prefix or wildcard expansion
establishes that equality. This deliberately restricts **versioned envelopes**;
existing unversioned statements may still use ordinary labels such as
`document.read`, and their evaluator semantics do not change.

The complete inner statement must also pass `PermissionStatement.Validate`:
nonempty resource type and action, valid permission ID, and at most 64 canonical,
duplicate-free conditions. Empty resource ID retains whole-type scope. Condition
ordering and typed operands retain the [existing statement rules](identity-contracts.md).
Errors use the stable redacted `ErrInvalidPermissionStatement` sentinel and do
not include supplied identifiers, resource scope or fact operands.

## Ownership and replacement

Exported fields remain caller-owned; validate after direct edits or decoding.
`Clone` defensively copies the condition slice, including for invalid values.
Existing `Value` operands are immutable. Shared immutable envelopes support
concurrent reads, validation and replacement; callers must synchronize writes to
their own exported fields/slices and clone at ownership handoffs. Application
fact/cardinality and encoded-byte admission remain the consumer's responsibility.

`Replace(expected, replacement, next)` first validates the receiver, requires
`expected == Version`, and requires `next > Version`. It replaces the **entire**
body, including clearing conditions or selecting a whole resource type, while
preserving exact statement identity. The replacement is validated and its
condition slice copied; the receiver and input remain unchanged. Version gaps
are allowed, but implicit increment/wrap is not: MaxUint64 has no successor.
Every error returns a zero envelope. Receiver/body invalidity reports
`ErrInvalidPermissionStatement`, stale expected version `ErrRevisionConflict`,
and non-increasing next version `ErrRevisionNotMonotonic`, matching `Role.Replace`.
When several inputs are invalid, receiver validation precedes expected-version
and monotonicity checks, which precede replacement-body validation.

The [executable replacement example](../versioned_statement_example_test.go)
prepares a value and demonstrates rejection of a stale retry. This is **not**
a write, a successful commit, persisted compare-and-swap, or authorization grant.
The existing authority/store owner must authenticate and authorize the actor,
scope the tenant, select the current exact statement, and atomically condition
replacement or deletion on that version. It also owns audit, invalidation,
idempotency and unknown-result reconciliation. No primitive deletion method or
persistent implementation is introduced here. Existing persisted payloads and
schemas are untouched; adopting this optional envelope for existing data needs
an explicit owner-controlled versioned migration and rollback strategy.
