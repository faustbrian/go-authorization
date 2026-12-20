package authorization

// VersionedPermissionStatement pairs a complete statement with its immutable
// identity and positive authority-owned version. In this envelope, StatementID
// must exactly equal Statement.PermissionID; ordinary unversioned permission
// labels remain unrestricted by this additional canonical-ID requirement.
// Exported fields are caller-owned: validate decoded/edited values and clone
// condition slices at ownership boundaries. Immutable values support concurrent
// reads; callers synchronize mutation. This value confers no authority itself.
type VersionedPermissionStatement struct {
	// StatementID is the canonical 22-character identity preserved by Replace.
	StatementID StatementID
	// Statement is the complete body, with the same exact immutable identity.
	Statement PermissionStatement
	// Version is positive; durable replacement/deletion fencing is store-owned.
	Version uint64
}

// Validate rejects the zero value, noncanonical/mismatched identity, invalid
// statement body or zero version with ErrInvalidPermissionStatement. It never
// normalizes input, resolves a statement, authorizes a caller or reads a store.
func (statement VersionedPermissionStatement) Validate() error {
	if _, err := NewStatementID(string(statement.StatementID)); err != nil {
		return err
	}
	if statement.Version == 0 || string(statement.StatementID) != string(statement.Statement.PermissionID) {
		return ErrInvalidPermissionStatement
	}
	return statement.Statement.Validate()
}

// Clone returns an independently mutable condition slice, even for an invalid
// value. Its existing immutable Value operands can be shared safely.
func (statement VersionedPermissionStatement) Clone() VersionedPermissionStatement {
	statement.Statement = statement.Statement.Clone()
	return statement
}

// Replace prepares an independent complete body replacement, preserving the
// exact identity. An invalid receiver/body returns ErrInvalidPermissionStatement,
// a stale expected version ErrRevisionConflict, and a non-increasing next version
// ErrRevisionNotMonotonic. All failures return a zero value. No version is
// incremented implicitly, so a maximum version cannot wrap. Like Role.Replace,
// this is an immutable value operation, not a persisted compare-and-swap: the
// owning transaction must authorize and atomically fence the durable write.
func (statement VersionedPermissionStatement) Replace(expected uint64, replacement PermissionStatement, next uint64) (VersionedPermissionStatement, error) {
	if err := statement.Validate(); err != nil {
		return VersionedPermissionStatement{}, err
	}
	if expected != statement.Version {
		return VersionedPermissionStatement{}, ErrRevisionConflict
	}
	if next <= statement.Version {
		return VersionedPermissionStatement{}, ErrRevisionNotMonotonic
	}
	updated := VersionedPermissionStatement{StatementID: statement.StatementID, Statement: replacement, Version: next}
	if err := updated.Validate(); err != nil {
		return VersionedPermissionStatement{}, err
	}
	return updated.Clone(), nil
}
