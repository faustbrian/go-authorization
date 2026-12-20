package authorization

import (
	"cmp"
	"encoding/base64"
	"errors"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

var (
	// ErrInvalidPermissionStatement reports an invalid permission identity, statement or condition without retaining input.
	ErrInvalidPermissionStatement = errors.New("invalid authorization permission statement")
	// ErrAssignmentLimit reports incomplete or oversized assignment impact.
	ErrAssignmentLimit = errors.New("authorization assignment impact exceeds limit")
	// ErrStatementNotFound reports a missing exact statement, not an empty policy grant.
	ErrStatementNotFound = errors.New("authorization statement not found")
)

// PermissionID is an exact, case-sensitive stable permission label of 1..128
// printable non-space ASCII bytes. Wildcard-looking bytes have no special meaning.
// A direct conversion bypasses construction; statements revalidate the identity.
type PermissionID string

// NewPermissionID validates without trimming, normalization or wildcard expansion.
func NewPermissionID(value string) (PermissionID, error) {
	if !validIdentityLabel(value) {
		return "", ErrInvalidPermissionStatement
	}
	return PermissionID(value), nil
}

// RoleID is an exact 1..128 printable non-space ASCII byte identity. A role's
// display name never grants authority; scope and assignment remain caller-owned.
type RoleID string

// NewRoleID validates without trimming, normalization or wildcard expansion.
func NewRoleID(value string) (RoleID, error) {
	if !validIdentityLabel(value) {
		return "", ErrInvalidRequest
	}
	return RoleID(value), nil
}

// StatementID is the canonical unpadded base64url encoding of exactly 16 bytes
// (22 characters). It identifies a statement, not permission to use it.
type StatementID string

// NewStatementID rejects padding, nonzero trailing bits and non-base64url input.
// It does not generate an identity or establish the statement's authority.
func NewStatementID(value string) (StatementID, error) {
	if len(value) != 22 {
		return "", ErrInvalidPermissionStatement
	}
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(value)
	if err != nil || len(decoded) != 16 || base64.RawURLEncoding.EncodeToString(decoded) != value {
		return "", ErrInvalidPermissionStatement
	}
	return StatementID(value), nil
}

func validIdentityLabel(value string) bool {
	if len(value) < 1 || len(value) > 128 {
		return false
	}
	for i := range len(value) {
		if value[i] < 0x21 || value[i] > 0x7e {
			return false
		}
	}
	return true
}

// ConditionOperator is a closed operand operation with no implicit conversion.
type ConditionOperator uint8

const (
	// ConditionOperatorUnspecified is invalid.
	ConditionOperatorUnspecified ConditionOperator = iota
	// ConditionOperatorEqual compares values of the same kind for equality.
	ConditionOperatorEqual
	// ConditionOperatorNotEqual compares values of the same kind for inequality; missing is never a match.
	ConditionOperatorNotEqual
	// ConditionOperatorContains requires a string-set actual operand and an exact string condition value.
	ConditionOperatorContains
	// ConditionOperatorLess orders compatible strings, integers, floats or times.
	ConditionOperatorLess
	// ConditionOperatorGreater orders compatible strings, integers, floats or times.
	ConditionOperatorGreater
)

// Condition constrains one exact caller-mapped attribute. Values retain the
// existing immutable Value representation; callers own fact authority and byte
// admission. No implicit attribute source lookup or type conversion occurs.
type Condition struct {
	// Attribute is the exact nonempty name within the consumer's selected fact source.
	Attribute AttributeName
	// Operator must be one of the explicit nonzero operations.
	Operator ConditionOperator
	// Value is a present operand compatible with Operator.
	Value Value
}

// Validate admits an explicit operation and usable operand; errors never echo values.
func (condition Condition) Validate() error {
	if condition.Attribute == "" || condition.Value.kind == ValueMissing || condition.Value.kind > ValueStringSet {
		return ErrInvalidPermissionStatement
	}
	if condition.Value.kind == ValueIP && !condition.Value.ipVal.IsValid() {
		return ErrInvalidPermissionStatement
	}
	switch condition.Operator {
	case ConditionOperatorEqual, ConditionOperatorNotEqual:
		return nil
	case ConditionOperatorContains:
		if condition.Value.kind == ValueString {
			return nil
		}
	case ConditionOperatorLess, ConditionOperatorGreater:
		//glippy:ignore duplicate-call-argument -- Self-comparison checks whether the value supports ordering.
		if _, ok := condition.Value.Compare(condition.Value); ok {
			return nil
		}
	case ConditionOperatorUnspecified:
		return ErrInvalidPermissionStatement
	}
	return ErrInvalidPermissionStatement
}

// Match checks an already selected fact. Missing or incompatible actual operands
// return false and ErrInvalidPermissionStatement, including for NotEqual.
// Contains is exact string-set membership, never substring/prefix matching.
func (condition Condition) Match(actual Value) (bool, error) {
	if err := condition.Validate(); err != nil {
		return false, err
	}
	if actual.kind == ValueMissing || actual.kind > ValueStringSet || (actual.kind == ValueIP && !actual.ipVal.IsValid()) {
		return false, ErrInvalidPermissionStatement
	}
	if condition.Operator == ConditionOperatorContains {
		if actual.kind != ValueStringSet {
			return false, ErrInvalidPermissionStatement
		}
		_, found := slices.BinarySearch(actual.setVal, condition.Value.stringVal)
		return found, nil
	}
	if actual.kind != condition.Value.kind {
		return false, ErrInvalidPermissionStatement
	}
	switch condition.Operator {
	case ConditionOperatorEqual:
		return actual.Equal(condition.Value), nil
	case ConditionOperatorNotEqual:
		return !actual.Equal(condition.Value), nil
	case ConditionOperatorLess, ConditionOperatorGreater:
		order, ok := actual.Compare(condition.Value)
		if !ok {
			return false, ErrInvalidPermissionStatement
		}
		if condition.Operator == ConditionOperatorLess {
			return order < 0, nil
		}
		return order > 0, nil
	case ConditionOperatorUnspecified, ConditionOperatorContains:
		return false, ErrInvalidPermissionStatement
	}
	return false, ErrInvalidPermissionStatement
}

// PermissionStatement describes an exact permission, action and resource scope.
// It grants nothing without a current authorized assignment and policy evaluator.
// Empty ResourceID covers the resource type. Conditions are ANDed by consumers
// and must be sorted by attribute, operator, kind and value (bytewise text/set
// ordering); duplicates and more than 64 conditions are invalid. Values are
// immutable but not byte-capped; perform application admission before construction.
type PermissionStatement struct {
	// PermissionID is the stable exact permission label, revalidated on use.
	PermissionID PermissionID
	// ResourceType is the nonempty exact resource category.
	ResourceType ResourceType
	// ResourceID is an optional exact instance; empty means the entire type.
	ResourceID ResourceID
	// Action is the nonempty exact operation, without wildcard expansion.
	Action Action
	// Conditions is the canonical conjunction; Clone copies its mutable slice.
	Conditions []Condition
}

// Validate rejects invalid required fields, conditions, duplicates and ordering.
// It does not resolve a statement, authenticate facts or infer tenant membership.
func (statement PermissionStatement) Validate() error {
	if _, err := NewPermissionID(string(statement.PermissionID)); err != nil {
		return err
	}
	if statement.ResourceType == "" || statement.Action == "" || len(statement.Conditions) > 64 {
		return ErrInvalidPermissionStatement
	}
	for i, condition := range statement.Conditions {
		if err := condition.Validate(); err != nil {
			return err
		}
		if i > 0 && compareIdentityConditions(statement.Conditions[i-1], condition) >= 0 {
			return ErrInvalidPermissionStatement
		}
	}
	return nil
}

// Clone owns the condition slice; its immutable Value operands can be shared.
func (statement PermissionStatement) Clone() PermissionStatement {
	statement.Conditions = slices.Clone(statement.Conditions)
	return statement
}

func compareIdentityConditions(left, right Condition) int {
	if order := cmp.Compare(left.Attribute, right.Attribute); order != 0 {
		return order
	}
	if order := cmp.Compare(left.Operator, right.Operator); order != 0 {
		return order
	}
	if order := cmp.Compare(left.Value.kind, right.Value.kind); order != 0 {
		return order
	}
	if left.Value.Equal(right.Value) {
		return 0
	}
	if order, ok := left.Value.Compare(right.Value); ok {
		return order
	}
	switch left.Value.kind {
	case ValueBool:
		if !left.Value.boolVal {
			return -1
		}
		return 1
	case ValueIP:
		return left.Value.ipVal.Compare(right.Value.ipVal)
	case ValueStringSet:
		return slices.Compare(left.Value.setVal, right.Value.setVal)
	case ValueMissing, ValueNull, ValueString, ValueInt, ValueFloat, ValueTime:
		return 0
	}
	return 0
}

// Role is a versioned set of exact statement references. RoleID is immutable
// across Replace; Name is display-only, 1..128 NFC UTF-8 bytes with no controls
// or surrounding whitespace. StatementIDs are bytewise sorted, duplicate-free
// and limited to 256. Exported fields are caller-owned; use Clone on handoff and
// Validate after direct edits. Immutable values support concurrent reads.
type Role struct {
	// RoleID is stable across versioned replacement; it is not membership proof.
	RoleID RoleID
	// Name is the normalized display label, never a permission source.
	Name string
	// StatementIDs is the exact current statement set, sorted and duplicate-free.
	StatementIDs []StatementID
	// Version is positive and fences complete replacement at the owning store.
	Version uint64
}

// NewRole normalizes a valid UTF-8 name to NFC and copies the statement slice.
// It requires canonical sorted input rather than silently sorting/deduplicating.
func NewRole(id RoleID, name string, statements []StatementID, version uint64) (Role, error) {
	if !utf8.ValidString(name) || len(name) > 128 {
		return Role{}, ErrInvalidRequest
	}
	role := Role{RoleID: id, Name: norm.NFC.String(name), StatementIDs: statements, Version: version}
	if err := role.Validate(); err != nil {
		return Role{}, err
	}
	return role.Clone(), nil
}

// Validate rejects zero/invalid identities, names, versions and statement sets.
// Direct literals must already have NFC names; validation never mutates callers.
func (role Role) Validate() error {
	if _, err := NewRoleID(string(role.RoleID)); err != nil {
		return err
	}
	if role.Version == 0 || len(role.Name) < 1 || len(role.Name) > 128 || !utf8.ValidString(role.Name) || !norm.NFC.IsNormalString(role.Name) || strings.TrimSpace(role.Name) != role.Name {
		return ErrInvalidRequest
	}
	for _, r := range role.Name {
		if unicode.IsControl(r) {
			return ErrInvalidRequest
		}
	}
	return validateIdentityStatementIDs(role.StatementIDs)
}

// Clone returns an independently mutable statement slice; scalar identities share no mutable state.
func (role Role) Clone() Role {
	role.StatementIDs = slices.Clone(role.StatementIDs)
	return role
}

// Replace checks the exact expected version and a strictly increasing next
// version, preserves RoleID and replaces the complete name and statement set.
// This is an immutable value operation, not a persisted compare-and-swap.
func (role Role) Replace(expected uint64, name string, statements []StatementID, next uint64) (Role, error) {
	if err := role.Validate(); err != nil {
		return Role{}, err
	}
	if expected != role.Version {
		return Role{}, ErrRevisionConflict
	}
	if next <= role.Version {
		return Role{}, ErrRevisionNotMonotonic
	}
	return NewRole(role.RoleID, name, statements, next)
}

func validateIdentityStatementIDs(ids []StatementID) error {
	if len(ids) > 256 {
		return ErrInvalidRequest
	}
	for i, id := range ids {
		if _, err := NewStatementID(string(id)); err != nil {
			return ErrInvalidRequest
		}
		if i > 0 && ids[i-1] >= id {
			return ErrInvalidRequest
		}
	}
	return nil
}

// SubjectProjection is an application-owned current-authority view, not an
// authentication assertion. Roles and StatementIDs are bytewise sorted unique
// sets limited to 128 and 256 entries; Revision must be positive. Use Clone at
// ownership boundaries and do not mutate a shared projection during reads.
type SubjectProjection struct {
	// Subject is the complete caller-mapped subject with owned attributes/groups.
	Subject Subject
	// Roles contains exact role identities, not display names or inherited authority.
	Roles []string
	// StatementIDs contains exact current statement references.
	StatementIDs []StatementID
	// Revision identifies the immutable authority view used for this projection.
	Revision Revision
}

// Validate checks the complete subject and bounded canonical sets without fetching authority.
func (projection SubjectProjection) Validate() error {
	if projection.Revision == 0 || len(projection.Roles) > 128 {
		return ErrInvalidRequest
	}
	if err := validateIdentitySubject(projection.Subject); err != nil {
		return err
	}
	for i, role := range projection.Roles {
		if _, err := NewRoleID(role); err != nil {
			return err
		}
		if i > 0 && projection.Roles[i-1] >= role {
			return ErrInvalidRequest
		}
	}
	return validateIdentityStatementIDs(projection.StatementIDs)
}

// Clone owns all mutable slices and attribute maps. Value operands are immutable.
func (projection SubjectProjection) Clone() SubjectProjection {
	projection.Subject = cloneSubject(projection.Subject)
	projection.Roles = slices.Clone(projection.Roles)
	projection.StatementIDs = slices.Clone(projection.StatementIDs)
	return projection
}

func validateIdentitySubject(subject Subject) error {
	if subject.Kind == "" || subject.ID == "" {
		return ErrInvalidRequest
	}
	for _, group := range subject.Groups {
		if group == "" {
			return ErrInvalidRequest
		}
	}
	return nil
}

// AssignmentDisposition specifies the complete intended handling of affected
// assignments. Validation is admission only; the transaction owner must carry
// out the disposition atomically over every assignment in the exact impact.
type AssignmentDisposition uint8

const (
	// AssignmentDispositionUnspecified is invalid.
	AssignmentDispositionUnspecified AssignmentDisposition = iota
	// AssignmentDispositionReject permits only an empty assignment impact.
	AssignmentDispositionReject
	// AssignmentDispositionRemove requires removal of every affected assignment.
	AssignmentDispositionRemove
	// AssignmentDispositionReassign requires one explicit replacement role.
	AssignmentDispositionReassign
)

// AssignmentImpact is the exact pre-mutation impact, capped at 10,000 assignments
// and subjects. Truncated impact can never authorize a mutation.
type AssignmentImpact struct {
	// AssignmentCount is the exact affected assignment count, at most 10,000.
	AssignmentCount uint32
	// SubjectCount is the exact affected distinct subject count, at most AssignmentCount.
	SubjectCount uint32
	// Truncated marks incomplete impact and always prevents authorized mutation.
	Truncated bool
}

// Validate rejects truncated, inconsistent or oversized impact.
func (impact AssignmentImpact) Validate() error {
	if impact.Truncated || impact.AssignmentCount > 10000 || impact.SubjectCount > 10000 {
		return ErrAssignmentLimit
	}
	if impact.SubjectCount > impact.AssignmentCount {
		return ErrInvalidRequest
	}
	return nil
}

// Validate admits one closed disposition, exact impact and replacement identity.
// Replacement must be empty except for Reassign; it does not resolve that role.
func (disposition AssignmentDisposition) Validate(impact AssignmentImpact, replacement RoleID) error {
	if err := impact.Validate(); err != nil {
		return err
	}
	switch disposition {
	case AssignmentDispositionReject:
		if impact.AssignmentCount != 0 || replacement != "" {
			return ErrInvalidRequest
		}
	case AssignmentDispositionRemove:
		if replacement != "" {
			return ErrInvalidRequest
		}
	case AssignmentDispositionReassign:
		if _, err := NewRoleID(string(replacement)); err != nil {
			return err
		}
	case AssignmentDispositionUnspecified:
		return ErrInvalidRequest
	default:
		return ErrInvalidRequest
	}
	return nil
}

// RoleDisposition declares removal of at most 256 affected roles; it does not
// mutate assignments. The owner must execute the complete decision atomically.
type RoleDisposition uint8

const (
	// RoleDispositionUnspecified is invalid.
	RoleDispositionUnspecified RoleDisposition = iota
	// RoleDispositionReject permits only zero affected roles.
	RoleDispositionReject
	// RoleDispositionDetach removes all affected role references.
	RoleDispositionDetach
	// RoleDispositionReplace replaces all affected references with one explicit role.
	RoleDispositionReplace
)

// Validate rejects unspecified dispositions, excess impact and implicit replacement roles.
func (disposition RoleDisposition) Validate(affected uint32, replacement RoleID) error {
	if affected > 256 {
		return ErrAssignmentLimit
	}
	switch disposition {
	case RoleDispositionReject:
		if affected != 0 || replacement != "" {
			return ErrInvalidRequest
		}
	case RoleDispositionDetach:
		if replacement != "" {
			return ErrInvalidRequest
		}
	case RoleDispositionReplace:
		if _, err := NewRoleID(string(replacement)); err != nil {
			return err
		}
	case RoleDispositionUnspecified:
		return ErrInvalidRequest
	default:
		return ErrInvalidRequest
	}
	return nil
}
