package authorization

import (
	"context"
	"fmt"
	"time"
)

// AdminPermissionCheckErrorKind is the closed seven-tag read-operation error
// vocabulary. Tags start at 1; zero and unknown values are invalid.
type AdminPermissionCheckErrorKind uint8

const (
	// AdminPermissionCheckInvalidInput reports invalid typed input.
	AdminPermissionCheckInvalidInput AdminPermissionCheckErrorKind = iota + 1
	// AdminPermissionCheckUnauthenticated reports missing authenticated actor custody.
	AdminPermissionCheckUnauthenticated
	// AdminPermissionCheckForbidden reports denied administrative authority.
	AdminPermissionCheckForbidden
	// AdminPermissionCheckRateLimited carries a bounded retry delay.
	AdminPermissionCheckRateLimited
	// AdminPermissionCheckUnavailable reports a fail-closed dependency failure.
	AdminPermissionCheckUnavailable
	// AdminPermissionCheckCancelled preserves context.Canceled identity.
	AdminPermissionCheckCancelled
	// AdminPermissionCheckDeadlineExceeded preserves context.DeadlineExceeded identity.
	AdminPermissionCheckDeadlineExceeded
)

// AdminPermissionCheckError is immutable, bounded and redacted. Only rate
// limiting carries 1s..1h RetryAfter. It cannot represent conflict or a commit.
// Constructors reject zero/unknown tags and extraneous payloads; zero/typed-nil
// errors expose invalid Kind 0 rather than accidentally authorizing an operation.
type AdminPermissionCheckError struct {
	kind       AdminPermissionCheckErrorKind
	retryAfter time.Duration
}

// NewAdminPermissionCheckError validates the exact operation tag and payload.
func NewAdminPermissionCheckError(kind AdminPermissionCheckErrorKind, retryAfter time.Duration) (*AdminPermissionCheckError, error) {
	if kind < AdminPermissionCheckInvalidInput || kind > AdminPermissionCheckDeadlineExceeded || !validAdministrativeRetry(kind == AdminPermissionCheckRateLimited, retryAfter) {
		return nil, ErrInvalidRequest
	}
	return &AdminPermissionCheckError{kind: kind, retryAfter: retryAfter}, nil
}

// Kind returns the exact tag, or 0 for an invalid nil/zero error.
func (failure *AdminPermissionCheckError) Kind() AdminPermissionCheckErrorKind {
	if failure == nil {
		return 0
	}
	return failure.kind
}

// RetryAfter returns the original rate-limit delay, zero for all other tags.
func (failure *AdminPermissionCheckError) RetryAfter() time.Duration {
	if failure == nil {
		return 0
	}
	return failure.retryAfter
}

// Error returns a fixed bounded message without request facts or credentials.
func (failure *AdminPermissionCheckError) Error() string {
	switch failure.Kind() {
	case AdminPermissionCheckInvalidInput:
		return "authorization permission-check: invalid input"
	case AdminPermissionCheckUnauthenticated:
		return "authorization permission-check: unauthenticated"
	case AdminPermissionCheckForbidden:
		return "authorization permission-check: forbidden"
	case AdminPermissionCheckRateLimited:
		return "authorization permission-check: rate limited"
	case AdminPermissionCheckUnavailable:
		return "authorization permission-check: unavailable"
	case AdminPermissionCheckCancelled:
		return "authorization permission-check: cancelled"
	case AdminPermissionCheckDeadlineExceeded:
		return "authorization permission-check: deadline exceeded"
	default:
		return "authorization permission-check: invalid error"
	}
}

// Unwrap preserves standard cancellation and applicable existing error identities.
func (failure *AdminPermissionCheckError) Unwrap() error {
	switch failure.Kind() {
	case AdminPermissionCheckInvalidInput:
		return ErrInvalidRequest
	case AdminPermissionCheckUnavailable:
		return ErrDecisionUnavailable
	case AdminPermissionCheckCancelled:
		return context.Canceled
	case AdminPermissionCheckDeadlineExceeded:
		return context.DeadlineExceeded
	case AdminPermissionCheckUnauthenticated, AdminPermissionCheckForbidden, AdminPermissionCheckRateLimited:
		return nil
	default:
		return nil
	}
}

// Format redacts payloads for every fmt verb and flag.
func (failure *AdminPermissionCheckError) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte(failure.Error()))
}

// AdminUserRoleSetErrorKind is the closed nine-tag mutation-operation error
// vocabulary. Tags start at 1; zero/unknown tags cannot describe an outcome.
type AdminUserRoleSetErrorKind uint8

const (
	// AdminUserRoleSetInvalidInput reports invalid typed mutation input.
	AdminUserRoleSetInvalidInput AdminUserRoleSetErrorKind = iota + 1
	// AdminUserRoleSetUnauthenticated reports missing authenticated actor custody.
	AdminUserRoleSetUnauthenticated
	// AdminUserRoleSetForbidden reports denied current administrative authority.
	AdminUserRoleSetForbidden
	// AdminUserRoleSetConflict reports an optimistic authority conflict.
	AdminUserRoleSetConflict
	// AdminUserRoleSetRateLimited carries a bounded retry delay.
	AdminUserRoleSetRateLimited
	// AdminUserRoleSetUnavailable reports a fail-closed dependency failure.
	AdminUserRoleSetUnavailable
	// AdminUserRoleSetCancelled preserves context.Canceled identity.
	AdminUserRoleSetCancelled
	// AdminUserRoleSetDeadlineExceeded preserves context.DeadlineExceeded identity.
	AdminUserRoleSetDeadlineExceeded
	// AdminUserRoleSetUnknownCommit retains the original command for reconciliation.
	AdminUserRoleSetUnknownCommit
)

// AdminUserRoleSetError is immutable and redacted. Only rate limiting carries
// 1s..1h delay, and only UnknownCommit carries a canonical nonzero CommandID.
// Unknown must reconcile that original command before another mutation attempt;
// this error is neither a commit receipt nor permission to retry a new command.
type AdminUserRoleSetError struct {
	kind       AdminUserRoleSetErrorKind
	retryAfter time.Duration
	commandID  CommandID
}

// NewAdminUserRoleSetError rejects unknown tags and foreign/missing payloads.
func NewAdminUserRoleSetError(kind AdminUserRoleSetErrorKind, retryAfter time.Duration, commandID CommandID) (*AdminUserRoleSetError, error) {
	if kind < AdminUserRoleSetInvalidInput || kind > AdminUserRoleSetUnknownCommit || !validAdministrativeRetry(kind == AdminUserRoleSetRateLimited, retryAfter) {
		return nil, ErrInvalidRequest
	}
	if kind == AdminUserRoleSetUnknownCommit {
		if _, err := NewCommandID(string(commandID)); err != nil {
			return nil, err
		}
	} else if commandID != "" {
		return nil, ErrInvalidRequest
	}
	return &AdminUserRoleSetError{kind: kind, retryAfter: retryAfter, commandID: commandID}, nil
}

// Kind returns the exact tag, or 0 for an invalid nil/zero error.
func (failure *AdminUserRoleSetError) Kind() AdminUserRoleSetErrorKind {
	if failure == nil {
		return 0
	}
	return failure.kind
}

// RetryAfter returns only the original rate-limit delay.
func (failure *AdminUserRoleSetError) RetryAfter() time.Duration {
	if failure == nil {
		return 0
	}
	return failure.retryAfter
}

// CommandID returns only the original UnknownCommit reconciliation identity.
func (failure *AdminUserRoleSetError) CommandID() CommandID {
	if failure == nil {
		return ""
	}
	return failure.commandID
}

// Error returns a fixed message without actor, target, key or command contents.
func (failure *AdminUserRoleSetError) Error() string {
	switch failure.Kind() {
	case AdminUserRoleSetInvalidInput:
		return "authorization user-role-set: invalid input"
	case AdminUserRoleSetUnauthenticated:
		return "authorization user-role-set: unauthenticated"
	case AdminUserRoleSetForbidden:
		return "authorization user-role-set: forbidden"
	case AdminUserRoleSetConflict:
		return "authorization user-role-set: conflict"
	case AdminUserRoleSetRateLimited:
		return "authorization user-role-set: rate limited"
	case AdminUserRoleSetUnavailable:
		return "authorization user-role-set: unavailable"
	case AdminUserRoleSetCancelled:
		return "authorization user-role-set: cancelled"
	case AdminUserRoleSetDeadlineExceeded:
		return "authorization user-role-set: deadline exceeded"
	case AdminUserRoleSetUnknownCommit:
		return "authorization user-role-set: unknown commit"
	default:
		return "authorization user-role-set: invalid error"
	}
}

// Unwrap preserves standard context and applicable existing error identities.
func (failure *AdminUserRoleSetError) Unwrap() error {
	switch failure.Kind() {
	case AdminUserRoleSetInvalidInput:
		return ErrInvalidRequest
	case AdminUserRoleSetConflict:
		return ErrRevisionConflict
	case AdminUserRoleSetUnavailable:
		return ErrDecisionUnavailable
	case AdminUserRoleSetCancelled:
		return context.Canceled
	case AdminUserRoleSetDeadlineExceeded:
		return context.DeadlineExceeded
	case AdminUserRoleSetUnauthenticated, AdminUserRoleSetForbidden, AdminUserRoleSetRateLimited, AdminUserRoleSetUnknownCommit:
		return nil
	default:
		return nil
	}
}

// Format redacts all payloads for every fmt verb and flag.
func (failure *AdminUserRoleSetError) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte(failure.Error()))
}

func validAdministrativeRetry(limited bool, retry time.Duration) bool {
	if limited {
		return retry >= time.Second && retry <= time.Hour
	}
	return retry == 0
}
