// Package rule runs one-function application authorization rules over typed
// subjects and resources, such as "the owner may edit". Check returns nil only
// for an explicit Allow; a refusal is a typed Denial that maps to 403 or 404,
// and a rule error, panic or ended context fails closed. It uses no manifest,
// snapshot or Engine and emits no audit events.
package rule

import (
	"context"
	"errors"
	"fmt"

	authorization "github.com/faustbrian/go-authorization/v5"
)

var (
	// ErrDenied identifies a *Denial returned by Check. Compare with errors.Is,
	// or use errors.As to read the denial's status and reason.
	ErrDenied = errors.New("authorization denied")
	// ErrRuleFailed identifies a rule that returned an error or panicked; Check
	// fails closed and keeps no rule error text. Map it to a server error.
	ErrRuleFailed = errors.New("authorization rule failed")
	// ErrInvalidCheck identifies a nil context or nil rule passed to Check.
	ErrInvalidCheck = errors.New("invalid authorization check")
)

// DenialStatus is how a denied check is reported to the caller.
type DenialStatus uint8

const (
	// Forbidden reports that the resource exists but the subject may not act on it.
	Forbidden DenialStatus = iota
	// NotFound hides the resource's existence from a subject that may not see it.
	NotFound
)

// String returns forbidden, not-found or unknown.
func (status DenialStatus) String() string {
	switch status {
	case Forbidden:
		return "forbidden"
	case NotFound:
		return "not-found"
	default:
		return "unknown"
	}
}

// HTTPStatus returns 403 for Forbidden and 404 for NotFound. An unknown status
// returns 403 so that a malformed denial still refuses. The codes are literals
// (net/http StatusForbidden and StatusNotFound) so this package stays free of
// a net/http dependency.
func (status DenialStatus) HTTPStatus() int {
	if status == NotFound {
		return 404
	}
	return 403
}

// Verdict is a rule's result. The zero Verdict is a Forbidden denial without a
// reason, so a rule that returns no explicit Allow refuses.
type Verdict struct {
	allowed bool
	status  DenialStatus
	reason  authorization.ReasonCode
}

// Allow grants the check.
func Allow() Verdict { return Verdict{allowed: true} }

// Forbid denies with status Forbidden and a non-secret diagnostic reason.
func Forbid(reason authorization.ReasonCode) Verdict {
	return Verdict{status: Forbidden, reason: reason}
}

// Hide denies with status NotFound and a non-secret diagnostic reason, for a
// subject that must not learn the resource exists.
func Hide(reason authorization.ReasonCode) Verdict {
	return Verdict{status: NotFound, reason: reason}
}

// Rule decides whether subject may act on resource. It borrows both values,
// must cooperate with ctx and must not mutate them; any value other than
// Allow refuses. A returned error or panic makes Check fail closed with
// ErrRuleFailed.
type Rule[S, R any] func(ctx context.Context, subject S, resource R) (Verdict, error)

// Denial is the typed refusal Check returns. Its Error text is fixed per
// status; Reason is the rule's non-secret diagnostic and is not in Error.
type Denial struct {
	// Status selects 403 or 404 through HTTPStatus.
	Status DenialStatus
	// Reason is the rule's diagnostic code; keep it non-secret.
	Reason authorization.ReasonCode
}

// Error returns "authorization denied: " and the status.
func (denial *Denial) Error() string {
	return ErrDenied.Error() + ": " + denial.Status.String()
}

// Unwrap returns ErrDenied.
func (denial *Denial) Unwrap() error { return ErrDenied }

// HTTPStatus returns the denial status's HTTP code, 403 or 404.
func (denial *Denial) HTTPStatus() int { return denial.Status.HTTPStatus() }

// Check runs a one-function authorization rule for a typed subject and
// resource. It returns nil only when the rule returns Allow; a refusal is a
// *Denial carrying Forbidden or NotFound; a nil ctx or rule is ErrInvalidCheck,
// a ctx that has ended before or while the rule runs returns its error (even
// when the rule allowed), and a rule error or panic is
// ErrRuleFailed with the context's cancellation or deadline error kept when
// the rule reports one. Every non-nil result refuses; only a *Denial maps to
// 403 or 404, everything else to a server error.
//
// Check is for application rules such as ownership, which compare typed
// values directly. It does not consult an Engine, snapshot or audit trail;
// compose a rule with an Engine call when both apply.
func Check[S, R any](ctx context.Context, subject S, resource R, rule Rule[S, R]) error {
	if ctx == nil || rule == nil {
		return ErrInvalidCheck
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	verdict, err := runRule(ctx, subject, resource, rule)
	// A context that ended while the rule ran refuses even an Allow, as the
	// root decision service does.
	if contextError := ctx.Err(); contextError != nil {
		return contextError
	}
	if err != nil {
		return err
	}
	if verdict.allowed {
		return nil
	}
	return &Denial{Status: verdict.status, Reason: verdict.reason}
}

func runRule[S, R any](ctx context.Context, subject S, resource R, rule Rule[S, R]) (verdict Verdict, err error) {
	defer func() {
		if recover() != nil {
			verdict, err = Verdict{}, ErrRuleFailed
		}
	}()
	verdict, err = rule(ctx, subject, resource)
	if err == nil {
		return verdict, nil
	}
	switch {
	case errors.Is(err, context.Canceled):
		return Verdict{}, fmt.Errorf("%w: %w", ErrRuleFailed, context.Canceled)
	case errors.Is(err, context.DeadlineExceeded):
		return Verdict{}, fmt.Errorf("%w: %w", ErrRuleFailed, context.DeadlineExceeded)
	default:
		return Verdict{}, ErrRuleFailed
	}
}
