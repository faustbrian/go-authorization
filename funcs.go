package authorization

import (
	"context"
	"errors"
)

// ErrNilFunction reports a call through a nil EvaluatorFunc or AuthorizerFunc.
// Compare with errors.Is, not error text.
var ErrNilFunction = errors.New("authorization function is nil")

// EvaluatorFunc adapts an ordinary function to Evaluator, for a policy that
// is one rule rather than an ACL, RBAC or ABAC model. The function carries the
// Evaluator obligations: cooperate with ctx, do no hidden I/O, do not mutate the
// request, and support concurrent calls when shared. A nil EvaluatorFunc
// returns ErrNilFunction rather than panicking, which Engine reports as an
// evaluation failure, never an allow.
type EvaluatorFunc func(context.Context, Request) (Decision, error)

// Evaluate calls the function.
func (evaluate EvaluatorFunc) Evaluate(ctx context.Context, request Request) (Decision, error) {
	if evaluate == nil {
		return Decision{}, ErrNilFunction
	}
	return evaluate(ctx, request)
}

// AuthorizerFunc adapts an ordinary function to Authorizer, such as a test
// double or a wrapper around another decision source. It performs no
// authentication. A nil AuthorizerFunc returns ErrNilFunction rather than
// panicking, so adapters map the call to failure, never allow.
type AuthorizerFunc func(context.Context, Request) (Decision, error)

// Decide calls the function.
func (decide AuthorizerFunc) Decide(ctx context.Context, request Request) (Decision, error) {
	if decide == nil {
		return Decision{}, ErrNilFunction
	}
	return decide(ctx, request)
}
