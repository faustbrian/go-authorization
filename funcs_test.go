package authorization

import (
	"context"
	"errors"
	"testing"
)

func TestFunctionAdaptersCallTheFunction(t *testing.T) {
	t.Parallel()

	request := Request{Action: "edit"}
	want := Decision{Outcome: Allow, Reason: "owner"}
	var seen []Action
	evaluator := EvaluatorFunc(func(_ context.Context, got Request) (Decision, error) {
		seen = append(seen, got.Action)
		return want, nil
	})
	authorizer := AuthorizerFunc(func(_ context.Context, got Request) (Decision, error) {
		seen = append(seen, got.Action)
		return want, nil
	})
	if got, err := evaluator.Evaluate(context.Background(), request); err != nil || got.Outcome != Allow || got.Reason != "owner" {
		t.Fatalf("Evaluate() = %+v, %v", got, err)
	}
	if got, err := authorizer.Decide(context.Background(), request); err != nil || got.Outcome != Allow || got.Reason != "owner" {
		t.Fatalf("Decide() = %+v, %v", got, err)
	}
	if len(seen) != 2 || seen[0] != "edit" || seen[1] != "edit" {
		t.Fatalf("functions saw %v", seen)
	}
}

func TestNilFunctionAdaptersFailInsteadOfPanicking(t *testing.T) {
	t.Parallel()

	var evaluator EvaluatorFunc
	var authorizer AuthorizerFunc
	if got, err := evaluator.Evaluate(context.Background(), Request{}); !errors.Is(err, ErrNilFunction) || got.Outcome == Allow {
		t.Fatalf("nil EvaluatorFunc = %+v, %v, want ErrNilFunction", got, err)
	}
	if got, err := authorizer.Decide(context.Background(), Request{}); !errors.Is(err, ErrNilFunction) || got.Outcome == Allow {
		t.Fatalf("nil AuthorizerFunc = %+v, %v, want ErrNilFunction", got, err)
	}
}

func TestNilEvaluatorFuncInASnapshotFailsClosedThroughTheEngine(t *testing.T) {
	t.Parallel()

	var evaluator EvaluatorFunc
	snapshot, err := NewSnapshot(1, DenyOverrides, PolicyDefinition{ID: "nil-function", Evaluator: evaluator})
	if err != nil {
		t.Fatalf("NewSnapshot(nil EvaluatorFunc) error = %v", err)
	}
	engine, err := NewEngine(snapshot)
	if err != nil {
		t.Fatalf("NewEngine() error = %v", err)
	}
	decision, err := engine.Decide(context.Background(), validRequest())
	if decision.Outcome == Allow {
		t.Fatalf("Decide() through a nil EvaluatorFunc allowed: %+v, %v", decision, err)
	}
	if err == nil && decision.Reason != ReasonEvaluationError {
		t.Fatalf("Decide() = %+v, %v, want an evaluation failure", decision, err)
	}
}
