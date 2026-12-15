package rule_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v4/rule"
)

type user struct {
	ID     string
	Tenant string
}

type post struct {
	OwnerID string
	Tenant  string
}

// ownerMayEdit hides posts in other tenants and forbids non-owners.
func ownerMayEdit(_ context.Context, subject user, resource post) (rule.Verdict, error) {
	switch {
	case subject.Tenant != resource.Tenant:
		return rule.Hide("other-tenant"), nil
	case subject.ID != resource.OwnerID:
		return rule.Forbid("not-owner"), nil
	default:
		return rule.Allow(), nil
	}
}

func TestCheckAllowsAndDeniesWithTheChosenStatus(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		subject    user
		resource   post
		wantStatus int
		wantReason string
	}{
		{"owner", user{ID: "u1", Tenant: "t1"}, post{OwnerID: "u1", Tenant: "t1"}, 0, ""},
		{"same tenant, not owner", user{ID: "u2", Tenant: "t1"}, post{OwnerID: "u1", Tenant: "t1"}, http.StatusForbidden, "not-owner"},
		{"other tenant", user{ID: "u1", Tenant: "t2"}, post{OwnerID: "u1", Tenant: "t1"}, http.StatusNotFound, "other-tenant"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			err := rule.Check(context.Background(), test.subject, test.resource, ownerMayEdit)
			if test.wantStatus == 0 {
				if err != nil {
					t.Fatalf("Check() error = %v, want allow", err)
				}
				return
			}
			var denial *rule.Denial
			if !errors.As(err, &denial) || !errors.Is(err, rule.ErrDenied) {
				t.Fatalf("Check() error = %v, want *Denial", err)
			}
			if denial.HTTPStatus() != test.wantStatus || string(denial.Reason) != test.wantReason {
				t.Fatalf("Denial = %+v (HTTP %d), want HTTP %d reason %q",
					denial, denial.HTTPStatus(), test.wantStatus, test.wantReason)
			}
		})
	}
}

func TestCheckRefusesWhenTheRuleReturnsNoExplicitAllow(t *testing.T) {
	t.Parallel()

	err := rule.Check(context.Background(), 1, 2,
		func(context.Context, int, int) (rule.Verdict, error) { return rule.Verdict{}, nil })
	var denial *rule.Denial
	if !errors.As(err, &denial) || denial.Status != rule.Forbidden || denial.HTTPStatus() != http.StatusForbidden {
		t.Fatalf("Check(zero verdict) error = %v, want a Forbidden denial", err)
	}
	if err.Error() != "authorization denied: forbidden" {
		t.Fatalf("Error() = %q", err.Error())
	}
}

func TestCheckFailsClosedOnRuleErrorsAndPanics(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		rule      rule.Rule[int, int]
		want      error
		wantExtra error
	}{
		{"error after allow", func(context.Context, int, int) (rule.Verdict, error) {
			return rule.Allow(), errors.New("token=secret backend detail")
		}, rule.ErrRuleFailed, nil},
		{"panic", func(context.Context, int, int) (rule.Verdict, error) { panic("secret") }, rule.ErrRuleFailed, nil},
		{"canceled", func(context.Context, int, int) (rule.Verdict, error) {
			return rule.Allow(), fmt.Errorf("token=secret: %w", context.Canceled)
		}, rule.ErrRuleFailed, context.Canceled},
		{"deadline", func(context.Context, int, int) (rule.Verdict, error) {
			return rule.Verdict{}, fmt.Errorf("token=secret: %w", context.DeadlineExceeded)
		}, rule.ErrRuleFailed, context.DeadlineExceeded},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			err := rule.Check(context.Background(), 1, 2, test.rule)
			if !errors.Is(err, test.want) || (test.wantExtra != nil && !errors.Is(err, test.wantExtra)) {
				t.Fatalf("Check() error = %v, want %v and %v", err, test.want, test.wantExtra)
			}
			var denial *rule.Denial
			if errors.As(err, &denial) {
				t.Fatal("rule failure reported as a denial")
			}
			if strings.Contains(err.Error(), "secret") {
				t.Fatalf("Check() error %q exposes rule error text", err.Error())
			}
		})
	}
}

func TestCheckRejectsInvalidInputsAndEndedContexts(t *testing.T) {
	t.Parallel()

	calls := 0
	allow := func(context.Context, int, int) (rule.Verdict, error) {
		calls++
		return rule.Allow(), nil
	}
	var nilContext context.Context
	if err := rule.Check(nilContext, 1, 2, rule.Rule[int, int](allow)); !errors.Is(err, rule.ErrInvalidCheck) {
		t.Errorf("Check(nil ctx) error = %v, want ErrInvalidCheck", err)
	}
	if err := rule.Check[int, int](context.Background(), 1, 2, nil); !errors.Is(err, rule.ErrInvalidCheck) {
		t.Errorf("Check(nil rule) error = %v, want ErrInvalidCheck", err)
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if err := rule.Check(canceled, 1, 2, allow); !errors.Is(err, context.Canceled) {
		t.Errorf("Check(canceled) error = %v, want context.Canceled", err)
	}
	expired, stop := context.WithDeadline(context.Background(), time.Unix(0, 0))
	defer stop()
	if err := rule.Check(expired, 1, 2, allow); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("Check(expired) error = %v, want context.DeadlineExceeded", err)
	}
	if calls != 0 {
		t.Fatalf("rule ran %d times for rejected checks", calls)
	}
}

func TestDenialStatusLabelsAndHTTPCodes(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		status rule.DenialStatus
		label  string
		code   int
	}{
		{rule.Forbidden, "forbidden", http.StatusForbidden},
		{rule.NotFound, "not-found", http.StatusNotFound},
		{rule.DenialStatus(99), "unknown", http.StatusForbidden},
	} {
		if test.status.String() != test.label || test.status.HTTPStatus() != test.code {
			t.Errorf("status %d = %q/%d, want %q/%d", test.status, test.status.String(),
				test.status.HTTPStatus(), test.label, test.code)
		}
	}
}

func TestCheckRefusesWhenTheContextEndsDuringTheRule(t *testing.T) {
	t.Parallel()

	t.Run("canceled", func(t *testing.T) {
		t.Parallel()

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		err := rule.Check(ctx, 1, 2, func(context.Context, int, int) (rule.Verdict, error) {
			cancel()
			return rule.Allow(), nil
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Check(canceled during an allowing rule) error = %v, want context.Canceled", err)
		}
	})
	t.Run("deadline", func(t *testing.T) {
		t.Parallel()

		ctx, cancel := context.WithTimeout(context.Background(), time.Millisecond)
		defer cancel()
		err := rule.Check(ctx, 1, 2, func(ctx context.Context, _, _ int) (rule.Verdict, error) {
			<-ctx.Done()
			return rule.Allow(), nil
		})
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Check(deadline during an allowing rule) error = %v, want context.DeadlineExceeded", err)
		}
	})
}
