package policy_test

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v4/policy"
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
func ownerMayEdit(_ context.Context, subject user, resource post) (policy.Verdict, error) {
	switch {
	case subject.Tenant != resource.Tenant:
		return policy.Hide("other-tenant"), nil
	case subject.ID != resource.OwnerID:
		return policy.Forbid("not-owner"), nil
	default:
		return policy.Allow(), nil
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

			err := policy.Check(context.Background(), test.subject, test.resource, ownerMayEdit)
			if test.wantStatus == 0 {
				if err != nil {
					t.Fatalf("Check() error = %v, want allow", err)
				}
				return
			}
			var denial *policy.Denial
			if !errors.As(err, &denial) || !errors.Is(err, policy.ErrDenied) {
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

	err := policy.Check(context.Background(), 1, 2,
		func(context.Context, int, int) (policy.Verdict, error) { return policy.Verdict{}, nil })
	var denial *policy.Denial
	if !errors.As(err, &denial) || denial.Status != policy.Forbidden || denial.HTTPStatus() != http.StatusForbidden {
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
		rule      policy.Rule[int, int]
		want      error
		wantExtra error
	}{
		{"error after allow", func(context.Context, int, int) (policy.Verdict, error) {
			return policy.Allow(), errors.New("token=secret backend detail")
		}, policy.ErrRuleFailed, nil},
		{"panic", func(context.Context, int, int) (policy.Verdict, error) { panic("secret") }, policy.ErrRuleFailed, nil},
		{"canceled", func(context.Context, int, int) (policy.Verdict, error) {
			return policy.Allow(), context.Canceled
		}, policy.ErrRuleFailed, context.Canceled},
		{"deadline", func(context.Context, int, int) (policy.Verdict, error) {
			return policy.Verdict{}, context.DeadlineExceeded
		}, policy.ErrRuleFailed, context.DeadlineExceeded},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			err := policy.Check(context.Background(), 1, 2, test.rule)
			if !errors.Is(err, test.want) || (test.wantExtra != nil && !errors.Is(err, test.wantExtra)) {
				t.Fatalf("Check() error = %v, want %v and %v", err, test.want, test.wantExtra)
			}
			var denial *policy.Denial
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
	allow := func(context.Context, int, int) (policy.Verdict, error) {
		calls++
		return policy.Allow(), nil
	}
	var nilContext context.Context
	if err := policy.Check(nilContext, 1, 2, policy.Rule[int, int](allow)); !errors.Is(err, policy.ErrInvalidCheck) {
		t.Errorf("Check(nil ctx) error = %v, want ErrInvalidCheck", err)
	}
	if err := policy.Check[int, int](context.Background(), 1, 2, nil); !errors.Is(err, policy.ErrInvalidCheck) {
		t.Errorf("Check(nil rule) error = %v, want ErrInvalidCheck", err)
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if err := policy.Check(canceled, 1, 2, allow); !errors.Is(err, context.Canceled) {
		t.Errorf("Check(canceled) error = %v, want context.Canceled", err)
	}
	expired, stop := context.WithDeadline(context.Background(), time.Unix(0, 0))
	defer stop()
	if err := policy.Check(expired, 1, 2, allow); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("Check(expired) error = %v, want context.DeadlineExceeded", err)
	}
	if calls != 0 {
		t.Fatalf("rule ran %d times for rejected checks", calls)
	}
}

func TestDenialStatusLabelsAndHTTPCodes(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		status policy.DenialStatus
		label  string
		code   int
	}{
		{policy.Forbidden, "forbidden", http.StatusForbidden},
		{policy.NotFound, "not-found", http.StatusNotFound},
		{policy.DenialStatus(99), "unknown", http.StatusForbidden},
	} {
		if test.status.String() != test.label || test.status.HTTPStatus() != test.code {
			t.Errorf("status %d = %q/%d, want %q/%d", test.status, test.status.String(),
				test.status.HTTPStatus(), test.label, test.code)
		}
	}
}
