package authorization_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authorization/v5"
)

// Bidirectional consumer assignments prove the public boundary has exactly
// these two operations without a future identity/store import or implementation.
type administrativeOperations interface {
	AdminPermissionCheck(context.Context, auth.AdminPermissionCheckRequest) (auth.AdminPermissionCheckResult, error)
	AdminUserRoleSet(context.Context, auth.AdminUserRoleSetRequest) (auth.AdminUserRoleSetResult, error)
}

var _ administrativeOperations = auth.AuthorizationService(nil)
var _ auth.AuthorizationService = administrativeOperations(nil)

func exampleAdministrativeService() (auth.Service, error) {
	policy := auth.EvaluatorFunc(func(_ context.Context, r auth.Request) (auth.Decision, error) {
		outcome := auth.Deny
		admin := r.Subject.ID == "operator" && r.Action == "identity.admin.permission-check" && r.Resource.Type == "authorization"
		read := r.Subject.ID == "alice" && r.Action == "document.read" && r.Resource.Type == "document"
		if r.Tenant == "tenant-a" && r.Subject.Kind == auth.SubjectUser && (admin || read) {
			outcome = auth.Allow
		}
		return auth.Decision{Outcome: outcome}, nil
	})
	snapshot, err := auth.NewSnapshot(7, auth.DenyOverrides, auth.PolicyDefinition{ID: "administration", Evaluator: policy})
	if err != nil {
		return nil, err
	}
	engine, err := auth.NewEngine(snapshot)
	if err != nil {
		return nil, err
	}
	return auth.NewDecisionService(engine)
}

func ExampleAdminPermissionCheckRequest() {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	service, err := exampleAdministrativeService()
	if err != nil {
		fmt.Println(err)
		return
	}
	request := auth.AdminPermissionCheckRequest{Actor: auth.Subject{Kind: auth.SubjectUser, ID: "operator"}, Context: auth.DecisionContext{PolicyRevision: 7, Request: auth.Request{Subject: auth.Subject{Kind: auth.SubjectUser, ID: "alice"}, Tenant: "tenant-a", Action: "document.read", Resource: auth.Resource{Type: "document", ID: "doc-1"}}}}
	if err := request.Validate(); err != nil {
		fmt.Println(err)
		return
	}
	// Trusted composition has already authenticated/mapped both subjects. First
	// authorize the requesting actor; evaluating Alice alone is not admin access.
	actor := request.Context.Clone()
	actor.Request.Subject = request.Actor
	actor.Request.Action = "identity.admin.permission-check"
	actor.Request.Resource = auth.Resource{Type: "authorization"}
	admission, err := service.Decide(ctx, actor)
	if err != nil || admission.Outcome != auth.Allow {
		fmt.Println("administrative access denied")
		return
	}
	decision, err := service.Decide(ctx, request.Context)
	if err != nil {
		fmt.Println(err)
		return
	}
	result := auth.AdminPermissionCheckResult{Decision: decision}
	if err := result.Validate(request.Context.PolicyRevision); err != nil {
		fmt.Println(err)
		return
	}
	fmt.Println(result.Decision.Outcome, result.Decision.Revision)
	// Output: allow 7
}

func TestAdministrativePermissionCheckKeepsActorIndependent(t *testing.T) {
	service, err := exampleAdministrativeService()
	if err != nil {
		t.Fatal(err)
	}
	request := auth.AdminPermissionCheckRequest{Actor: auth.Subject{Kind: auth.SubjectUser, ID: "alice"}, Context: auth.DecisionContext{PolicyRevision: 7, Request: auth.Request{Subject: auth.Subject{Kind: auth.SubjectUser, ID: "alice"}, Tenant: "tenant-a", Action: "document.read", Resource: auth.Resource{Type: "document"}}}}
	if err := request.Validate(); err != nil {
		t.Fatal("complete request shape rejected", err)
	}
	target, err := service.Decide(t.Context(), request.Context)
	if err != nil || target.Outcome != auth.Allow {
		t.Fatal("independent target permission unavailable", err)
	}
	actor := request.Context.Clone()
	actor.Request.Subject = request.Actor
	actor.Request.Action = "identity.admin.permission-check"
	actor.Request.Resource = auth.Resource{Type: "authorization"}
	admission, err := service.Decide(t.Context(), actor)
	if err != nil || admission.Outcome != auth.Deny {
		t.Fatal("target permission was mistaken for administrative authority", err)
	}
}

func ExampleAdminUserRoleSetRequest() {
	key, err := auth.NewIdempotencyKey([]byte("original administrative request"))
	if err != nil {
		fmt.Println(err)
		return
	}
	request := auth.AdminUserRoleSetRequest{Actor: auth.Subject{Kind: auth.SubjectUser, ID: "operator"}, Target: auth.Subject{Kind: auth.SubjectUser, ID: "alice"}, RoleIDs: []auth.RoleID{"reader"}, ExpectedVersion: 7, IdempotencyKey: key}
	// The consumer supplies its own secret, tenant-scoped authority key. This
	// example only compares retry values; it performs no persistent mutation.
	authority := make([]byte, 32)
	authority[0] = 27
	original, err := request.BindingDigest(authority)
	if err != nil {
		fmt.Println(err)
		return
	}
	retry, err := request.Clone().BindingDigest(authority)
	if err != nil {
		fmt.Println(err)
		return
	}
	command, err := auth.NewCommandID("AQEBAQEBAQEBAQEBAQEBAQ")
	if err != nil {
		fmt.Println(err)
		return
	}
	unknown, err := auth.NewAdminUserRoleSetError(auth.AdminUserRoleSetUnknownCommit, 0, command)
	if err != nil {
		fmt.Println(err)
		return
	}
	// Resolve this original command at the mutation owner before another attempt.
	fmt.Println(original == retry, unknown.Kind(), unknown.CommandID() == command)
	// Output: true 9 true
}
