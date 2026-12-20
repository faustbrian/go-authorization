package authorization_test

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	auth "github.com/faustbrian/go-authorization/v5"
	"github.com/faustbrian/go-authorization/v5/rbac"
)

const statementA auth.StatementID = "AAAAAAAAAAAAAAAAAAAAAA"
const statementB auth.StatementID = "AAAAAAAAAAAAAAAAAAAAAQ"

func identityRequest() auth.Request {
	return auth.Request{Subject: auth.Subject{Kind: auth.SubjectUser, ID: "alice"}, Action: "document.read", Resource: auth.Resource{Type: "document", ID: "doc-1"}, Tenant: "acme"}
}

func TestIdentityCanonicalIDs(t *testing.T) {
	for _, value := range []string{"document.read", "a", strings.Repeat("a", 128), "literal*"} {
		if got, err := auth.NewPermissionID(value); err != nil || string(got) != value {
			t.Fatalf("permission %q: %v", value, err)
		}
		if got, err := auth.NewRoleID(value); err != nil || string(got) != value {
			t.Fatalf("role %q: %v", value, err)
		}
	}
	for _, value := range []string{"", " leading", "two words", "tab\t", "é", strings.Repeat("a", 129), "a\x7f"} {
		if _, err := auth.NewPermissionID(value); !errors.Is(err, auth.ErrInvalidPermissionStatement) {
			t.Fatalf("accepted permission %q: %v", value, err)
		}
		if _, err := auth.NewRoleID(value); !errors.Is(err, auth.ErrInvalidRequest) {
			t.Fatalf("accepted role %q: %v", value, err)
		}
	}
	if _, err := auth.NewStatementID(string(statementA)); err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{"", strings.Repeat("A", 21), strings.Repeat("A", 23), strings.Repeat("A", 21) + "B", strings.Repeat("A", 21) + "=", strings.Repeat("A", 21) + "/"} {
		if _, err := auth.NewStatementID(value); !errors.Is(err, auth.ErrInvalidPermissionStatement) {
			t.Fatalf("accepted noncanonical statement %q: %v", value, err)
		}
	}
}

func TestIdentityRoleReplacementAndOwnership(t *testing.T) {
	input := []auth.StatementID{statementA, statementB}
	role, err := auth.NewRole("reader", "Cafe\u0301", input, 1)
	if err != nil {
		t.Fatal(err)
	}
	input[0] = statementB
	if role.Name != "Café" || role.StatementIDs[0] != statementA {
		t.Fatalf("role not normalized/owned: %#v", role)
	}
	clone := role.Clone()
	clone.StatementIDs[0] = statementB
	if role.StatementIDs[0] != statementA {
		t.Fatal("clone aliases role")
	}
	next, err := role.Replace(1, "Editor", []auth.StatementID{statementB}, 2)
	if err != nil || next.RoleID != role.RoleID || next.Version != 2 || role.Version != 1 {
		t.Fatalf("replace: %#v %v", next, err)
	}
	if _, err := role.Replace(2, "Editor", nil, 3); !errors.Is(err, auth.ErrRevisionConflict) {
		t.Fatalf("stale replacement: %v", err)
	}
	if _, err := role.Replace(1, "Editor", nil, 1); !errors.Is(err, auth.ErrRevisionNotMonotonic) {
		t.Fatalf("non-increasing version: %v", err)
	}
	for _, name := range []string{"", " leading", "trailing ", "control\nname", strings.Repeat("a", 129), string([]byte{0xff})} {
		if _, err := auth.NewRole("reader", name, nil, 1); !errors.Is(err, auth.ErrInvalidRequest) {
			t.Fatalf("accepted role name %q: %v", name, err)
		}
	}
	for _, ids := range [][]auth.StatementID{{statementB, statementA}, {statementA, statementA}, {"bad"}, make([]auth.StatementID, 257)} {
		if _, err := auth.NewRole("reader", "Reader", ids, 1); !errors.Is(err, auth.ErrInvalidRequest) {
			t.Fatalf("accepted statements: %v", err)
		}
	}
}

func TestIdentityPermissionConditions(t *testing.T) {
	statement := auth.PermissionStatement{PermissionID: "read", ResourceType: "document", Action: "document.read", Conditions: []auth.Condition{
		{Attribute: "active", Operator: auth.ConditionOperatorEqual, Value: auth.BoolValue(true)},
		{Attribute: "age", Operator: auth.ConditionOperatorGreater, Value: auth.IntValue(18)},
	}}
	if err := statement.Validate(); err != nil {
		t.Fatal(err)
	}
	clone := statement.Clone()
	clone.Conditions[0].Attribute = "other"
	if statement.Conditions[0].Attribute != "active" {
		t.Fatal("condition slice aliases clone")
	}
	for _, conditions := range [][]auth.Condition{
		{statement.Conditions[1], statement.Conditions[0]},
		{statement.Conditions[0], statement.Conditions[0]},
		{{Attribute: "active", Value: auth.BoolValue(true)}},
		{{Attribute: "age", Operator: auth.ConditionOperatorGreater, Value: auth.BoolValue(true)}},
		make([]auth.Condition, 65),
	} {
		invalid := statement.Clone()
		invalid.Conditions = conditions
		if err := invalid.Validate(); !errors.Is(err, auth.ErrInvalidPermissionStatement) {
			t.Fatalf("accepted invalid conditions: %v", err)
		}
	}
	for _, test := range []struct {
		name      string
		condition auth.Condition
		actual    auth.Value
		want      bool
		wantErr   bool
	}{
		{"equal", auth.Condition{Attribute: "a", Operator: auth.ConditionOperatorEqual, Value: auth.IntValue(18)}, auth.IntValue(18), true, false},
		{"no numeric coercion", auth.Condition{Attribute: "a", Operator: auth.ConditionOperatorEqual, Value: auth.IntValue(18)}, auth.StringValue("18"), false, true},
		{"missing not inequality", auth.Condition{Attribute: "a", Operator: auth.ConditionOperatorNotEqual, Value: auth.IntValue(18)}, auth.Value{}, false, true},
		{"ordered", statement.Conditions[1], auth.IntValue(21), true, false},
		{"contains", auth.Condition{Attribute: "a", Operator: auth.ConditionOperatorContains, Value: auth.StringValue("editor")}, auth.StringSetValue([]string{"editor", "reader"}), true, false},
		{"contains exact", auth.Condition{Attribute: "a", Operator: auth.ConditionOperatorContains, Value: auth.StringValue("edit")}, auth.StringSetValue([]string{"editor"}), false, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := test.condition.Match(test.actual)
			if got != test.want || (err != nil) != test.wantErr {
				t.Fatalf("match=%v err=%v", got, err)
			}
		})
	}
}

func TestIdentityAssignmentAndRoleDispositions(t *testing.T) {
	impact := auth.AssignmentImpact{AssignmentCount: 10000, SubjectCount: 5}
	for _, disposition := range []auth.AssignmentDisposition{auth.AssignmentDispositionRemove, auth.AssignmentDispositionReassign} {
		replacement := auth.RoleID("")
		if disposition == auth.AssignmentDispositionReassign {
			replacement = "replacement"
		}
		if err := disposition.Validate(impact, replacement); err != nil {
			t.Fatal(err)
		}
	}
	for _, impact := range []auth.AssignmentImpact{{AssignmentCount: 10001}, {SubjectCount: 10001}, {AssignmentCount: 1, Truncated: true}} {
		if err := auth.AssignmentDispositionRemove.Validate(impact, ""); err == nil {
			t.Fatal("accepted unbounded/incomplete impact")
		}
	}
	if err := auth.AssignmentDispositionUnspecified.Validate(auth.AssignmentImpact{}, ""); err == nil {
		t.Fatal("accepted unspecified")
	}
	if err := auth.AssignmentDispositionReject.Validate(impact, ""); err == nil {
		t.Fatal("reject accepted existing assignments")
	}
	if err := auth.AssignmentDispositionReassign.Validate(impact, ""); err == nil {
		t.Fatal("reassign without replacement")
	}
	if err := auth.RoleDispositionDetach.Validate(256, ""); err != nil {
		t.Fatal(err)
	}
	if err := auth.RoleDispositionReplace.Validate(1, "replacement"); err != nil {
		t.Fatal(err)
	}
	for _, disposition := range []auth.RoleDisposition{auth.RoleDispositionUnspecified, auth.RoleDisposition(255)} {
		if err := disposition.Validate(0, ""); err == nil {
			t.Fatal("accepted unspecified/unknown role disposition")
		}
	}
	if err := auth.RoleDispositionDetach.Validate(257, ""); err == nil {
		t.Fatal("accepted oversized role impact")
	}
}

func TestIdentityProjectionAndContextOwnSlicesAndFacts(t *testing.T) {
	request := identityRequest()
	request.Subject.Groups = []auth.SubjectID{"group"}
	request.Subject.Attributes = auth.Attributes{"active": auth.BoolValue(true)}
	request.Resource.Attributes = auth.Attributes{"owner": auth.StringValue("alice")}
	request.Attributes = auth.Attributes{"trusted": auth.BoolValue(true)}
	request.Environment.Attributes = auth.Attributes{"network": auth.StringValue("private")}
	dc := auth.DecisionContext{Request: request, PolicyRevision: 3, CorrelationID: "trace"}
	if err := dc.Validate(); err != nil {
		t.Fatal(err)
	}
	cloned := dc.Clone()
	cloned.Request.Subject.Groups[0] = "changed"
	cloned.Request.Subject.Attributes["active"] = auth.BoolValue(false)
	cloned.Request.Resource.Attributes["owner"] = auth.StringValue("bob")
	cloned.Request.Attributes["trusted"] = auth.BoolValue(false)
	cloned.Request.Environment.Attributes["network"] = auth.StringValue("public")
	if request.Subject.Groups[0] != "group" || !request.Subject.Attributes["active"].Equal(auth.BoolValue(true)) || !request.Resource.Attributes["owner"].Equal(auth.StringValue("alice")) || !request.Attributes["trusted"].Equal(auth.BoolValue(true)) || !request.Environment.Attributes["network"].Equal(auth.StringValue("private")) {
		t.Fatal("context clone aliases caller state")
	}
	projection := auth.SubjectProjection{Subject: request.Subject, Roles: []string{"reader"}, StatementIDs: []auth.StatementID{statementA}, Revision: 3}
	if err := projection.Validate(); err != nil {
		t.Fatal(err)
	}
	copy := projection.Clone()
	copy.Roles[0] = "owner"
	copy.StatementIDs[0] = statementB
	copy.Subject.Groups[0] = "other"
	if projection.Roles[0] != "reader" || projection.StatementIDs[0] != statementA || projection.Subject.Groups[0] != "group" {
		t.Fatal("projection clone aliases input")
	}
	projection.Roles = []string{"reader", "reader"}
	if err := projection.Validate(); err == nil {
		t.Fatal("accepted duplicate roles")
	}
	for _, invalid := range []auth.DecisionContext{{Request: request}, {Request: request, PolicyRevision: 1, CorrelationID: strings.Repeat("a", 129)}, {PolicyRevision: 1}} {
		if err := invalid.Validate(); err == nil {
			t.Fatal("accepted incomplete context")
		}
	}
}

func TestIdentityDecisionServiceUsesExistingTenantRBAC(t *testing.T) {
	role, err := auth.NewRole("reader", "Administrator", []auth.StatementID{statementA}, 1)
	if err != nil {
		t.Fatal(err)
	}
	statement := auth.PermissionStatement{PermissionID: "read", Action: "document.read", ResourceType: "document"}
	if err := statement.Validate(); err != nil {
		t.Fatal(err)
	}
	evaluator, err := rbac.New([]rbac.Role{{ID: rbac.RoleID(role.RoleID), Tenant: "acme"}}, []rbac.Permission{{ID: auth.PolicyID(statementA), RoleID: rbac.RoleID(role.RoleID), Tenant: "acme", Action: statement.Action, ResourceType: statement.ResourceType, Effect: auth.Allow}}, []rbac.Assignment{{ID: "alice-reader", Subject: identityRequest().Subject, RoleID: rbac.RoleID(role.RoleID), Tenant: "acme"}})
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := auth.NewSnapshot(7, auth.DenyOverrides, auth.PolicyDefinition{ID: "identity-rbac", Evaluator: evaluator})
	if err != nil {
		t.Fatal(err)
	}
	engine, err := auth.NewEngine(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	service, err := auth.NewDecisionService(engine)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name    string
		tenant  auth.TenantID
		action  auth.Action
		subject auth.SubjectID
		want    auth.Outcome
	}{
		{"allow", "acme", "document.read", "alice", auth.Allow},
		{"other tenant", "other", "document.read", "alice", auth.Deny},
		{"role name grants nothing", "acme", "document.delete", "alice", auth.Deny},
		{"unassigned subject", "acme", "document.read", "bob", auth.Deny},
		{"no wildcard expansion", "acme", "document.*", "alice", auth.Deny},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := identityRequest()
			request.Tenant = test.tenant
			request.Action = test.action
			request.Subject.ID = test.subject
			decision, err := service.Decide(t.Context(), auth.DecisionContext{Request: request, PolicyRevision: 7})
			if err != nil || decision.Outcome != test.want || decision.Revision != 7 {
				t.Fatalf("decision=%#v err=%v", decision, err)
			}
		})
	}
	decision, err := service.Decide(t.Context(), auth.DecisionContext{Request: identityRequest(), PolicyRevision: 6})
	if decision.Outcome != auth.Deny || !errors.Is(err, auth.ErrRevisionConflict) {
		t.Fatalf("stale revision: %#v %v", decision, err)
	}
}

func TestIdentityDecisionServiceFailsClosedAndRedactsDependencies(t *testing.T) {
	for _, test := range []struct {
		name    string
		source  auth.AuthorizerFunc
		wantErr error
	}{
		{"dependency error", func(context.Context, auth.Request) (auth.Decision, error) {
			return auth.Decision{Outcome: auth.Allow, Revision: 7}, errors.New("private-token")
		}, auth.ErrDecisionUnavailable},
		{"panic", func(context.Context, auth.Request) (auth.Decision, error) { panic("private-token") }, auth.ErrPolicyPanic},
		{"invalid outcome", func(context.Context, auth.Request) (auth.Decision, error) {
			return auth.Decision{Outcome: auth.Outcome(42), Revision: 7}, nil
		}, auth.ErrInvalidOutcome},
		{"not applicable", func(context.Context, auth.Request) (auth.Decision, error) {
			return auth.Decision{Outcome: auth.NotApplicable, Revision: 7}, nil
		}, auth.ErrInvalidOutcome},
	} {
		t.Run(test.name, func(t *testing.T) {
			service, err := auth.NewDecisionService(test.source)
			if err != nil {
				t.Fatal(err)
			}
			decision, err := service.Decide(t.Context(), auth.DecisionContext{Request: identityRequest(), PolicyRevision: 7})
			if decision.Outcome != auth.Deny || !errors.Is(err, test.wantErr) {
				t.Fatalf("decision=%#v err=%v", decision, err)
			}
			if strings.Contains(fmt.Sprintf("%+v %#v", err, err), "private-token") {
				t.Fatal("dependency secret escaped")
			}
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	service, err := auth.NewDecisionService(auth.AuthorizerFunc(func(context.Context, auth.Request) (auth.Decision, error) {
		cancel()
		return auth.Decision{Outcome: auth.Allow, Revision: 7}, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	decision, err := service.Decide(ctx, auth.DecisionContext{Request: identityRequest(), PolicyRevision: 7})
	if decision.Outcome != auth.Deny || !errors.Is(err, context.Canceled) {
		t.Fatalf("late cancellation: %#v %v", decision, err)
	}
	if _, err := auth.NewDecisionService(nil); !errors.Is(err, auth.ErrNilAuthorizer) {
		t.Fatalf("nil source: %v", err)
	}
}

func TestIdentityProfileAdmissionBoundaries(t *testing.T) {
	for _, role := range []auth.Role{
		{Name: "Reader", Version: 1},
		{RoleID: "reader", Name: "Reader"},
		{RoleID: "reader", Name: "Cafe\u0301", Version: 1},
	} {
		if err := role.Validate(); !errors.Is(err, auth.ErrInvalidRequest) {
			t.Fatalf("accepted invalid role %#v: %v", role, err)
		}
	}
	for _, statement := range []auth.PermissionStatement{
		{ResourceType: "document", Action: "read"},
		{PermissionID: "read", Action: "read"},
		{PermissionID: "read", ResourceType: "document"},
	} {
		if err := statement.Validate(); !errors.Is(err, auth.ErrInvalidPermissionStatement) {
			t.Fatalf("accepted incomplete statement: %v", err)
		}
	}
	statements := make([]auth.StatementID, 256)
	for i := range statements {
		var raw [16]byte
		raw[15] = byte(i)
		statements[i] = auth.StatementID(base64.RawURLEncoding.EncodeToString(raw[:]))
	}
	slices.Sort(statements)
	if _, err := auth.NewRole("reader", "Reader", statements, 1); err != nil {
		t.Fatalf("256 statement limit: %v", err)
	}
	roles := make([]string, 128)
	for i := range roles {
		roles[i] = fmt.Sprintf("role-%03d", i)
	}
	projection := auth.SubjectProjection{Subject: identityRequest().Subject, Roles: roles, StatementIDs: statements, Revision: 1}
	if err := projection.Validate(); err != nil {
		t.Fatalf("projection limits: %v", err)
	}
	for _, mutate := range []func(*auth.SubjectProjection){
		func(p *auth.SubjectProjection) { p.Roles = append(p.Roles, "role-128") },
		func(p *auth.SubjectProjection) { p.StatementIDs = append(p.StatementIDs, statementB) },
		func(p *auth.SubjectProjection) { p.Roles = []string{"z", "a"} },
		func(p *auth.SubjectProjection) { p.Revision = 0 },
		func(p *auth.SubjectProjection) { p.Subject.ID = "" },
	} {
		invalid := projection.Clone()
		mutate(&invalid)
		if err := invalid.Validate(); err == nil {
			t.Fatal("accepted invalid projection")
		}
	}
	conditions := make([]auth.Condition, 64)
	for i := range conditions {
		conditions[i] = auth.Condition{Attribute: auth.AttributeName(fmt.Sprintf("a%02d", i)), Operator: auth.ConditionOperatorEqual, Value: auth.BoolValue(true)}
	}
	statement := auth.PermissionStatement{PermissionID: "read", ResourceType: "document", Action: "read", Conditions: conditions}
	if err := statement.Validate(); err != nil {
		t.Fatalf("64 condition limit: %v", err)
	}
	if err := auth.AssignmentDisposition(255).Validate(auth.AssignmentImpact{}, ""); err == nil {
		t.Fatal("unknown assignment disposition accepted")
	}
	if err := auth.RoleDispositionReject.Validate(1, ""); err == nil {
		t.Fatal("role reject accepted impact")
	}
	if err := auth.RoleDispositionReplace.Validate(1, ""); err == nil {
		t.Fatal("role replace accepted missing replacement")
	}
	if err := auth.AssignmentDispositionRemove.Validate(auth.AssignmentImpact{AssignmentCount: 1}, "replacement"); err == nil {
		t.Fatal("remove accepted hidden replacement")
	}
}
