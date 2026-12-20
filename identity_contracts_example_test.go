package authorization_test

import (
	"context"
	"fmt"

	authorization "github.com/faustbrian/go-authorization/v5"
	"github.com/faustbrian/go-authorization/v5/rbac"
)

func ExampleNewRole() {
	statementID, err := authorization.NewStatementID("AAAAAAAAAAAAAAAAAAAAAA")
	if err != nil {
		fmt.Println(err)
		return
	}
	statement := authorization.PermissionStatement{
		PermissionID: "document.read", ResourceType: "document", Action: "document.read",
	}
	if err := statement.Validate(); err != nil {
		fmt.Println(err)
		return
	}
	role, err := authorization.NewRole("reader", "Document reader", []authorization.StatementID{statementID}, 1)
	if err != nil {
		fmt.Println(err)
		return
	}

	// Trusted composition resolves every exact statement reference at the same
	// authority revision. This example's statement is unconditional: statements
	// with conditions must use an evaluator that enforces every condition.
	statements := map[authorization.StatementID]authorization.PermissionStatement{statementID: statement}
	permissions := make([]rbac.Permission, 0, len(role.StatementIDs))
	for _, id := range role.StatementIDs {
		current, ok := statements[id]
		if !ok {
			fmt.Println(authorization.ErrStatementNotFound)
			return
		}
		if len(current.Conditions) != 0 {
			fmt.Println("conditional statements require an enforcing evaluator")
			return
		}
		permissions = append(permissions, rbac.Permission{
			ID: authorization.PolicyID(id), RoleID: rbac.RoleID(role.RoleID), Tenant: "acme",
			Action: current.Action, ResourceType: current.ResourceType, ResourceID: current.ResourceID,
			Effect: authorization.Allow,
		})
	}
	subject := authorization.Subject{Kind: authorization.SubjectUser, ID: "alice"}
	evaluator, err := rbac.New([]rbac.Role{{ID: rbac.RoleID(role.RoleID), Tenant: "acme"}}, permissions, []rbac.Assignment{{ID: "alice-reader", Subject: subject, RoleID: rbac.RoleID(role.RoleID), Tenant: "acme"}})
	if err != nil {
		fmt.Println(err)
		return
	}
	snapshot, err := authorization.NewSnapshot(7, authorization.DenyOverrides, authorization.PolicyDefinition{ID: "identity-roles", Evaluator: evaluator})
	if err != nil {
		fmt.Println(err)
		return
	}
	engine, err := authorization.NewEngine(snapshot)
	if err != nil {
		fmt.Println(err)
		return
	}
	service, err := authorization.NewDecisionService(engine)
	if err != nil {
		fmt.Println(err)
		return
	}
	request := authorization.DecisionContext{
		PolicyRevision: 7,
		Request:        authorization.Request{Subject: subject, Tenant: "acme", Action: "document.read", Resource: authorization.Resource{Type: "document", ID: "doc-1"}},
	}
	ctx := context.Background()
	allowed, err := service.Decide(ctx, request)
	if err != nil {
		fmt.Println(err)
		return
	}
	request.Request.Tenant = "other"
	denied, err := service.Decide(ctx, request)
	if err != nil {
		fmt.Println(err)
		return
	}
	fmt.Println(allowed.Outcome, denied.Outcome)
	// Output: allow deny
}
