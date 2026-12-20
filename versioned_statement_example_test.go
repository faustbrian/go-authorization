package authorization_test

import (
	"errors"
	"fmt"

	auth "github.com/faustbrian/go-authorization/v5"
)

func ExampleVersionedPermissionStatement_Replace() {
	current := auth.VersionedPermissionStatement{
		StatementID: "AAAAAAAAAAAAAAAAAAAAAA", Version: 3,
		Statement: auth.PermissionStatement{
			PermissionID: "AAAAAAAAAAAAAAAAAAAAAA", ResourceType: "document", Action: "read",
		},
	}
	replacement := current.Statement.Clone()
	replacement.Action = "inspect"
	next, err := current.Replace(3, replacement, 4)
	if err != nil {
		fmt.Println(err)
		return
	}
	// This prepares a value only. The store owner must atomically fence its
	// durable write with expected version 3 and authorize the mutation.
	_, stale := next.Replace(3, replacement, 5)
	fmt.Println(current.Statement.Action, next.Statement.Action, next.Version)
	fmt.Println(errors.Is(stale, auth.ErrRevisionConflict))
	// Output:
	// read inspect 4
	// true
}
