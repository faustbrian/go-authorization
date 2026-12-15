package policy_test

import (
	"context"
	"errors"
	"fmt"

	"github.com/faustbrian/go-authorization/v4/policy"
)

func ExampleCheck() {
	type User struct{ ID string }
	type Post struct{ OwnerID string }
	ownerMayEdit := func(_ context.Context, user User, post Post) (policy.Verdict, error) {
		if user.ID == post.OwnerID {
			return policy.Allow(), nil
		}
		return policy.Forbid("not-owner"), nil
	}

	fmt.Println(policy.Check(context.Background(), User{ID: "u1"}, Post{OwnerID: "u1"}, ownerMayEdit))
	err := policy.Check(context.Background(), User{ID: "u2"}, Post{OwnerID: "u1"}, ownerMayEdit)
	var denial *policy.Denial
	if errors.As(err, &denial) {
		fmt.Println(denial.HTTPStatus(), denial.Reason)
	}
	// Output:
	// <nil>
	// 403 not-owner
}
