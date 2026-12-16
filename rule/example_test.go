package rule_test

import (
	"context"
	"errors"
	"fmt"

	"github.com/faustbrian/go-authorization/v5/rule"
)

func ExampleCheck() {
	type User struct{ ID string }
	type Post struct{ OwnerID string }
	ownerMayEdit := func(_ context.Context, user User, post Post) (rule.Verdict, error) {
		if user.ID == post.OwnerID {
			return rule.Allow(), nil
		}
		return rule.Forbid("not-owner"), nil
	}

	fmt.Println(rule.Check(context.Background(), User{ID: "u1"}, Post{OwnerID: "u1"}, ownerMayEdit))
	err := rule.Check(context.Background(), User{ID: "u2"}, Post{OwnerID: "u1"}, ownerMayEdit)
	var denial *rule.Denial
	if errors.As(err, &denial) {
		fmt.Println(denial.HTTPStatus(), denial.Reason)
	}
	// Output:
	// <nil>
	// 403 not-owner
}
