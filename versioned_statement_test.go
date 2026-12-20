package authorization_test

import (
	"errors"
	"math"
	"reflect"
	"sync"
	"testing"

	auth "github.com/faustbrian/go-authorization/v5"
)

func versionedStatement() auth.VersionedPermissionStatement {
	return auth.VersionedPermissionStatement{
		StatementID: statementA, Version: 7,
		Statement: auth.PermissionStatement{
			PermissionID: auth.PermissionID(statementA), ResourceType: "document", ResourceID: "doc-1", Action: "read",
			Conditions: []auth.Condition{{Attribute: "active", Operator: auth.ConditionOperatorEqual, Value: auth.BoolValue(true)}},
		},
	}
}

func TestVersionedStatementValidation(t *testing.T) {
	if err := versionedStatement().Validate(); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name string
		edit func(*auth.VersionedPermissionStatement)
	}{
		{"zero ID", func(v *auth.VersionedPermissionStatement) { v.StatementID = "" }},
		{"noncanonical ID", func(v *auth.VersionedPermissionStatement) {
			v.StatementID = "AAAAAAAAAAAAAAAAAAAAAB"
			v.Statement.PermissionID = auth.PermissionID(v.StatementID)
		}},
		{"mismatched ID", func(v *auth.VersionedPermissionStatement) { v.Statement.PermissionID = auth.PermissionID(statementB) }},
		{"ordinary label in envelope", func(v *auth.VersionedPermissionStatement) { v.Statement.PermissionID = "document.read" }},
		{"missing body ID", func(v *auth.VersionedPermissionStatement) { v.Statement.PermissionID = "" }},
		{"zero version", func(v *auth.VersionedPermissionStatement) { v.Version = 0 }},
		{"missing resource", func(v *auth.VersionedPermissionStatement) { v.Statement.ResourceType = "" }},
		{"missing action", func(v *auth.VersionedPermissionStatement) { v.Statement.Action = "" }},
		{"invalid condition", func(v *auth.VersionedPermissionStatement) {
			v.Statement.Conditions[0].Operator = auth.ConditionOperatorUnspecified
		}},
		{"duplicate conditions", func(v *auth.VersionedPermissionStatement) {
			v.Statement.Conditions = append(v.Statement.Conditions, v.Statement.Conditions[0])
		}},
		{"condition limit", func(v *auth.VersionedPermissionStatement) { v.Statement.Conditions = make([]auth.Condition, 65) }},
	} {
		t.Run(test.name, func(t *testing.T) {
			value := versionedStatement()
			test.edit(&value)
			if err := value.Validate(); !errors.Is(err, auth.ErrInvalidPermissionStatement) {
				t.Fatalf("expected invalid statement, got %v", err)
			}
		})
	}
	if err := (auth.VersionedPermissionStatement{}).Validate(); !errors.Is(err, auth.ErrInvalidPermissionStatement) {
		t.Fatalf("zero value: %v", err)
	}
	ordinary := auth.PermissionStatement{PermissionID: "document.read", ResourceType: "document", Action: "read"}
	if err := ordinary.Validate(); err != nil {
		t.Fatalf("unversioned human-readable permission changed: %v", err)
	}
}

func TestVersionedStatementReplacement(t *testing.T) {
	original := versionedStatement()
	replacement := original.Statement.Clone()
	replacement.ResourceType, replacement.ResourceID, replacement.Action = "archive", "", "inspect"
	replacement.Conditions = nil
	next, err := original.Replace(7, replacement, 9)
	if err != nil {
		t.Fatal(err)
	}
	if next.StatementID != original.StatementID || next.Version != 9 || !reflect.DeepEqual(next.Statement, replacement) || original.Version != 7 || original.Statement.Action != "read" {
		t.Fatal("replacement did not preserve identity and replace the complete independent body")
	}
	for _, expected := range []uint64{0, 6, 8, math.MaxUint64} {
		got, err := original.Replace(expected, replacement, 9)
		if !errors.Is(err, auth.ErrRevisionConflict) || !reflect.DeepEqual(got, auth.VersionedPermissionStatement{}) {
			t.Fatalf("expected version %d: value=%#v error=%v", expected, got, err)
		}
	}
	for _, nextVersion := range []uint64{0, 6, 7} {
		got, err := original.Replace(7, replacement, nextVersion)
		if !errors.Is(err, auth.ErrRevisionNotMonotonic) || !reflect.DeepEqual(got, auth.VersionedPermissionStatement{}) {
			t.Fatalf("next version %d: value=%#v error=%v", nextVersion, got, err)
		}
	}
	if _, err := original.Replace(7, replacement, math.MaxUint64); err != nil {
		t.Fatalf("maximum positive version rejected: %v", err)
	}
	exhausted := original.Clone()
	exhausted.Version = math.MaxUint64
	if _, err := exhausted.Replace(math.MaxUint64, replacement, 0); !errors.Is(err, auth.ErrRevisionNotMonotonic) {
		t.Fatalf("version wrap accepted: %v", err)
	}
	for _, edit := range []func(*auth.PermissionStatement){
		func(s *auth.PermissionStatement) { s.PermissionID = auth.PermissionID(statementB) },
		func(s *auth.PermissionStatement) { s.ResourceType = "" },
		func(s *auth.PermissionStatement) { s.Conditions = []auth.Condition{{}} },
	} {
		invalid := replacement.Clone()
		edit(&invalid)
		got, err := original.Replace(7, invalid, 8)
		if !errors.Is(err, auth.ErrInvalidPermissionStatement) || !reflect.DeepEqual(got, auth.VersionedPermissionStatement{}) {
			t.Fatalf("invalid body accepted: %#v %v", got, err)
		}
	}
	invalid := original.Clone()
	invalid.Statement.PermissionID = auth.PermissionID(statementB)
	if _, err := invalid.Replace(7, replacement, 8); !errors.Is(err, auth.ErrInvalidPermissionStatement) {
		t.Fatalf("invalid receiver repaired through replacement: %v", err)
	}
	if _, err := invalid.Replace(0, auth.PermissionStatement{}, 0); !errors.Is(err, auth.ErrInvalidPermissionStatement) {
		t.Fatalf("receiver validation precedence changed: %v", err)
	}
	if _, err := original.Replace(0, auth.PermissionStatement{}, 0); !errors.Is(err, auth.ErrRevisionConflict) {
		t.Fatalf("expected version precedence changed: %v", err)
	}
	if _, err := original.Replace(7, auth.PermissionStatement{}, 7); !errors.Is(err, auth.ErrRevisionNotMonotonic) {
		t.Fatalf("next version precedence changed: %v", err)
	}
}

func TestVersionedStatementOwnership(t *testing.T) {
	original := versionedStatement()
	clone := original.Clone()
	clone.Statement.Conditions[0].Attribute = "changed"
	if original.Statement.Conditions[0].Attribute != "active" {
		t.Fatal("clone aliases original")
	}
	replacement := original.Statement.Clone()
	next, err := original.Replace(7, replacement, 8)
	if err != nil {
		t.Fatal(err)
	}
	replacement.Conditions[0].Attribute = "input-changed"
	if next.Statement.Conditions[0].Attribute != "active" {
		t.Fatal("replacement result aliases input")
	}
	next.Statement.Conditions[0].Attribute = "result-changed"
	if original.Statement.Conditions[0].Attribute != "active" || replacement.Conditions[0].Attribute != "input-changed" {
		t.Fatal("replacement aliases receiver or input")
	}
	invalid := auth.VersionedPermissionStatement{Statement: auth.PermissionStatement{Conditions: []auth.Condition{{}}}}
	invalidClone := invalid.Clone()
	invalidClone.Statement.Conditions[0].Attribute = "changed"
	if invalid.Statement.Conditions[0].Attribute != "" {
		t.Fatal("invalid clone aliases original")
	}
}

func TestVersionedStatementImmutableConcurrentReads(t *testing.T) {
	original := versionedStatement()
	var workers sync.WaitGroup
	for range 8 {
		workers.Go(func() {
			for range 16 {
				clone := original.Clone()
				if err := clone.Validate(); err != nil {
					t.Error(err)
				}
				next, err := original.Replace(7, clone.Statement, 8)
				if err != nil {
					t.Error(err)
					return
				}
				next.Statement.Conditions[0].Attribute = "owned"
			}
		})
	}
	workers.Wait()
	if original.Statement.Conditions[0].Attribute != "active" {
		t.Fatal("concurrent value operations modified receiver")
	}
}
