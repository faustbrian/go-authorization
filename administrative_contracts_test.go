package authorization_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authorization/v5"
)

func administrativeRoleSetFixture(t testing.TB) auth.AdminUserRoleSetRequest {
	t.Helper()
	key, err := auth.NewIdempotencyKey([]byte("opaque administrative retry"))
	if err != nil {
		t.Fatal(err)
	}
	return auth.AdminUserRoleSetRequest{
		Actor:   auth.Subject{Kind: auth.SubjectUser, ID: "admin", Groups: []auth.SubjectID{"operators"}, Attributes: auth.Attributes{"eligible": auth.BoolValue(true)}},
		Target:  auth.Subject{Kind: auth.SubjectUser, ID: "alice", Groups: []auth.SubjectID{"team-a"}, Attributes: auth.Attributes{"tenant": auth.StringValue("tenant-a")}},
		RoleIDs: []auth.RoleID{"reader"}, PermissionIDs: []auth.StatementID{"AAAAAAAAAAAAAAAAAAAAAA"}, ExpectedVersion: 7, IdempotencyKey: key,
	}
}

func TestAdministrativeRequestValidationAndCopying(t *testing.T) {
	r := administrativeRoleSetFixture(t)
	if err := r.Validate(); err != nil {
		t.Fatal(err)
	}
	copy := r.Clone()
	copy.Actor.Groups[0] = "changed"
	copy.Actor.Attributes["eligible"] = auth.BoolValue(false)
	copy.Target.Groups[0] = "changed"
	copy.Target.Attributes["tenant"] = auth.StringValue("changed")
	copy.RoleIDs[0] = "changed"
	copy.PermissionIDs[0] = "AQEBAQEBAQEBAQEBAQEBAQ"
	if r.Actor.Groups[0] != "operators" || r.Target.Groups[0] != "team-a" || r.RoleIDs[0] != "reader" || r.PermissionIDs[0] != "AAAAAAAAAAAAAAAAAAAAAA" {
		t.Fatal("role-set Clone shared input slices")
	}
	if value, _ := r.Actor.Attributes["eligible"].Bool(); !value {
		t.Fatal("Clone shared actor attributes")
	}
	if value, _ := r.Target.Attributes["tenant"].String(); value != "tenant-a" {
		t.Fatal("Clone shared target attributes")
	}
	clearSet := r.Clone()
	clearSet.RoleIDs, clearSet.PermissionIDs = nil, nil
	if err := clearSet.Validate(); err != nil {
		t.Fatal("explicit complete clearing rejected", err)
	}
	maximum := r.Clone()
	maximum.RoleIDs = make([]auth.RoleID, 128)
	for i := range maximum.RoleIDs {
		maximum.RoleIDs[i] = auth.RoleID(fmt.Sprintf("role-%03d", i))
	}
	maximum.PermissionIDs = make([]auth.StatementID, 256)
	for i := range maximum.PermissionIDs {
		var raw [16]byte
		raw[15] = byte(i)
		maximum.PermissionIDs[i] = auth.StatementID(base64.RawURLEncoding.EncodeToString(raw[:]))
	}
	slices.Sort(maximum.PermissionIDs)
	if err := maximum.Validate(); err != nil {
		t.Fatal("maximum complete assignment rejected", err)
	}
	for name, edit := range map[string]func(*auth.AdminUserRoleSetRequest){
		"actor":               func(r *auth.AdminUserRoleSetRequest) { r.Actor.ID = "" },
		"target":              func(r *auth.AdminUserRoleSetRequest) { r.Target.ID = "" },
		"non-user-target":     func(r *auth.AdminUserRoleSetRequest) { r.Target.Kind = auth.SubjectGroup },
		"version":             func(r *auth.AdminUserRoleSetRequest) { r.ExpectedVersion = 0 },
		"key":                 func(r *auth.AdminUserRoleSetRequest) { r.IdempotencyKey = auth.IdempotencyKey{} },
		"role-order":          func(r *auth.AdminUserRoleSetRequest) { r.RoleIDs = []auth.RoleID{"z", "a"} },
		"role-duplicate":      func(r *auth.AdminUserRoleSetRequest) { r.RoleIDs = []auth.RoleID{"reader", "reader"} },
		"role-invalid":        func(r *auth.AdminUserRoleSetRequest) { r.RoleIDs = []auth.RoleID{" reader"} },
		"role-limit":          func(r *auth.AdminUserRoleSetRequest) { r.RoleIDs = make([]auth.RoleID, 129) },
		"statement-duplicate": func(r *auth.AdminUserRoleSetRequest) { r.PermissionIDs = append(r.PermissionIDs, r.PermissionIDs[0]) },
		"statement-invalid":   func(r *auth.AdminUserRoleSetRequest) { r.PermissionIDs = []auth.StatementID{"invalid"} },
		"statement-limit":     func(r *auth.AdminUserRoleSetRequest) { r.PermissionIDs = make([]auth.StatementID, 257) },
	} {
		t.Run(name, func(t *testing.T) {
			candidate := r.Clone()
			edit(&candidate)
			if err := candidate.Validate(); err == nil {
				t.Fatal("invalid administrative intent admitted")
			}
		})
	}
	check := auth.AdminPermissionCheckRequest{Actor: r.Actor, Context: auth.DecisionContext{Request: auth.Request{Subject: r.Target, Action: "document.read", Resource: auth.Resource{Type: "document"}, Tenant: "tenant-a"}, PolicyRevision: 7}}
	if err := check.Validate(); err != nil {
		t.Fatal(err)
	}
	clone := check.Clone()
	clone.Actor.Groups[0] = "changed"
	clone.Context.Request.Subject.Attributes["tenant"] = auth.StringValue("changed")
	if check.Actor.Groups[0] != "operators" {
		t.Fatal("permission-check Clone shared actor")
	}
	if value, _ := check.Context.Request.Subject.Attributes["tenant"].String(); value != "tenant-a" {
		t.Fatal("permission-check Clone shared independent subject")
	}
	check.Actor.ID = ""
	if err := check.Validate(); err == nil {
		t.Fatal("permission check lost requesting administrator")
	}
}

func TestAdministrativeBindingRetainsAllTypedFacts(t *testing.T) {
	r := administrativeRoleSetFixture(t)
	key := bytes.Repeat([]byte{27}, 32)
	values := []auth.Value{{}, auth.NullValue(), auth.StringValue("1"), auth.BoolValue(true), auth.IntValue(1), auth.IntValue(-1), auth.IntValue(math.MinInt64), auth.IntValue(math.MaxInt64), auth.MustFloatValue(1), auth.TimeValue(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)), auth.IPValue(netip.MustParseAddr("192.0.2.1")), auth.StringSetValue([]string{"red", "blue"})}
	digests := make(map[[32]byte]bool)
	for _, value := range values {
		candidate := r.Clone()
		candidate.Actor.Attributes = auth.Attributes{"fact": value}
		digest, err := candidate.BindingDigest(key)
		if err != nil || digests[digest] {
			t.Fatal("typed fact was omitted or coerced in retry binding", value.Kind(), err)
		}
		digests[digest] = true
	}
	a, b := r.Clone(), r.Clone()
	a.Actor.Groups = []auth.SubjectID{"ab", "c"}
	b.Actor.Groups = []auth.SubjectID{"a", "bc"}
	one, _ := a.BindingDigest(key)
	two, _ := b.BindingDigest(key)
	if one == two {
		t.Fatal("length framing lost group boundaries")
	}
	if _, err := r.BindingDigest(bytes.Repeat([]byte{27}, 64)); err != nil {
		t.Fatal("maximum authority key rejected", err)
	}
}

func TestAdministrativeImmutableConcurrentReads(t *testing.T) {
	r := administrativeRoleSetFixture(t)
	key := bytes.Repeat([]byte{27}, 32)
	want, err := r.BindingDigest(key)
	if err != nil {
		t.Fatal(err)
	}
	errorsSeen := make(chan error, 16)
	var workers sync.WaitGroup
	for range 16 {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for range 32 {
				digest, err := r.Clone().BindingDigest(key)
				if err != nil || digest != want {
					errorsSeen <- errors.New("concurrent immutable binding changed")
					return
				}
			}
		}()
	}
	workers.Wait()
	close(errorsSeen)
	for err := range errorsSeen {
		t.Error(err)
	}
}

func FuzzAdministrativeCommandID(f *testing.F) {
	for _, value := range []string{"", "AQEBAQEBAQEBAQEBAQEBAQ", "AAAAAAAAAAAAAAAAAAAAAA", "AQEBAQEBAQEBAQEBAQEBA_", "AQEBAQEBAQEBAQEBAQEBAQ="} {
		f.Add(value)
	}
	f.Fuzz(func(t *testing.T, input string) {
		id, err := auth.NewCommandID(input)
		if err != nil {
			return
		}
		raw, decode := base64.RawURLEncoding.Strict().DecodeString(string(id))
		if decode != nil || len(raw) != 16 || string(id) != input || base64.RawURLEncoding.EncodeToString(raw) != input || bytes.Equal(raw, make([]byte, 16)) {
			t.Fatal("noncanonical mutation identity accepted")
		}
	})
}

func TestAdministrativeResultsFailClosed(t *testing.T) {
	r := administrativeRoleSetFixture(t)
	for _, outcome := range []auth.Outcome{auth.Allow, auth.Deny} {
		check := auth.AdminPermissionCheckResult{Decision: auth.Decision{Outcome: outcome, Revision: 7, MatchedPolicyIDs: []auth.PolicyID{"policy"}, Trace: []auth.TraceEntry{{PolicyID: "policy", Outcome: outcome}}}}
		if err := check.Validate(7); err != nil {
			t.Fatal(err)
		}
		if err := check.Validate(8); !errors.Is(err, auth.ErrRevisionConflict) {
			t.Fatal("stale decision accepted", err)
		}
		clone := check.Clone()
		clone.Decision.MatchedPolicyIDs[0] = "changed"
		clone.Decision.Trace[0].PolicyID = "changed"
		if check.Decision.MatchedPolicyIDs[0] != "policy" || check.Decision.Trace[0].PolicyID != "policy" {
			t.Fatal("decision clone shared diagnostics")
		}
	}
	for _, outcome := range []auth.Outcome{auth.NotApplicable, auth.Outcome(255)} {
		if err := (auth.AdminPermissionCheckResult{Decision: auth.Decision{Outcome: outcome, Revision: 7}}).Validate(7); err == nil {
			t.Fatal("nondecision accepted")
		}
	}
	if err := (auth.AdminPermissionCheckResult{Decision: auth.Decision{Outcome: auth.Allow}}).Validate(0); err == nil {
		t.Fatal("zero policy revision accepted")
	}
	denied := auth.AdminUserRoleSetResult{Decision: auth.Decision{Outcome: auth.Deny, Revision: 7}}
	if err := denied.Validate(r); err != nil {
		t.Fatal(err)
	}
	denied.AuthorityVersion = 8
	if err := denied.Validate(r); err == nil {
		t.Fatal("denial carried committed authority")
	}
	allowed := auth.AdminUserRoleSetResult{Decision: auth.Decision{Outcome: auth.Allow, Revision: 7}, AuthorityVersion: 8, Projection: auth.SubjectProjection{Subject: r.Target, Roles: []string{"reader"}, StatementIDs: r.PermissionIDs, Revision: 8}}
	if err := allowed.Validate(r); err != nil {
		t.Fatal(err)
	}
	for name, edit := range map[string]func(*auth.AdminUserRoleSetResult){
		"not-applicable":      func(r *auth.AdminUserRoleSetResult) { r.Decision.Outcome = auth.NotApplicable },
		"no-policy-revision":  func(r *auth.AdminUserRoleSetResult) { r.Decision.Revision = 0 },
		"unadvanced":          func(r *auth.AdminUserRoleSetResult) { r.AuthorityVersion = 7; r.Projection.Revision = 7 },
		"foreign-target":      func(r *auth.AdminUserRoleSetResult) { r.Projection.Subject.ID = "other" },
		"foreign-kind":        func(r *auth.AdminUserRoleSetResult) { r.Projection.Subject.Kind = auth.SubjectGroup },
		"projection-revision": func(r *auth.AdminUserRoleSetResult) { r.Projection.Revision = 9 },
		"denied-projection":   func(r *auth.AdminUserRoleSetResult) { r.Decision.Outcome = auth.Deny; r.AuthorityVersion = 0 },
	} {
		t.Run(name, func(t *testing.T) {
			candidate := allowed.Clone()
			edit(&candidate)
			if err := candidate.Validate(r); err == nil {
				t.Fatal("incoherent role-set result admitted")
			}
		})
	}
	clone := allowed.Clone()
	clone.Projection.Roles[0] = "changed"
	clone.Projection.Subject.Groups[0] = "changed"
	if allowed.Projection.Roles[0] != "reader" || allowed.Projection.Subject.Groups[0] != "team-a" {
		t.Fatal("role-set result clone shared projection")
	}
}

func TestAdministrativeIdempotencyCustodyAndExactBindings(t *testing.T) {
	raw := []byte("opaque administration secret")
	key, err := auth.NewIdempotencyKey(raw)
	if err != nil {
		t.Fatal(err)
	}
	authority := bytes.Repeat([]byte{27}, 32)
	want, err := key.Digest(authority)
	if err != nil {
		t.Fatal(err)
	}
	clear(raw)
	if got, err := key.Digest(authority); err != nil || got != want {
		t.Fatal("idempotency key borrowed mutable input")
	}
	if strings.Contains(fmt.Sprintf("%v %#v", key, key), "opaque administration secret") || strings.Contains(key.LogValue().String(), "opaque administration secret") {
		t.Fatal("opaque key leaked through formatting")
	}
	if _, err := json.Marshal(key); err == nil {
		t.Fatal("opaque key serialized")
	}
	if _, err := key.MarshalText(); err == nil {
		t.Fatal("opaque key text serialized")
	}
	if key.LogValue().Kind() != slog.KindString {
		t.Fatal("opaque key logging returned structured state")
	}
	for _, input := range [][]byte{nil, {}, make([]byte, 257)} {
		if _, err := auth.NewIdempotencyKey(input); err == nil {
			t.Fatal("out-of-bounds key admitted")
		}
	}
	for _, size := range []int{1, 256} {
		if _, err := auth.NewIdempotencyKey(make([]byte, size)); err != nil {
			t.Fatal("key bound rejected", size, err)
		}
	}
	for _, size := range []int{0, 31, 65} {
		if _, err := key.Digest(make([]byte, size)); err == nil {
			t.Fatal("invalid authority key admitted")
		}
	}
	for _, size := range []int{32, 33, 64} {
		if _, err := key.Digest(make([]byte, size)); err != nil {
			t.Fatal("valid authority-key interval rejected", size, err)
		}
	}
	if _, err := (auth.IdempotencyKey{}).Digest(authority); err == nil {
		t.Fatal("zero opaque key admitted a lookup digest")
	}
	r := administrativeRoleSetFixture(t)
	baseline, err := r.BindingDigest(authority)
	if err != nil {
		t.Fatal(err)
	}
	for name, edit := range map[string]func(*auth.AdminUserRoleSetRequest){
		"actor-kind":      func(r *auth.AdminUserRoleSetRequest) { r.Actor.Kind = auth.SubjectServiceAccount },
		"actor-id":        func(r *auth.AdminUserRoleSetRequest) { r.Actor.ID = "other" },
		"actor-group":     func(r *auth.AdminUserRoleSetRequest) { r.Actor.Groups[0] = "other" },
		"actor-fact-kind": func(r *auth.AdminUserRoleSetRequest) { r.Actor.Attributes["eligible"] = auth.StringValue("true") },
		"target-id":       func(r *auth.AdminUserRoleSetRequest) { r.Target.ID = "other" },
		"target-group":    func(r *auth.AdminUserRoleSetRequest) { r.Target.Groups[0] = "other" },
		"target-fact":     func(r *auth.AdminUserRoleSetRequest) { r.Target.Attributes["tenant"] = auth.StringValue("tenant-b") },
		"roles":           func(r *auth.AdminUserRoleSetRequest) { r.RoleIDs = []auth.RoleID{"writer"} },
		"statements":      func(r *auth.AdminUserRoleSetRequest) { r.PermissionIDs = []auth.StatementID{"AQEBAQEBAQEBAQEBAQEBAQ"} },
		"version":         func(r *auth.AdminUserRoleSetRequest) { r.ExpectedVersion++ },
		"opaque-key": func(r *auth.AdminUserRoleSetRequest) {
			r.IdempotencyKey, _ = auth.NewIdempotencyKey([]byte("another exact key"))
		},
	} {
		t.Run(name, func(t *testing.T) {
			candidate := r.Clone()
			edit(&candidate)
			digest, err := candidate.BindingDigest(authority)
			if err != nil || digest == baseline {
				t.Fatal("changed retry intent lost exact binding", err)
			}
		})
	}
	ordered := r.Clone()
	ordered.Actor.Attributes = auth.Attributes{"z": auth.IntValue(1), "a": auth.NullValue()}
	digest, _ := ordered.BindingDigest(authority)
	ordered.Actor.Attributes = auth.Attributes{"a": auth.NullValue(), "z": auth.IntValue(1)}
	if got, _ := ordered.BindingDigest(authority); got != digest {
		t.Fatal("attribute map iteration changed retry identity")
	}
	if got, _ := r.BindingDigest(bytes.Repeat([]byte{28}, 32)); got == baseline {
		t.Fatal("authority key did not scope request digest")
	}
	r.ExpectedVersion = 0
	if _, err := r.BindingDigest(authority); err == nil {
		t.Fatal("invalid request acquired retained retry binding")
	}
}

func TestAdministrativeCommandIdentityAndClosedErrors(t *testing.T) {
	id, err := auth.NewCommandID("AQEBAQEBAQEBAQEBAQEBAQ")
	if err != nil {
		t.Fatal(err)
	}
	for _, input := range []string{"", "AAAAAAAAAAAAAAAAAAAAAA", "AQEBAQEBAQEBAQEBAQEBAQ=", "AQEBAQEBAQEBAQEBAQEBA_", base64.RawURLEncoding.EncodeToString(make([]byte, 15))} {
		if _, err := auth.NewCommandID(input); err == nil {
			t.Fatal("invalid command identity admitted")
		}
	}
	for kind := auth.AdminPermissionCheckInvalidInput; kind <= auth.AdminPermissionCheckDeadlineExceeded; kind++ {
		retry := time.Duration(0)
		if kind == auth.AdminPermissionCheckRateLimited {
			retry = time.Second
		}
		failure, err := auth.NewAdminPermissionCheckError(kind, retry)
		if err != nil || failure.Kind() != kind || failure.RetryAfter() != retry || len(failure.Error()) > 128 {
			t.Fatal("permission error lost exact tag/payload", err)
		}
		var classified *auth.AdminPermissionCheckError
		if !errors.As(fmt.Errorf("boundary: %w", failure), &classified) || classified.Kind() != kind {
			t.Fatal("permission error cannot be classified")
		}
		if kind == auth.AdminPermissionCheckCancelled && !errors.Is(failure, context.Canceled) || kind == auth.AdminPermissionCheckDeadlineExceeded && !errors.Is(failure, context.DeadlineExceeded) {
			t.Fatal("permission context identity lost")
		}
	}
	for kind := auth.AdminUserRoleSetInvalidInput; kind <= auth.AdminUserRoleSetUnknownCommit; kind++ {
		retry, command := time.Duration(0), auth.CommandID("")
		if kind == auth.AdminUserRoleSetRateLimited {
			retry = time.Second
		}
		if kind == auth.AdminUserRoleSetUnknownCommit {
			command = id
		}
		failure, err := auth.NewAdminUserRoleSetError(kind, retry, command)
		if err != nil || failure.Kind() != kind || failure.RetryAfter() != retry || failure.CommandID() != command || strings.Contains(fmt.Sprintf("%#v", failure), string(id)) {
			t.Fatal("role-set error lost closed payload or leaked command", err)
		}
		if kind == auth.AdminUserRoleSetCancelled && !errors.Is(failure, context.Canceled) || kind == auth.AdminUserRoleSetDeadlineExceeded && !errors.Is(failure, context.DeadlineExceeded) {
			t.Fatal("role-set context identity lost")
		}
	}
	for _, kind := range []auth.AdminPermissionCheckErrorKind{0, 8, 255} {
		if _, err := auth.NewAdminPermissionCheckError(kind, 0); err == nil {
			t.Fatal("unknown permission-check tag admitted")
		}
	}
	for _, kind := range []auth.AdminUserRoleSetErrorKind{0, 10, 255} {
		if _, err := auth.NewAdminUserRoleSetError(kind, 0, ""); err == nil {
			t.Fatal("unknown role-set tag admitted")
		}
	}
	for _, retry := range []time.Duration{0, time.Second - 1, time.Hour + 1} {
		if _, err := auth.NewAdminPermissionCheckError(auth.AdminPermissionCheckRateLimited, retry); err == nil {
			t.Fatal("invalid rate payload admitted")
		}
		if _, err := auth.NewAdminUserRoleSetError(auth.AdminUserRoleSetRateLimited, retry, ""); err == nil {
			t.Fatal("invalid mutation rate payload admitted")
		}
	}
	if _, err := auth.NewAdminPermissionCheckError(auth.AdminPermissionCheckRateLimited, time.Hour); err != nil {
		t.Fatal("upper read retry bound rejected", err)
	}
	if _, err := auth.NewAdminUserRoleSetError(auth.AdminUserRoleSetRateLimited, time.Hour, ""); err != nil {
		t.Fatal("upper mutation retry bound rejected", err)
	}
	if _, err := auth.NewAdminPermissionCheckError(auth.AdminPermissionCheckForbidden, time.Second); err == nil {
		t.Fatal("foreign permission error payload admitted")
	}
	if _, err := auth.NewAdminUserRoleSetError(auth.AdminUserRoleSetForbidden, 0, id); err == nil {
		t.Fatal("foreign command payload admitted")
	}
	if _, err := auth.NewAdminUserRoleSetError(auth.AdminUserRoleSetUnknownCommit, 0, ""); err == nil {
		t.Fatal("unknown outcome lost original command")
	}
	if _, err := auth.NewAdminUserRoleSetError(auth.AdminUserRoleSetUnknownCommit, time.Second, id); err == nil {
		t.Fatal("unknown outcome carried rate payload")
	}
	var read *auth.AdminPermissionCheckError
	var mutation *auth.AdminUserRoleSetError
	if read.Kind() != 0 || read.RetryAfter() != 0 || mutation.Kind() != 0 || mutation.RetryAfter() != 0 || mutation.CommandID() != "" {
		t.Fatal("nil operation error acquired a valid tag or payload")
	}
	if read.Error() == "" || mutation.Error() == "" {
		t.Fatal("nil operation error did not preserve redacted invalid classification")
	}
}
