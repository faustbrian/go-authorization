package authorization

import (
	"context"
	"slices"
)

// AdminPermissionCheckRequest separates the trusted requesting administrator
// from the independently evaluated subject/resource/action. Validation grants
// neither authentication nor administrative permission. Clone before handoff;
// callers must keep borrowed facts stable and apply their own byte admission.
type AdminPermissionCheckRequest struct {
	// Actor is the independently authenticated requesting administrator.
	Actor Subject
	// Context is the complete independent policy target and exact revision.
	Context DecisionContext
}

// Validate requires both complete subjects and an exact positive policy revision.
// The consuming authority must separately authorize Actor to perform this check.
func (request AdminPermissionCheckRequest) Validate() error {
	if err := validateIdentitySubject(request.Actor); err != nil {
		return err
	}
	return request.Context.Validate()
}

// Clone owns the actor and independent context's mutable maps and slices.
func (request AdminPermissionCheckRequest) Clone() AdminPermissionCheckRequest {
	request.Actor = cloneSubject(request.Actor)
	request.Context = request.Context.Clone()
	return request
}

// AdminPermissionCheckResult carries only an explicit revision-matched policy
// decision, never a commit outcome or authority inferred from a role name.
type AdminPermissionCheckResult struct{ Decision Decision }

// Validate fails closed for zero/stale revisions and non-Allow/Deny outcomes.
// It validates shape, not the authenticity of a caller-constructed decision.
func (result AdminPermissionCheckResult) Validate(expected Revision) error {
	if expected == 0 {
		return ErrInvalidRevision
	}
	if result.Decision.Revision != expected {
		return ErrRevisionConflict
	}
	return validateAdministrativeDecision(result.Decision)
}

// Clone owns all mutable decision diagnostics.
func (result AdminPermissionCheckResult) Clone() AdminPermissionCheckResult {
	result.Decision = cloneDecision(result.Decision)
	return result
}

// AdminUserRoleSetRequest replaces the exact user's complete role/direct
// statement assignment under ExpectedVersion. Empty sets explicitly clear it;
// roles/statements must be sorted, duplicate-free and at most 128/256 entries.
// Actor and Target have distinct meanings but may identify the same user.
// Scope, authenticated facts, current authorization and persistent compare-and-
// swap belong to the consumer. Only BindingDigest may be retained for retries.
type AdminUserRoleSetRequest struct {
	// Actor requests the operation; its identity alone grants no permission.
	Actor Subject
	// Target is the complete exact user whose assignments are replaced.
	Target Subject
	// RoleIDs is the canonical complete role set, with at most 128 entries.
	RoleIDs []RoleID
	// PermissionIDs is the canonical complete direct statement set, at most 256.
	PermissionIDs []StatementID
	// ExpectedVersion is the positive original assignment authority fence.
	ExpectedVersion uint64
	// IdempotencyKey binds the exact original attempt without raw-key export.
	IdempotencyKey IdempotencyKey
}

// Validate admits complete actor/user target, canonical sets, a positive expected
// version and a valid opaque key. It performs no lookup, authorization or write.
func (request AdminUserRoleSetRequest) Validate() error {
	if validateIdentitySubject(request.Actor) != nil || validateIdentitySubject(request.Target) != nil || request.Target.Kind != SubjectUser || request.ExpectedVersion == 0 || !request.IdempotencyKey.valid() || len(request.RoleIDs) > 128 {
		return ErrInvalidRequest
	}
	for i, id := range request.RoleIDs {
		if _, err := NewRoleID(string(id)); err != nil {
			return ErrInvalidRequest
		}
		if i > 0 && request.RoleIDs[i-1] >= id {
			return ErrInvalidRequest
		}
	}
	return validateIdentityStatementIDs(request.PermissionIDs)
}

// Clone owns subjects, groups, attributes and ordered assignment slices. The
// opaque key is immutable and shared by value; no physical-erasure promise exists.
func (request AdminUserRoleSetRequest) Clone() AdminUserRoleSetRequest {
	request.Actor = cloneSubject(request.Actor)
	request.Target = cloneSubject(request.Target)
	request.RoleIDs = slices.Clone(request.RoleIDs)
	request.PermissionIDs = slices.Clone(request.PermissionIDs)
	return request
}

// AdminUserRoleSetResult distinguishes denial (no projection/authority) from an
// allowed committed projection with strictly advanced authority. This value
// cannot certify durable atomicity: only the consuming transaction owner can.
// Decision.Revision identifies policy; AuthorityVersion identifies assignment
// authority, so those independent version domains need not be equal.
type AdminUserRoleSetResult struct {
	// Decision is explicit Allow/Deny under a positive policy revision.
	Decision Decision
	// Projection is absent on denial and the complete current target view on allow.
	Projection SubjectProjection
	// AuthorityVersion equals the allowed projection's strictly advanced revision.
	AuthorityVersion uint64
}

// Validate requires a valid original request and explicit decision. Allow must
// project the exact target identity at AuthorityVersion>ExpectedVersion. The
// authoritative projection may include resolved role statements/current facts;
// this validator neither resolves roles nor treats request facts as authority.
func (result AdminUserRoleSetResult) Validate(request AdminUserRoleSetRequest) error {
	if err := request.Validate(); err != nil {
		return err
	}
	if err := validateAdministrativeDecision(result.Decision); err != nil {
		return err
	}
	if result.Decision.Outcome == Deny {
		if result.AuthorityVersion != 0 || !emptyAdministrativeProjection(result.Projection) {
			return ErrInvalidRequest
		}
		return nil
	}
	if result.AuthorityVersion <= request.ExpectedVersion {
		return ErrRevisionConflict
	}
	if result.Projection.Revision != Revision(result.AuthorityVersion) || result.Projection.Subject.Kind != request.Target.Kind || result.Projection.Subject.ID != request.Target.ID {
		return ErrInvalidRequest
	}
	return result.Projection.Validate()
}

// Clone owns projection and decision maps/slices for independent consumers.
func (result AdminUserRoleSetResult) Clone() AdminUserRoleSetResult {
	result.Decision = cloneDecision(result.Decision)
	result.Projection = result.Projection.Clone()
	return result
}

func validateAdministrativeDecision(decision Decision) error {
	if decision.Revision == 0 {
		return ErrInvalidRevision
	}
	if decision.Outcome != Allow && decision.Outcome != Deny {
		return ErrInvalidOutcome
	}
	return nil
}

func emptyAdministrativeProjection(p SubjectProjection) bool {
	return p.Revision == 0 && p.Subject.Kind == "" && p.Subject.ID == "" && len(p.Subject.Groups) == 0 && len(p.Subject.Attributes) == 0 && len(p.Roles) == 0 && len(p.StatementIDs) == 0
}

// AuthorizationService is the exact externally implemented administrative
// boundary. Implementations authenticate/authorize Actor, enforce tenant and
// current policy, accept caller-owned bounded cancellation and document their
// concurrency/resource ownership. Permission checks use the existing evaluator.
// Role sets atomically fence expected authority, exact retry intent, all writes
// and invalidation. UnknownCommit must retain its original CommandID and be
// reconciled before another mutation attempt; no retry engine is provided here.
type AuthorizationService interface {
	AdminPermissionCheck(context.Context, AdminPermissionCheckRequest) (AdminPermissionCheckResult, error)
	AdminUserRoleSet(context.Context, AdminUserRoleSetRequest) (AdminUserRoleSetResult, error)
}
