# Authorization testing

[Documentation index](README.md) · [Repository entry](../README.md)

The `authorizationtest` package provides deterministic fixtures without
requiring an application framework or a storage service. Its default request
uses stable identifiers and a fixed UTC time; each `Build` call returns fresh
groups and attribute maps.

```go
request := authorizationtest.NewRequest().
    WithSubject(authorization.SubjectServiceAccount, "worker-1").
    WithAction("invoice.refund").
    WithResource("invoice", "invoice-1").
    WithTenant("tenant-1").
    Build()
```

`AllowEvaluator`, `DenyEvaluator`, `NotApplicableEvaluator`, and
`ErrorEvaluator` are small policy fixtures. `MustSnapshot` and `MustEngine`
keep test setup concise, while `RequireDecision` checks the complete decision
including revision, matched policy IDs, and trace.

Use `CanonicalDecisionJSON` for reviewable golden files. It uses stable field
ordering and textual outcomes. Preserve matched-policy and trace order because
they describe evaluation order and combining behavior.

## Integration conformance

`RunAuthorizerConformance` verifies that an adapter preserves allow and deny,
defaults a non-applicable result to deny, fails closed for evaluation errors
and invalid requests, and respects canceled contexts:

```go
authorizationtest.RunAuthorizerConformance(t, func(
    evaluator authorization.Evaluator,
) authorization.Authorizer {
    snapshot := authorizationtest.MustSnapshot(t, 1,
        authorization.DenyOverrides,
        authorization.PolicyDefinition{
            ID: "conformance",
            Evaluator: evaluator,
        },
    )
    return authorizationtest.MustEngine(t, snapshot)
})
```

Applications should run the same suite against their outer authorization
adapter, not only against the core engine. That catches accidental conversion
of internal errors into allows and loss of cancellation behavior.

## Mutation testing

Mutation testing is an optional local experiment, not required for ordinary
edits or pull requests. CI does not run it.

Choose the next guide in the [documentation index](README.md)
or return to the [repository entry](../README.md) for installation and ownership.
