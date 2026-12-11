# Validation for EnMaaS LDAP support

Validated locally on December 11, 2026. This checkout is on
`codex/enmaas-ldap-support`, based on upstream main b89ae51.

- Full library suite passed with `go test -race ./...` (CI=true and real LDAP
  integration disabled). New tests use local LDAP/TLS servers.
- `go vet ./...` passed.
- `git diff --check` passed.
- AIR's current local API compiled against this library through a temporary
  go.mod replacement, with its dependency files left unchanged.
- Six AIR regression tests passed with that override:
  TestHydrateLDAPJobTitlesUsesRhatJobTitle,
  TestLDAPDiscoveryErrorsAbortBeforePublication,
  TestLDAPSyncsUseAtomicPublication,
  TestInferLevel,
  TestDeriveLDAPMappingsBuildsManagerSubtreeAndBudgetScope,
  TestTruncateLDAPFieldPreservesUTF8AndAuthoritativeText.

New tests cover mixed UID/email/UUID lookup and ordering, filter escaping,
additional attribute mapping, legacy and IPA manager bases, multi-page reads,
partial-result rejection, missing/repeated paging controls, cancellation,
request timeout, stalled-bind failover, LDAPS custom CA trust and hostname
verification, StartTLS with custom CA, YAML options, recursive errors and cycles.

Not tested against live corporate LDAP, IPA, PriceTag, or production AIR.
No database, AWS, OpenShift, published package, or application deployment was
changed. EnMaaS still needs its own database adapter and stage integration test.
