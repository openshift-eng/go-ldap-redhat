# EnMaaS directory sync support

The library reads LDAP only. PriceTag matching, database updates, approval of
fields, backups and rollback remain the caller's responsibility. AIR's existing
UID/email identifiers, constructor, public Conn field, Title/Country mappings
and default corporate manager DN remain available. New exported struct fields
are additive; callers using positional struct literals must migrate to keyed
literals. AIR uses keyed literals.

```go
cfg := ldap_redhat.Config{
    LdapServers: []string{"ldaps://ipa-primary.example:636", "ldaps://ipa-secondary.example:636"},
    Username: bindDN, Password: password,
    BaseDN: "cn=users,cn=accounts,dc=ipa,dc=redhat,dc=com",
    ManagerBaseDN: "cn=users,cn=accounts,dc=ipa,dc=redhat,dc=com",
    VerifySSL: true, CAFile: "/secrets/ldap/ca.crt",
    ConnectTimeout: 10*time.Second, RequestTimeout: 2*time.Minute,
    PageSize: 500,
}
client, err := ldap_redhat.NewSearcherContext(ctx, cfg)
if err != nil { return err }
defer client.Close()
users, err := client.SearchUsers(ctx, "")
// Stop on err. Match users by RhatUUID against existing PriceTag partner_users.
// Do not interpret missing fields as instructions to erase existing values.
```

Example URLs are placeholders, not real endpoints. Configure credentials using
mounted secrets; do not hard-code them. NewSearcherFromEnv and LoadConfigFromAll
support LDAP_CA_FILE, LDAP_MANAGER_BASE_DN and LDAP_TLS_SERVER_NAME. YAML supports
ca_file, manager_base_dn, tls_server_name, connect_timeout/request_timeout (Go
duration strings, e.g. 10s), and page_size. Programmatic timeout settings default
to zero to preserve existing behavior. Set explicit limits for batch jobs.

## Added behavior

- IDTUUID is appended after UID/email. GetUsers preserves input order, duplicate
  requests and zero records for missing users, including mixed identifier types.
- SearchUsers defaults to the EnMaaS filter
  (&(objectClass=posixAccount)(rhatUUID=*)) and page size 500. A caller-supplied
  filter is an LDAP expression; escape all interpolated values.
- PageSize opts existing lookup/report methods into paging. Without it their
  request remains unpaged. Paged searches reject missing paging controls,
  repeated cookies, referrals and errors without returning partial records.
- Library searches honor caller cancellation and optional RequestTimeout.
  Direct calls to the public Conn are still governed by go-ldap, not these wrappers.
- Each server gets its own ConnectTimeout covering TCP, TLS and bind. The first
  successful connection is used; failover occurs during construction only,
  never halfway through a directory snapshot. Parent cancellation stops failover.
- Custom CA bundles augment system roots and force certificate verification.
  Existing TLS behavior is preserved otherwise; production should explicitly
  set VerifySSL=true. CAFile does not turn plaintext ldap:// into TLS; select
  ldaps:// or UseStartTLS=true.
- ManagerBaseDN is opt-in. An empty value retains AIR's corporate manager DN
  even if BaseDN changes. DN components and LDAP filter values are escaped.
- Recursive reports now stop cycles and return errors for incomplete traversal
  rather than silently accepting partial results. This is an intentional safety
  correction; callers must handle errors before publishing a snapshot.

## Added record fields

DN, GivenName, CountryCode (c), RhatOrganization, RhatJobTitle, RhatGeo,
RhatOfficeLocation, RhatWorkerID, RhatSupervisorWorkerID, RhatEmployeeSubType,
RhatPersonType and RhatDeactivated. Values remain raw strings so absence,
false and directory-specific representations are not conflated. Title remains
LDAP title and Country remains co; consumers choose fallback policy explicitly.

## Integration notes

Retain the EnMaaS script's unchanged-value checks, minimum-match threshold,
manager resolution safeguards and rollback before replacing it. Its directory
mode excludes email and Kerberos ID writes. Do not import AIR's governance roles
or country policies into PriceTag. The new library does not remove the need for
an internal-cluster execution environment with LDAP and database connectivity.

No application dependency versions, published releases or infrastructure are
changed by this library branch. Real IPA/network validation remains a separate
stage exercise; automated tests use local LDAP/TLS peers.
