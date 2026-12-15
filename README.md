# Conduit Processor ocsf-cloudtrail

[Conduit](https://conduit.io) standalone (WASM) processor that maps AWS
CloudTrail events to the [Open Cybersecurity Schema Framework](https://schema.ocsf.io/)
(OCSF) 1.3.0 or 1.10.0. Each input record is one CloudTrail event, as the
`s3` connector's `cloudtrail` reader produces them. Put `ocsf-validate`
after it.

Design: ConduitIO/conduit#3799, section 3a; decision D4. The OCSF schema
comes from `github.com/conduitio/conduit-processor-ocsf-validate/ocsf`.

```yaml
processors:
  - id: ocsf
    plugin: standalone:ocsf-cloudtrail
    settings:
      version: "1.3.0"      # 1.3.0 for Amazon Security Lake, or 1.10.0
  - id: validate
    plugin: standalone:ocsf-validate
    settings:
      version: "1.3.0"
```

## Classes

| CloudTrail event | OCSF class | Why |
| --- | --- | --- |
| `AwsConsoleSignIn` `ConsoleLogin` | Authentication (3002), activity Logon (1) | OCSF 1.3.0: "Authentication events report authentication session activities such as user attempts a logon or logoff, successfully or otherwise." A console sign-in is a logon attempt; `responseElements.ConsoleLogin` gives success or failure, `additionalEventData.MFAUsed` gives `is_mfa`. |
| `sts` `AssumeRole`, `AssumeRoleWithSAML`, `AssumeRoleWithWebIdentity`, `GetSessionToken`, `GetFederationToken` | Authentication (3002), activity Logon (1) | Each call authenticates a principal and issues session credentials: "a new logon session was requested" (Logon). The new session goes to `session` (`uid` from the assumed role user, `credential_uid` from the issued access key, `issuer` from the role). |
| `iam` calls that change a user or role (create, delete, update, password, policy attach or detach, access keys, MFA devices; the full list is `iamActivities` in `mapping/build.go`) | 1.3.0: Account Change (3001). 1.10.0: User Management (3007) | OCSF 1.3.0: Account Change "events report when specific user account management tasks are performed, such as a user/role being created, changed, deleted, renamed, disabled, enabled, locked out or unlocked". OCSF 1.10.0 User Management: "lifecycle management of a user and account management tasks ... such as a password change or reset, a user being created, updated, deleted, disabled, enabled, locked out or unlocked". OCSF 1.9.0 deprecated Account Change for it, so the 1.10.0 build emits 3007 (P6, D4). The target is `user` (`requestParameters.userName`, or `roleName` with type Role); a policy is `policy` (1.3.0) or `policies` (1.10.0). An IAM call outside that list, such as `CreatePolicy`, changes no user or role and is API Activity. |
| any other `AwsApiCall` | API Activity (6003) | OCSF 1.3.0: "API events describe general CRUD (Create, Read, Update, Delete) API activities, e.g. (AWS Cloudtrail)". The activity comes from the verb that starts `eventName`: Create, Read, Update or Delete; List (5) in 1.10.0 and Read in 1.3.0; Other (99) with `activity_name` when the verb is unknown. |
| any other event type (`AwsServiceEvent`, `AwsConsoleAction`, a sign-in other than `ConsoleLogin`, no `eventName`), and an event that lacks what its class requires (an API call without `userIdentity` or `sourceIPAddress` has no `actor` or `src_endpoint`, which API Activity requires) | Base Event (0) | OCSF: the base event "could be used to log events that are not otherwise defined by the schema". The pack does not know the event, so it puts every field in `unmapped` (section 3a). The record gets the metadata key `ocsf.cloudtrail.unknown_type` (`eventType/eventSource/eventName`, plus `(missing <attributes>)` for the second case). The processor counts each type and logs the first one and every 1000th. |

## Fields

Every event gets `class_uid`, `category_uid`, `activity_id`, `type_uid`,
`time` (from `eventTime`), `severity_id` (Informational), `metadata.version`,
`metadata.product` (`CloudTrail`, vendor `AWS`), and for all classes but Base
Event also `metadata.profiles: [cloud]`.

| CloudTrail | OCSF |
| --- | --- |
| `eventTime` | `time` (epoch ms) |
| `eventID` | `metadata.uid` |
| `eventVersion` | `metadata.log_version` |
| `eventName` | `api.operation`, `metadata.event_code` |
| `eventSource` | `api.service.name` |
| `requestID` | `api.request.uid` |
| `apiVersion` | `api.version` |
| `awsRegion` | `cloud.region` (`cloud.provider` is `AWS`) |
| `recipientAccountId` | `cloud.account.uid` |
| `sourceIPAddress` | `src_endpoint.ip`, or `src_endpoint.domain` for a service name such as `iam.amazonaws.com` |
| `userAgent` | `http_request.user_agent` |
| `errorCode`, `errorMessage` | `status_code`, `status_detail`, and `status_id` Failure; Success otherwise |
| `userIdentity.type`, `.principalId`, `.arn`, `.userName`, `.accountId`, `.accessKeyId`, `.invokedBy` | `actor.user.type`, `.uid`, `.uid_alt`, `.name`, `.account.uid`, `.credential_uid`, `actor.invoked_by` |
| `userIdentity.sessionContext.sessionIssuer.arn`, `.attributes.mfaAuthenticated`, `.attributes.creationDate` | `actor.session.issuer`, `.is_mfa`, `.created_time` |
| `resources[i].ARN`, `.type`, `.accountId` (API Activity) | `resources[i].uid`, `.type`, `.owner.account.uid` |

**Nothing is dropped** (invariant 6). Every field the mapping does not place
goes to `unmapped`, keyed by its original path, with its **original value**:
objects, arrays, strings, booleans, null, and numbers as `json.Number`. For
example `"requestParameters.policyDocument": "{...}"`, `"readOnly": false`,
`"tlsDetails": {"tlsVersion": "TLSv1.3", ...}`. Values are not re-encoded
as JSON text, so a SIEM or the Security Lake writer gets them as they were.
Numbers stay exact across the host boundary: processor SDK v0.10.2 always
sends structured values v2, which carries an integer as int64 and any other
number as its original literal. Under v1 (protobuf Struct, float64) an
integer outside ±(2^53−1) is refused, never rounded.
`TestUnmappedNumbersCrossTheHostBoundaryExactly` pins both. The host must
speak v2 too: Conduit v0.21.0 and later do. With them, an event carrying
`9007199254740993` and `0.1000000000000000055511151231257827` reached the
destination exactly, through this processor and `ocsf-validate` (checked
with Conduit main, `38e8dba`). Conduit 0.20.4 speaks v1, so the same record
went to the DLQ with "outside the safe integer range ... it would be rounded".

A key that contains `.`, `[`, `]` or `\` is escaped with `\`, so every path
is unambiguous. An event with an empty object key has no path, so it is
refused with `ocsf.cloudtrail.payload_invalid`. A property test checks that
every source field is either placed or present, with the same value, in
`unmapped`.

**Times.** `time` and `actor.session.created_time` are epoch milliseconds. A
CloudTrail time is *placed* only when the milliseconds hold all of it: no
digits below a millisecond, and a UTC offset of zero (`Z` or `+00:00`).
Otherwise the milliseconds are still set and the original string stays in
`unmapped` under its path (`eventTime`,
`userIdentity.sessionContext.attributes.creationDate`), so neither a digit
nor an offset is lost. A time that is missing or not RFC 3339 fails with
`_unconvertible` (see `TestTimePrecision`).

### Activity choices

- **STS `AssumeRole` and friends: Logon (1), not Account Switch (7).** OCSF
  1.10.0 added Account Switch to Authentication for "a utility or service
  switched the user account", the `su`/`sudo` case. It does not exist in
  1.3.0, and an AssumeRole call does not switch the caller's account. It
  authenticates the caller and issues credentials for a new role session,
  which is "a new logon session was requested". Both builds use Logon, so the
  two versions agree; the assumed role is in `session.issuer`.
- **`UpdateLoginProfile`: Password Change, not Password Reset.** CloudTrail
  does not say whether an administrator set another user's password (a reset)
  or the user changed their own; the request carries no such flag. Password
  Change is the activity that holds for both. `CreateLoginProfile` and
  `ChangePassword` use it too.

## Failures

A record that fails goes through the processor error path (the DLQ):

| Code | When |
| --- | --- |
| `ocsf.cloudtrail.<field>_unconvertible` | a value the mapping must convert and cannot, for example `ocsf.cloudtrail.eventTime_unconvertible` (missing or not RFC 3339), `...userIdentity.sessionContext.attributes.mfaAuthenticated_unconvertible`, `...additionalEventData.MFAUsed_unconvertible`, `...responseElements.ConsoleLogin_unconvertible`, `...resources_unconvertible`, or a field the mapping reads that is not a string |
| `ocsf.cloudtrail.mapping_invalid` | the mapped event breaks an OCSF rule other than a missing attribute (a bug in this pack; the pack validates every event it emits) |
| `ocsf.cloudtrail.payload_invalid` | the payload is not one JSON object, repeats a key in an object, or has an empty key |

## No record schema

The output is a structured record with **no schema metadata**. The processor
attaches no schema and removes any payload schema subject and version the
input carried. It also turns off the SDK's schema-encode middleware
(`sdk.schema.encode.payload.enabled` and `.key.enabled` default to `false`).
Left on, that middleware would infer and register a new schema version under
the input's subject whenever a record does not fit it. The Security Lake
writer derives the schema from `metadata.version` and `class_uid`.

## Tests

- Real samples (`testdata/samples`, MIT licensed, sources and license in
  `testdata/samples/README.md`); golden outputs per event type and version
  in `testdata/golden` (`go test ./mapping -run TestGolden -args -update`).
- Every golden output passes the OCSF rules, and every sample also passes the
  `ocsf-validate` processor in-process, behind the SDK middleware, for both
  versions.
- A property test (`pgregory.net/rapid`) runs real samples with random event
  names and random extra fields at any depth: nothing is dropped and the output
  is valid OCSF.
- `testdata/fuzz` holds inputs that once failed a fuzz target; they run as
  regression seeds on every `go test`. Do not delete them.
- Fuzz: `FuzzMap` (mapping) and `FuzzProcess` (payload decoder to
  ocsf-validate), 30 s each in CI (`make fuzz`).
- `make build`: `conduit-processor-ocsf-cloudtrail.wasm`.

## Releasing

Push a tag `vX.Y.Z` on `main`. `.github/workflows/publish.yml` then:

1. creates the GitHub release;
2. builds the WASM module with the tag stamped into `Specification().Version` (the build fails if the stamp does not land);
3. packages it as `conduit-processor-ocsf-cloudtrail_X.Y.Z_wasip1_wasm.tar.gz` and signs it with cosign (keyless, as this repository's `publish.yml` at the tag);
4. adds SLSA provenance;
5. opens a pull request on ConduitIO/conduit-connector-registry that adds the version to `index/processors/ocsf-cloudtrail.json`.

The tag is the only version source: there is no version file to bump. The first release registers the name `ocsf-cloudtrail`, and the registry pull request needs a maintainer's naming review.
