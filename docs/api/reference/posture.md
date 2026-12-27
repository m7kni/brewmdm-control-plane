---
kind: reference
reader: integrator
---

# API: posture

Generated from the served OpenAPI document. See the [API reference](index.md) for authentication.

## `GET /api/v1/posture/benchmarks`

List security benchmarks

Lists shipped and refused releases and one page of import history, newest first. Per-release import status is independent of the page. Read-only; requires fleet.read.

- Agent credential: `fleet.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `cursor` (query). Use the previous page's nextCursor to read older imports. Omit to start at the newest.
- Responses: 200 OK; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/posture/benchmarks/imports`

Import a benchmark revision

Records a shipped revision as the baseline's next version and creates its posture checks as a new check policy assigned to no group, in one transaction. It changes what no device is held to, grants no exception and sends nothing to any device. A revision whose imported check policy is still live, a name already used by a live policy and the live policy limit are each a 409. Requires the same Owner or Admin authority as creating a check policy, with identity.manage: a signed-in browser session, or an issuer's agent credential. Idempotency-Key is refused.

- Agent credential: `identity.manage`.
- Parameters:
    - `Content-Type` (header, required). Fixed value: `application/json`
    - `Origin` (header)
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
- Request body: `application/json` with `checkPolicyName` (required), `revision` (required).
- Responses: 200 OK; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `GET /api/v1/posture/benchmarks/revisions/{revision}`

Read one benchmark revision

Reads a shipped or imported revision: its pinned source, attribution and every rule with its disposition (enforceable, check-only or unsupported), the reason, and the configuration intent and posture binding it maps to. Read-only; requires fleet.read.

- Agent credential: `fleet.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `revision` (path, required). The revision identity without its sha256: prefix.
- Responses: 200 OK; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `GET /api/v1/posture/benchmarks/revisions/{revision}/configuration`

Download a benchmark's configuration

Renders the enforceable rules of a shipped revision, for the macOS version it was reviewed for, as one unsigned configuration profile. Downloading it sends nothing to any device. A revision that is no longer shipped is a 409. Requires fleet.read.

- Agent credential: `fleet.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `revision` (path, required). The revision identity without its sha256: prefix.
- Responses: 200 OK; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `GET /api/v1/posture/benchmarks/revisions/{revision}/devices/{enrolmentId}`

Read a benchmark's rules for one device

Joins the revision to the device's posture verdict. A deviation is the posture rule result itself; an excepted result stays a time-bounded waiver. A missing or mismatched verdict is unavailable, a device on another macOS version than the reviewed one is not applicable and an unsupported rule is a coverage gap: none is compliance. Read-only; requires fleet.read.

- Agent credential: `fleet.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `enrolmentId` (path, required)
    - `revision` (path, required). The revision identity without its sha256: prefix.
- Responses: 200 OK; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `GET /api/v1/posture/benchmarks/revisions/{revision}/fleet`

Read a benchmark's mapped rules across the fleet

Counts every Mac that has a posture verdict in each posture rule state, per mapped rule, with device and cohort exceptions already applied. There is no total across rules. Read-only; requires fleet.read.

- Agent credential: `fleet.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header)
    - `revision` (path, required). The revision identity without its sha256: prefix.
- Responses: 200 OK; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `GET /api/v1/posture/check-policies`

List compliance check policies

Lists every check policy (live first) with its platform, current revision, required checks and assigned static groups, and the existing checks each platform offers. A device in no assigned group keeps the platform's default checks; a device in several is held to the union of their checks, each once. Read-only; requires fleet.read and group read. No body, query, Content-Type or Idempotency-Key. No response is cached.

- Agent credential: `fleet.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie; required on GET too.
- Responses: 200 OK; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/posture/check-policies`

Create a compliance check policy

Names a policy for one platform, picks built-in checks of that platform, lists the bundle identifiers for the restricted-apps check and optionally adds one named inventory predicate, then assigns the policy to static groups (possibly none yet). Leave ruleIds empty for a custom-only policy. The custom check runs only on devices assigned to the policy; it never runs code on a device. Optional OS version bounds require the os-current check. Overlapping versions are enforced together. Records revision 1. A dynamic group is a 409; reaching the live policy limit (limits.maxPolicies) is a 409; an unknown group is a 404; a name already used by a live policy of the platform is a 409; an unknown or other-platform check is a 400. Requires a fresh native Owner or Admin session holding identity.manage. An Idempotency-Key is refused. Nothing is sent to any device. No response is cached.

- Agent credential: `identity.manage`.
- Parameters:
    - `Content-Type` (header, required). Fixed value: `application/json`
    - `Origin` (header). Exact configured canonical HTTPS console origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie; required on GET too.
- Request body: `application/json` with `groupIds` (required), `name` (required), `platform` (required), `ruleIds` (required), `customCheck`, `graceDays`, `maximumOSVersion`, `minimumOSVersion`, `notifyUserDuringGrace`, `remediationScript`, `restrictedBundleIds`.
- Responses: 200 OK; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `GET /api/v1/posture/check-policies/{policyId}`

Read one compliance check policy

Reads one policy with its revision history, newest first. Each revision is immutable and records the checks, OS version bounds, groups and platform policy version it held. Requires fleet.read. No response is cached.

- Agent credential: `fleet.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie; required on GET too.
    - `policyId` (path, required)
- Responses: 200 OK; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/posture/check-policies/{policyId}/retire`

Retire a compliance check policy

Retires a policy as a final revision and removes its group assignments: its devices fall back to their other policies or the platform default. A retired policy cannot be revised. expectedRevision must equal the current revision, else 409. Requires a fresh native Owner or Admin session holding identity.manage. No response is cached.

- Agent credential: `identity.manage`.
- Parameters:
    - `Content-Type` (header, required). Fixed value: `application/json`
    - `Origin` (header). Exact configured canonical HTTPS console origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie; required on GET too.
    - `policyId` (path, required)
- Request body: `application/json` with `expectedRevision` (required).
- Responses: 200 OK; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/posture/check-policies/{policyId}/revise`

Revise a compliance check policy

Replaces a policy's name, built-in checks, optional custom check, OS version bounds and groups as a new revision; the platform never changes. Omit customCheck to remove it. Changing the predicate creates a new rule identity; exceptions for the old comparison do not carry over. expectedRevision must equal the current revision, else 409. Devices see the new revision at their next evaluation. Requires a fresh native Owner or Admin session holding identity.manage. No response is cached.

- Agent credential: `identity.manage`.
- Parameters:
    - `Content-Type` (header, required). Fixed value: `application/json`
    - `Origin` (header). Exact configured canonical HTTPS console origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie; required on GET too.
    - `policyId` (path, required)
- Request body: `application/json` with `expectedRevision` (required), `groupIds` (required), `name` (required), `ruleIds` (required), `customCheck`, `graceDays`, `maximumOSVersion`, `minimumOSVersion`, `notifyUserDuringGrace`, `remediationScript`, `restrictedBundleIds`.
- Responses: 200 OK; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/posture/cohort-exceptions`

Grant a cohort posture exception

Sets one rule of one policy aside, until expiresAt, for every device that is a member of one static device group's current revision, which the grant pins: directly, or through its device channel's verified correlation to an active agent endpoint member that is correlated to no other channel. The exception stops applying once the group has a later revision or a dynamic rule. A dynamic group, one with no revision, or a groupRevision that no longer matches under the group lock is a closed 409. Requires a fresh native Owner or Admin session holding identity.manage. Audited as posture.exception.granted with scope cohort and the group as subject, with no free text and no fact value. A rule that already has an active exception for the group under the policy is a 409; an unknown group is a 404; an Idempotency-Key is refused. Nothing is sent to any device. No response is cached.

- Agent credential: `identity.manage`.
- Parameters:
    - `Content-Type` (header, required). Fixed value: `application/json`
    - `Origin` (header). Exact configured canonical HTTPS console origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie; required on GET too.
- Request body: `application/json` with `expiresAt` (required), `groupId` (required), `groupRevision` (required), `policyId` (required), `ruleId` (required).
- Responses: 200 OK; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `GET /api/v1/posture/cohort-exceptions/preview/{groupId}`

Preview cohort exception coverage

Reads the static group's current revision and the distinct MDM enrolments covered by the same membership relation as cohort exceptions, in one snapshot. Requires fleet.read. No body, query, Content-Type or Idempotency-Key. Grant must carry this groupRevision; a concurrent revision change is refused with 409. No response is cached.

- Agent credential: `fleet.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie; required on GET too.
    - `groupId` (path, required)
- Responses: 200 OK; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/posture/cohort-exceptions/{exceptionId}/revoke`

Revoke a cohort posture exception

Ends an active cohort exception early. Requires a fresh native Owner or Admin session holding identity.manage. Audited as posture.exception.revoked with scope cohort. Revocation is one-way: an expired or already revoked exception is a 409; an Idempotency-Key is refused. No response is cached.

- Agent credential: `identity.manage`.
- Parameters:
    - `Content-Type` (header, required). Fixed value: `application/json`
    - `Origin` (header). Exact configured canonical HTTPS console origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie; required on GET too.
    - `exceptionId` (path, required)
- Request body: `application/json`.
- Responses: 200 OK; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `GET /api/v1/posture/devices`

Read the posture of every MDM device

Lists devices in enrolment id order, one page at a time; follow nextCursor to the end. The first page counts all matching devices. Without filters it also carries the daily history. Repeat deviceId and enrolmentId to select their union, up to fleetDevices IDs in total. Keep the same filters when following a cursor. A page whose body would pass the response limit lists fewer devices than limit. Evaluates every enabled device-channel enrolment whose platform (macOS, or iOS for iPhone and iPad) has a posture policy against that policy, from typed SecurityInfo inventory and declarative status facts, at one database time. Each device carries what the rest of the response does not: a verdict's evaluation time is asOf and its policy version, and each rule's fact and expectation, are in policies. The device read carries all of it, with the check policies that require each rule. Read-only; requires fleet.read. No body, Content-Type or Idempotency-Key. No response is cached.

- Agent credential: `fleet.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie; required on GET too.
    - `cursor` (query). The nextCursor of the page before. Omit it for the first page.
    - `deviceId` (query). Active agent endpoints with verified, unambiguous enrolment links.
    - `enrolmentId` (query). Device enrolments to include.
    - `limit` (query). Devices on a page at most.
- Responses: 200 OK; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `GET /api/v1/posture/devices/{enrolmentId}`

Read one device's posture and exceptions

Evaluates one device enrolment or active agent endpoint and lists any enrolment exception history. An agent with a trusted correlation receives the enrolment verdict. Read-only; requires fleet.read. A device with no posture policy is a 404. No response is cached.

- Agent credential: `fleet.read`.
- Parameters:
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie; required on GET too.
    - `enrolmentId` (path, required)
- Responses: 200 OK; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/posture/devices/{enrolmentId}/exceptions`

Grant a posture exception

Sets one rule aside on one device until expiresAt. Requires a fresh native Owner or Admin session holding identity.manage. Audited as posture.exception.granted with no free text and no fact value. A rule that already has an active exception is a 409; an Idempotency-Key is refused. Nothing is sent to the device. No response is cached.

- Agent credential: `identity.manage`.
- Parameters:
    - `Content-Type` (header, required). Fixed value: `application/json`
    - `Origin` (header). Exact configured canonical HTTPS console origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie; required on GET too.
    - `enrolmentId` (path, required)
- Request body: `application/json` with `expiresAt` (required), `ruleId` (required).
- Responses: 200 OK; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/posture/devices/{enrolmentId}/exceptions/{exceptionId}/revoke`

Revoke a posture exception

Ends an active exception early. Requires a fresh native Owner or Admin session holding identity.manage. Audited as posture.exception.revoked. Revocation is one-way: an expired or already revoked exception is a 409; an Idempotency-Key is refused. No response is cached.

- Agent credential: `identity.manage`.
- Parameters:
    - `Content-Type` (header, required). Fixed value: `application/json`
    - `Origin` (header). Exact configured canonical HTTPS console origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie; required on GET too.
    - `enrolmentId` (path, required)
    - `exceptionId` (path, required)
- Request body: `application/json`.
- Responses: 200 OK; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/posture/ios-update-delay`

Set the iOS and iPadOS update delay

Sets the number of whole days (0 through maximumDays, a limits file bound) a release must have been posted before iOS and iPadOS devices are expected to run it; the iOS os-current posture rule is judged against the newest catalogue release for the device's hardware posted at least that long ago. Requires a fresh fleet-wide session holding operations.create. Audited as posture.ios-update-delay.set with no delay value. Setting the value already held is a 409; an out-of-range value is a 400; an Idempotency-Key is refused. Nothing is sent to any device. The current value is read with the fleet posture read. No response is cached.

- Agent credential: `operations.create`.
- Parameters:
    - `Content-Type` (header, required). Fixed value: `application/json`
    - `Origin` (header). Exact configured canonical HTTPS console origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie; required on GET too.
- Request body: `application/json` with `delayDays` (required).
- Responses: 200 OK; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/posture/macos-update-delay`

Set the macOS update delay

Sets the number of whole days (0 through maximumDays, a limits file bound) a release must have been posted before Macs are expected to run it; the macOS os-current posture rule is judged against the newest catalogue release for the Mac's software-update device identifier posted at least that long ago. Deferrals set on the device by a profile or declaration are not read. Requires a fresh fleet-wide session holding operations.create. Audited as posture.macos-update-delay.set with no delay value. Setting the value already held is a 409; an out-of-range value is a 400; an Idempotency-Key is refused. Nothing is sent to any device. The current value is read with the fleet posture read. No response is cached.

- Agent credential: `operations.create`.
- Parameters:
    - `Content-Type` (header, required). Fixed value: `application/json`
    - `Origin` (header). Exact configured canonical HTTPS console origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie; required on GET too.
- Request body: `application/json` with `delayDays` (required).
- Responses: 200 OK; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.

## `POST /api/v1/posture/policies/{policyId}/rules/{ruleId}/switch`

Switch a posture rule off or on

Switches one rule off (or back on) across the whole policy: every device the policy covers shows the rule as switched off, and it never counts as compliant evidence. Requires a fresh native Owner or Admin session holding identity.manage. Audited as posture.rule.switched-off or posture.rule.switched-on with only the policy and rule. A rule that ships off (homebrew-current) is off until switched on here. Switching a rule to the position it already holds is a 409; an Idempotency-Key is refused. An unknown policy or rule is a 404. Nothing is sent to any device. No response is cached.

- Agent credential: `identity.manage`.
- Parameters:
    - `Content-Type` (header, required). Fixed value: `application/json`
    - `Origin` (header). Exact configured canonical HTTPS console origin.
    - `Sec-Fetch-Mode` (header). Fixed value: `cors`
    - `Sec-Fetch-Site` (header). Fixed value: `same-origin`
    - `X-CSRF-Token` (header). Must match the paired CSRF cookie; required on GET too.
    - `policyId` (path, required)
    - `ruleId` (path, required)
- Request body: `application/json` with `switchedOff` (required).
- Responses: 200 OK; 400 Bad Request; 401 Unauthorized; 403 Forbidden; 404 Not Found; 409 Conflict; 429 Too Many Requests; 503 Service Unavailable.
