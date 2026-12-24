# Agent-issued single-use enrolment authorisation

Design for #2679 (let an explicitly authorised agent issue one single-use token). See [Agent credentials](../agent-credentials.md) for how to use it. This page records the design. The human Owner mint, list and revoke of [pre-authorised enrolment](pre-authorised-enrolment-trust-boundary.md) stay as they are.

## Capability

An Owner gives one agent credential a new closed scope, `agent:enrolment-preauthorizations`, beside `agent:operations`, when minting it in the console. No existing credential gains it: scopes are written once, at mint, as for `agent:enrolment-profiles` (#1767). That scope is not reused, because it issues Apple MDM enrolment profiles, and reusing it would widen credentials already in agents' hands.

Minting the scope needs the browser authority the human mint needs today (an active Owner session holding `approve_device_enrollment`), checked in the token mint transaction. A bearer cannot mint or widen it.

The Owner fixes the grant bounds at the same time, and they never change afterwards:

- the target device group;
- the endpoint update variant (`test` or `production`);
- the placement text, or none;
- a maximum lifetime per authorisation, at most the existing 24-hour ceiling.

To change a bound the Owner revokes the credential and mints another. That matches how the credential itself is managed today.

## Use

The agent calls the existing `POST /api/v1/device-enrollment/preauthorizations` with the existing body. The router admits the bearer there only with the scope, through the same framing and per-credential rate window as every other agent operation. The request must carry `count` 1, and the group, variant and placement equal to the grant. Its expiry must fall within the grant's maximum lifetime and before the credential expires. Anything else is refused with the existing mint refusal audit and no row. The agent therefore cannot raise the use count, change the placement or extend the lifetime beyond its grant.

Each admitted use issues at most one authorisation. A later request may issue another, within the rate window, so a lab or deployment pipeline can enrol one Mac at a time without a console session. Issuing exactly one per grant would make the credential no more useful than a console mint, so it is not proposed.

The mint runs through the existing writer and consumer. The row records the admitting credential use instead of a browser session. Inside the mint transaction the service rechecks, under lock through commit: the live token, the scope, the grant bounds, and an issuing Owner who still holds `approve_device_enrollment`. The response is the existing once-only `no-store` body. The plaintext is never stored, logged, audited or put in a URL; only the keyed lookup is kept.

There is no idempotency key, as for the human mint. After a lost response the agent lists and revokes the unseen authorisation through the list and revoke operations it already holds, and mints again.

## Revocation and consumption

Revoking or expiring the credential, or the issuing Owner losing Owner authority or `approve_device_enrollment`, stops further mints at once. An agent-issued authorisation that a device has not yet consumed also stops being accepted then, as an enrolment profile issued by a credential does. The consumer reads the issuing use from the row and rechecks the same grant. A consumed enrolment is never undone, and the existing same-receipt recovery is unchanged. The human list and revoke cover agent-issued authorisations like any other.

## Audit

The existing `device.enrollment.preauthorization.minted` event names the issuing Owner as actor. It is linked to the credential's `use` row through the existing agent domain event link, so the Owner and the credential are both recorded without new audit vocabulary. Refusals use the existing mint refusal event. No audit row, log line or error carries the capability or the bearer.

## Out of scope

Sessions, API credential administration, reusable enrolment (#259), MDM enrolment profiles and device admission routes keep their current boundaries. The revoke operation an agent already holds is unchanged.

## Schema

One composer step adds:

- `agent:enrolment-preauthorizations` to the `api_token_scopes` scope check;
- a grant bounds table keyed by token: target group, update variant, placement and maximum lifetime, with the same checks as the authorisation row;
- on `preauthorized_enrollment_authorizations`, a nullable unique `agent_use_id` referencing `api_token_audit_events`, `minted_by_session_id` made nullable, and a check that exactly one of the two is set.

## Guards for the implementation slice

| Issue AC | Proof |
| --- | --- |
| AC1 | A credential minted without the scope, an `agent:enrolment-profiles` credential and an ordinary Owner grant are refused with no row. A scoped credential is refused for count 2, another group, another variant, another placement, an expiry past its maximum lifetime or past its own expiry. Only an Owner session with enrolment authority can mint the scope. |
| AC2 | A permitted mint followed by the device's first use through the existing consumer; refusal on replay; expiry; human revocation; credential revocation before use; refusal for an inactive or demoted issuer, at mint and at consumption. |
| AC3 | The minted event names the Owner and links the credential use. A canary capability and bearer never appear in logs, audit rows, response headers, the list or the row. Token, session and reusable enrolment routes stay refused to the scope. |

These follow how established MDM products expose enrolment token creation to API clients: a separately named permission, a server-set expiry and a one-device option, and deletion of an unused token independent of enrolment.
