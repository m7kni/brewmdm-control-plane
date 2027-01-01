package httpapi

import (
	"fmt"

	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrolmentlife"
)

func addMDMEnrolmentLifecycleOpenAPI(document map[string]any) {
	paths := document["paths"].(map[string]any)
	securitySchemes, schemas := openAPIComponents(document)
	securitySchemes["BrowserSessionCookie"] = map[string]any{"type": "apiKey", "in": "cookie", "name": "__Host-brewmdm-session"}
	securitySchemes["BrowserCSRFCookie"] = map[string]any{"type": "apiKey", "in": "cookie", "name": "__Host-brewmdm-csrf"}
	id := map[string]any{"type": "string", "format": "uuid", "description": "Canonical non-zero UUID text."}
	timestamp := map[string]any{"type": "string", "format": "date-time", "pattern": "Z$"}
	ref := func(name string) map[string]any { return map[string]any{"$ref": "#/components/schemas/" + name} }
	platform := map[string]any{"type": "string", "enum": []string{"macOS", "iOS", "tvOS", "visionOS"}, "description": "Apple OS family of the profile: macOS, iOS for iPhone and iPad, tvOS for Apple TV, or visionOS for Apple Vision."}
	schemas["MDMEnrolmentProfileRequest"] = closedOpenAPIObject([]string{"platform"}, map[string]any{"platform": platform})
	schemas["MDMEnrolmentProfileReceipt"] = closedOpenAPIObject([]string{"issuanceId", "issuedByOwnerUserId", "issuedAt", "expiresAt", "profileUuid", "mdmUuid", "scepUuid", "profileSha256", "accessRights"}, map[string]any{
		"issuanceId": id, "issuedByOwnerUserId": id, "issuedAt": timestamp, "expiresAt": timestamp, "profileUuid": id, "mdmUuid": id, "scepUuid": id, "profileSha256": map[string]any{"type": "string", "pattern": "^[0-9a-f]{64}$"}, "accessRights": map[string]any{"const": 8191},
	})
	schemas["MDMEnrolmentProfileIssued"] = closedOpenAPIObject([]string{"schemaVersion", "delivery", "platform", "receipt", "profile"}, map[string]any{
		"schemaVersion": map[string]any{"const": 1}, "delivery": map[string]any{"const": "issued"}, "platform": platform, "receipt": ref("MDMEnrolmentProfileReceipt"), "profile": map[string]any{"type": "string", "contentEncoding": "base64", "minLength": 4, "maxLength": 1398104, "description": "Canonical padded base64 CMS, at most 1 MiB decoded. Contains a bearer challenge; do not log, cache or persist this response."},
	})
	schemas["MDMEnrolmentProfileReplay"] = closedOpenAPIObject([]string{"schemaVersion", "delivery", "platform", "receipt", "profile"}, map[string]any{
		"schemaVersion": map[string]any{"const": 1}, "delivery": map[string]any{"const": "not-reissued"}, "platform": platform, "receipt": ref("MDMEnrolmentProfileReceipt"), "profile": map[string]any{"type": "null"},
	})
	limits, err := enrolmentlife.AgentIssueLimitsV1()
	if err != nil {
		panic(err)
	}
	schemas["MDMIssuedEnrolmentProfile"] = closedOpenAPIObject([]string{"issuanceId", "issuedAt", "expiresAt", "state", "issuedByOwnerUserId", "issuedByOwnerName", "credential"}, map[string]any{
		"issuanceId": id, "issuedAt": timestamp, "expiresAt": timestamp,
		"retryNotBefore":      map[string]any{"type": "string", "format": "date-time", "pattern": "Z$", "description": "Observed timed channel hold deadline for the caller's latest browser issuance, when a retained refusal can be matched. Retry with a freshly issued profile after this time. Absence does not establish that a channel is open."},
		"state":               map[string]any{"type": "string", "enum": []string{"unused", "used", "expired", "withdrawn"}, "description": "withdrawn: the issuing agent credential lost its grant before a device used the profile, so its challenge is refused."},
		"issuedByOwnerUserId": id, "issuedByOwnerName": map[string]any{"type": []string{"string", "null"}},
		"credential": map[string]any{"description": "The agent credential that issued the profile; null for a browser session.", "oneOf": []any{map[string]any{"type": "null"}, closedOpenAPIObject([]string{"id", "name"}, map[string]any{"id": id, "name": map[string]any{"type": "string"}})}},
	})
	schemas["MDMIssuedEnrolmentProfiles"] = closedOpenAPIObject([]string{"schemaVersion", "profiles"}, map[string]any{
		"schemaVersion": map[string]any{"const": 1}, "profiles": map[string]any{"type": "array", "maxItems": limits.ListedProfiles, "items": ref("MDMIssuedEnrolmentProfile")},
	})
	schemas["MDMEnrolmentRetirementRequest"] = closedOpenAPIObject([]string{"enrolmentId"}, map[string]any{
		"enrolmentId": id,
		"receiptOnly": map[string]any{"type": "boolean", "description": "When true, return only the receipt for this exact actor, enrolment and idempotency key. If the request never committed, return 409 without changing the enrolment."},
	})
	schemas["MDMEnrolmentRetirementReceipt"] = closedOpenAPIObject([]string{"retirementId", "retiredByOwnerUserId", "retiredAt", "targetEnrolmentId", "enrolmentIds", "publicState", "identityDisposition", "identityCount", "lineageCount", "parkedCommandCount"}, map[string]any{
		"retirementId": id, "retiredByOwnerUserId": id, "retiredAt": timestamp, "targetEnrolmentId": id,
		"enrolmentIds": map[string]any{"type": "array", "minItems": 1, "maxItems": 1024, "uniqueItems": true, "items": id, "description": "Sorted affected device and subordinate user enrolment UUIDs."},
		"publicState":  map[string]any{"const": "retired"}, "identityDisposition": map[string]any{"const": "retired-enrolment-denied"},
		"identityCount": map[string]any{"type": "integer", "minimum": 1, "maximum": 4096}, "lineageCount": map[string]any{"type": "integer", "minimum": 1, "maximum": 4096}, "parkedCommandCount": map[string]any{"type": "integer", "minimum": 0},
	})
	schemas["MDMEnrolmentChannelReleaseRequest"] = closedOpenAPIObject([]string{"enrolmentId"}, map[string]any{
		"enrolmentId": id,
		"receiptOnly": map[string]any{"type": "boolean", "description": "When true, return only the receipt for this exact actor, enrolment and idempotency key. If the request never committed, return 409 without changing the enrolment."},
	})
	schemas["MDMEnrolmentChannelReleaseReceipt"] = closedOpenAPIObject([]string{"releaseId", "releasedByOwnerUserId", "releasedAt", "targetEnrolmentId", "enrolmentCount", "publicState"}, map[string]any{
		"releaseId": id, "releasedByOwnerUserId": id, "releasedAt": timestamp, "targetEnrolmentId": id,
		"enrolmentCount": map[string]any{"type": "integer", "minimum": 1, "maximum": 1024, "description": "Device and subordinate user enrolments checked out and disabled by the release."},
		"publicState":    map[string]any{"const": "released"},
	})
	schemas["MDMEnrolmentHoldEndRequest"] = closedOpenAPIObject([]string{"issuanceId"}, map[string]any{"issuanceId": id})
	schemas["MDMEnrolmentHoldEndReceipt"] = closedOpenAPIObject([]string{"holdEndId", "endedByOwnerUserId", "endedAt", "targetIssuanceId", "identityCount", "publicState"}, map[string]any{
		"holdEndId": id, "endedByOwnerUserId": id, "endedAt": timestamp, "targetIssuanceId": id,
		"identityCount": map[string]any{"type": "integer", "minimum": 1, "maximum": 1024, "description": "Identities that held the channel and were revoked."},
		"publicState":   map[string]any{"const": "ended"},
	})
	schemas["MDMEnrolmentHoldEndResponse"] = closedOpenAPIObject([]string{"schemaVersion", "receipt"}, map[string]any{"schemaVersion": map[string]any{"const": 1}, "receipt": ref("MDMEnrolmentHoldEndReceipt")})
	schemas["MDMEnrolmentChannelReleaseResponse"] = closedOpenAPIObject([]string{"schemaVersion", "receipt"}, map[string]any{"schemaVersion": map[string]any{"const": 1}, "receipt": ref("MDMEnrolmentChannelReleaseReceipt")})
	schemas["MDMEnrolmentRetirementResponse"] = closedOpenAPIObject([]string{"schemaVersion", "receipt"}, map[string]any{"schemaVersion": map[string]any{"const": 1}, "receipt": ref("MDMEnrolmentRetirementReceipt")})
	parameters := []map[string]any{
		{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": map[string]any{"type": "string"}, "description": "Must match the paired CSRF cookie."},
		{"name": "Idempotency-Key", "in": "header", "required": true, "schema": map[string]any{"type": "string", "minLength": 16, "maxLength": 128}, "description": "Exactly one visible ASCII value without commas or spaces; separate issuance, retirement, channel-release and hold-end namespaces, bound to the authorizing user and request."},
		{"name": "Origin", "in": "header", "required": true, "schema": map[string]any{"type": "string", "format": "uri"}, "description": "Exact configured canonical HTTPS console origin."},
		{"name": "Sec-Fetch-Site", "in": "header", "required": true, "schema": map[string]any{"const": "same-origin"}},
		{"name": "Sec-Fetch-Mode", "in": "header", "required": true, "schema": map[string]any{"const": "cors"}},
	}
	response := func(name, description string) map[string]any {
		return map[string]any{"description": description, "content": map[string]any{"application/json": map[string]any{"schema": ref(name)}}}
	}
	const ownerAuthority = " Every request and replay requires native Owner authority on the signed-in session (no passkey step-up), or OIDC Owner authority where the instance signs in through its identity provider; other identity-provider, recovery, disabled, revoked or expired sessions are denied."
	operation := func(summary, description, request string, responses map[string]any) map[string]any {
		op := map[string]any{"summary": summary, "description": description + ownerAuthority + " Exactly one application/json Content-Type is required. Body limit is 4096 bytes; unknown or duplicate keys, trailing JSON, query strings, Authorization and Content-Encoding are refused. Unknown, user-channel, already-retired and provenance-ineligible retirement targets share an opaque 409. Idempotency actor/request mismatch is also 409. No response is cached.", "security": []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}}, "parameters": parameters, "requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": ref(request)}}}, "responses": responses}
		addOpenAPIErrorSchemas(op, map[string]string{"400": "invalid-request", "401": "unauthorized", "403": "forbidden", "409": "invalid-state", "503": "unavailable"})
		for _, raw := range responses {
			raw.(map[string]any)["headers"] = map[string]any{"Cache-Control": map[string]any{"schema": map[string]any{"const": "no-store"}}}
		}
		return op
	}
	schemas["MDMRebindApprovalRequest"] = closedOpenAPIObject([]string{"enrolmentId"}, map[string]any{"enrolmentId": id})
	schemas["MDMRebindApproval"] = closedOpenAPIObject([]string{"schemaVersion", "requestId"}, map[string]any{"schemaVersion": map[string]any{"const": 1}, "requestId": id})
	approval := operation("Approve one re-enrolment", "", "MDMRebindApprovalRequest", map[string]any{"200": response("MDMRebindApproval", "Approved request or current replay")})
	approval["description"] = "A fresh Owner or Admin browser session with identity.manage may approve one refused identity for the named enrolment. The request ID identifies the approval on retry. Expiry, consumption or a changed enrolment returns 409. Approval does not release a hold."
	approval["parameters"] = append(parameters, map[string]any{"name": "requestId", "in": "path", "required": true, "schema": id})
	paths[mdmRebindApprovalPath] = map[string]any{"post": approval}
	issue := operation("Issue an audited MDM enrolment profile", "The body names the platform; the profile is the downloadable profile-based enrolment for it. A replay naming another platform is a 409. Each new key creates a request-time signed profile with a fresh single-use SCEP challenge expiring exactly 15 minutes after its database-clock issuance time. This is challenge acceptance expiry, not installed-profile or certificate expiry. Only the initial 201 delivers CMS bytes. Exact replay returns 200 with the immutable receipt, delivery not-reissued and profile null, even after challenge expiry; it never signs again or extends expiry. After a lost response use a new key for a separate audited issuance. No download URL or recovery of the old profile is provided. An agent credential may issue a profile only when its issuer gave it the "+string(apitoken.AgentEnrolmentProfiles)+" capability when minting it, and only while that issuer could still issue one; it is then recorded as issued by that issuer through that credential. Its keys are a separate idempotency namespace, and "+fmt.Sprintf("at most %d profiles are issued per credential in %d seconds", limits.ProfilesPerWindow, limits.WindowSeconds)+" (429 with Retry-After past that; a replay is never counted). A profile a credential issued stops being accepted if the credential is revoked or expires, or its issuer loses Owner or Admin authority, before a device uses it.", "MDMEnrolmentProfileRequest", map[string]any{"201": response("MDMEnrolmentProfileIssued", "One-time signed profile delivery"), "200": response("MDMEnrolmentProfileReplay", "Receipt-only replay; profile is not reissued")})
	for _, op := range []map[string]any{issue, approval} {
		addOpenAPIErrorSchemas(op, map[string]string{"429": "rate-limited"})
		op["responses"].(map[string]any)["429"].(map[string]any)["headers"].(map[string]any)["Retry-After"] = map[string]any{"schema": map[string]any{"type": "integer", "minimum": 1}}
	}
	issue["x-agent-credential-grant"] = string(apitoken.AgentEnrolmentProfiles)
	list := map[string]any{"summary": "List recently issued MDM enrolment profiles", "description": "The newest issued profiles with who issued each one and whether a device has used it. A browser can see a matched timed refusal for its issuer's latest browser issuance. Carries no profile, challenge or digest. An agent credential sees only the profiles it issued.", "security": []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}}, "parameters": []map[string]any{parameters[0], parameters[3], parameters[4]}, "responses": map[string]any{"200": response("MDMIssuedEnrolmentProfiles", "Recently issued profiles, newest first")}}
	addOpenAPIErrorSchemas(list, map[string]string{"400": "invalid-request", "401": "unauthorized", "403": "forbidden", "503": "unavailable"})
	list["responses"].(map[string]any)["200"].(map[string]any)["headers"] = map[string]any{"Cache-Control": map[string]any{"schema": map[string]any{"const": "no-store"}}}
	schemas["MDMIdentityRenewalRequest"] = closedOpenAPIObject([]string{"enrolmentId", "targetProtocol", "expectedIdentity"}, map[string]any{"enrolmentId": id, "targetProtocol": map[string]any{"const": "acme"}, "expectedIdentity": map[string]any{"type": "string", "pattern": "^[0-9a-f]{64}$"}})
	schemas["MDMIdentityRenewalResponse"] = closedOpenAPIObject([]string{"schemaVersion", "commandId"}, map[string]any{"schemaVersion": map[string]any{"const": 1}, "commandId": id})
	paths["/api/v1/mdm/enrolment-identity-renewals"] = map[string]any{"post": operation("Request an attested identity during OTA renewal", "Use identity.acmeReplacementRevision as expectedIdentity. Queues an in-place InstallProfile for an eligible SCEP device only. ADE, stale and pending targets return 409. Reusing the same key and request returns the same command, not proof of adoption.", "MDMIdentityRenewalRequest", map[string]any{"200": response("MDMIdentityRenewalResponse", "Queued command or exact replay")})}
	paths["/api/v1/mdm/enrolment-profiles"] = map[string]any{"get": list, "post": issue}
	paths["/api/v1/mdm/enrolment-retirements"] = map[string]any{"post": operation("Permanently retire an MDM channel server-side", "Irreversible retirement covers the selected device-channel enrolment and every subordinate user channel, with a channel tombstone and permanent issuance-lineage tombstones. There is no restore contract, but the device may enrol again from a freshly issued, non-ADE profile: that Authenticate reinstates the channel on its existing enrolment record, keeps this receipt as history and revokes every identity this retirement named. Until then identities and provenance are archived, not revoked: identityDisposition is retired-enrolment-denied, never certificate revocation. Pending commands are parked without acknowledgement. No Apple unenrol command, APNs wake-up, HTTP 401 unenrol signal or endpoint-agent retirement is sent. Installed profiles and keys may remain on the device. Denial applies from commit; already-authorized reads or already-sent commands are not retroactively cancelled. Exact replay returns the same immutable receipt without new effects; a different key for the retired target conflicts.", "MDMEnrolmentRetirementRequest", map[string]any{"200": response("MDMEnrolmentRetirementResponse", "Committed server-side retirement receipt or exact replay")})}
	paths["/api/v1/mdm/enrolment-channel-releases"] = map[string]any{"post": operation("Release an MDM device channel for re-enrolment", "Checks out and disables every enrolment on the selected device-channel enrolment's channel that is not already checked out, with the device and subordinate user channels, so that a fresh profile from another issuance may Authenticate onto it. Use it when the device can no longer send CheckOut: a profile removed while offline, or an erased device. Without CheckOut or a release, a non-ADE Authenticate from another issuance lineage onto a channel with a live identity is refused and audited. Release writes no tombstone and revokes no identity or lineage. An identity refused for this channel before the release was not revoked by that refusal, so it may Authenticate after the release. Retired and ADE channels are refused as 409, as is a target already checked out. No Apple command or APNs wake-up is sent. Exact replay returns the same immutable receipt without new effects.", "MDMEnrolmentChannelReleaseRequest", map[string]any{"200": response("MDMEnrolmentChannelReleaseResponse", "Committed channel release receipt or exact replay")})}
	paths["/api/v1/mdm/enrolment-hold-ends"] = map[string]any{"post": operation("End a first-enrolment hold early", "Ends the 15-minute hold that refused the named issuance's identity on a device channel with no enrolment yet: a device whose first install stalled after Authenticate, then refused a second, freshly issued profile. It revokes the identities whose associations hold the channel, which never sent TokenUpdate, so the refused identity may Authenticate. Only the hold that the issuance's retryNotBefore reports qualifies; a hold on an enrolled channel ends by CheckOut, a channel release or retirement. A target with no matching current hold, a retired channel and an ADE channel are refused as 409. No Apple command or APNs wake-up is sent. Exact replay returns the same immutable receipt without new effects.", "MDMEnrolmentHoldEndRequest", map[string]any{"200": response("MDMEnrolmentHoldEndResponse", "Committed hold end receipt or exact replay")})}
}
