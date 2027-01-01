package httpapi

import (
	"slices"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deviceread"
	mdminventory "github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
)

func mdmInactivityOpenAPI() map[string]any {
	schema := closedOpenAPIObject([]string{"lastSeenAt", "hiddenByDefault"}, map[string]any{
		"lastSeenAt":      map[string]any{"type": "string", "format": "date-time"},
		"hiddenByDefault": map[string]any{"type": "boolean"},
	})
	schema["description"] = "Observed MDM inactivity for presentation in the Devices list only. Does not change enrolment state or command eligibility."
	return schema
}

func addMDMEnrolmentReadOpenAPI(document map[string]any, oidcOnly bool) {
	_, schemas := openAPIComponents(document)
	paths := document["paths"].(map[string]any)
	limits, err := adminapi.LimitsV1()
	if err != nil {
		return
	}
	id := map[string]any{"type": "string", "format": "uuid"}
	nullableString := map[string]any{"type": []string{"string", "null"}}
	timestamp := map[string]any{"type": "string", "format": "date-time"}
	null := map[string]any{"type": "null"}
	observationTimestamp := map[string]any{"type": "string", "format": "date-time", "pattern": `^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?Z$`}
	apnsObservation := func(outcome, at, contact map[string]any) map[string]any {
		return closedOpenAPIObject([]string{"lastOutcome", "lastOutcomeAt", "contactAfterAcceptance"}, map[string]any{
			"lastOutcome": outcome, "lastOutcomeAt": at, "contactAfterAcceptance": contact,
		})
	}
	apns := map[string]any{
		"description": "Latest retained APNs provider outcome and observation time, not evidence of push delivery. contactAfterAcceptance is true only when lastSeenAt is strictly later than lastOutcomeAt, and false for earlier or equal contact. It is null for a non-accepted outcome. Without an observation all three fields are null.",
		"oneOf": []any{
			apnsObservation(null, null, null),
			apnsObservation(map[string]any{"const": "accepted"}, observationTimestamp, map[string]any{"type": "boolean"}),
			apnsObservation(map[string]any{"enum": []string{"rejected", "certificate_alarm"}}, observationTimestamp, null),
		},
	}
	schemas["MDMFleetEnrolment"] = closedOpenAPIObject([]string{"enrolmentId", "platform", "modelFamily", "osVersion", "state", "correlation", "lastSeenAt", "createdAt", "apns", "enrolmentType", "supervised", "ade", "bootstrapEscrow", "serialNumber"}, map[string]any{
		"apns":        apns,
		"inactivity":  mdmInactivityOpenAPI(),
		"enrolmentId": id, "platform": map[string]any{"enum": []any{"ios", "macos", "tvos", "visionos", "watchos", nil}}, "modelFamily": map[string]any{"enum": []any{"iPhone", "iPad", "Mac", "Apple TV", "Apple Vision", "Apple Watch", nil}}, "osVersion": nullableString,
		"state": map[string]any{"enum": []string{"active", "disabled", "checked-out", "retired"}}, "correlation": map[string]any{"enum": []string{"pending", "uncorrelated", "conflict", "high", "verified", "not-applicable"}}, "lastSeenAt": map[string]any{"type": "string", "format": "date-time", "description": "The later of the last Authenticate or TokenUpdate and the last committed command connect."},
		"createdAt":       map[string]any{"type": "string", "format": "date-time", "description": "When the enrolment record was created."},
		"enrolmentType":   map[string]any{"enum": []string{"device", "user", "shared-ipad", "user-enrollment-device", "user-enrollment"}, "description": "The stored enrolment type."},
		"supervised":      map[string]any{"type": []string{"boolean", "null"}, "description": "Null means the device has not reported supervision; it is not the same as false."},
		"ade":             map[string]any{"type": "boolean", "description": "True when the enrolment came through automated device enrolment."},
		"bootstrapEscrow": map[string]any{"enum": []string{"present", "absent", "not-applicable"}, "description": "Whether a bootstrap token is escrowed for the device channel. not-applicable for the two User Enrollment types, which never escrow one."},
		"serialNumber":    map[string]any{"type": []string{"string", "null"}, "description": "The serial number the device reported when it enrolled. Null when it reported none, always for a User Enrollment device."},
		"deviceName":      map[string]any{"type": []string{"string", "null"}},
		"logicalName":     map[string]any{"type": []string{"string", "null"}},
		"modelName":       map[string]any{"type": []string{"string", "null"}},
		"assignedUser":    map[string]any{"type": "string"}, "assetTag": map[string]any{"type": "string"}, "department": map[string]any{"type": "string"}, "location": map[string]any{"type": "string"},
		"inventorySearch": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Search terms from acknowledged network, battery and backup inventory on this list row, when reported."},
	})
	summary := map[string]any{"$ref": "#/components/schemas/MDMFleetEnrolment"}
	schemas["MDMFleetEnrolmentPage"] = closedOpenAPIObject([]string{"enrolments", "nextCursor"}, map[string]any{"enrolments": map[string]any{"type": "array", "maxItems": limits.PageItems, "items": summary}, "nextCursor": map[string]any{"type": []string{"string", "null"}, "format": "uuid", "maxLength": limits.CursorUTF8Bytes}})
	subscriptionProperties := map[string]any{}
	for _, name := range []string{"CarrierSettingsVersion", "CurrentCarrierNetwork", "SubscriberCarrierNetwork", "CurrentMCC", "CurrentMNC", "Slot"} {
		subscriptionProperties[name] = map[string]any{"type": "string"}
	}
	for _, name := range []string{"IsDataPreferred", "IsRoaming", "IsVoicePreferred"} {
		subscriptionProperties[name] = map[string]any{"type": "boolean"}
	}
	schemas["MDMFleetSubscriptions"] = closedOpenAPIObject([]string{"schemaVersion", "state", "items"}, map[string]any{"schemaVersion": map[string]any{"const": 1}, "state": map[string]any{"enum": []string{"reported", "invalid"}}, "items": map[string]any{"type": []string{"array", "null"}, "items": closedOpenAPIObject([]string{}, subscriptionProperties)}})
	kinds := deviceread.InventoryInformationKinds()
	names := make([]string, 0, len(kinds))
	for name := range kinds {
		names = append(names, name)
	}
	slices.Sort(names)
	inventoryItem := closedOpenAPIObject([]string{"name", "kind", "state", "value", "observedAt"}, map[string]any{"name": map[string]any{"type": "string", "enum": names}, "kind": map[string]any{"enum": []string{"string", "boolean", "gigabytes", "subscriptions", "number", "date"}, "description": "gigabytes is the reported storage in GB. BatteryLevel is a number from zero to one. LastCloudBackupDate is a date-time string distinct from the observation time."}, "state": map[string]any{"enum": []string{"reported", "invalid"}}, "value": map[string]any{"oneOf": []any{map[string]any{"type": "string"}, map[string]any{"type": "boolean"}, map[string]any{"type": "number", "minimum": 0}, map[string]any{"$ref": "#/components/schemas/MDMFleetSubscriptions"}}}, "observedAt": timestamp})
	inventory := closedOpenAPIObject([]string{"status", "items"}, map[string]any{"status": map[string]any{"enum": []string{"observed", "unavailable"}}, "items": map[string]any{"type": "array", "items": inventoryItem}})
	action := closedOpenAPIObject([]string{"action", "available", "reason"}, map[string]any{"action": map[string]any{"enum": []string{"inventory", "declarative-sync", "restart", "shutdown", "lock", "erase", "clear-passcode", "return-to-service"}, "description": "lock, erase and clear-passcode are listed only when the role holds device.destructive; clear-passcode only for an iPhone or iPad."}, "available": map[string]any{"type": "boolean"}, "reason": nullableString})
	returnChoices := func(description string) map[string]any {
		return map[string]any{
			"type": "array", "minItems": 1, "maxItems": limits.PageItems,
			"items":       closedOpenAPIObject([]string{"id", "name"}, map[string]any{"id": id, "name": map[string]any{"type": "string"}}),
			"description": description,
		}
	}
	actionProperties := action["properties"].(map[string]any)
	actionProperties["wifiProfiles"] = returnChoices("Current Library choices for mode ade only. Present only on an available return-to-service action with the choices preference and a qualified unattended ADE path. Use the stored profile ID as returnToService.wifiProfileId. Command admission rechecks eligibility.")
	actionProperties["profileWifiProfiles"] = returnChoices("Current Library choices for mode profile only. Present only on an available return-to-service action with the choices preference, Owner or Admin profile issuance and destructive authority, and a qualified predecessor. This does not depend on ADE choice availability. Use the stored profile ID as returnToService.wifiProfileId. Command admission rechecks eligibility.")
	lostModeAction := closedOpenAPIObject([]string{"action", "available", "reason"}, map[string]any{"action": map[string]any{"enum": []string{"enable-lost-mode", "play-lost-mode-sound", "request-location", "disable-lost-mode", "read-location"}}, "available": map[string]any{"type": "boolean"}, "reason": nullableString})
	parked := closedOpenAPIObject([]string{"commandUuid", "command", "parkedAt"}, map[string]any{"commandUuid": map[string]any{"type": "string"}, "command": map[string]any{"type": "string"}, "parkedAt": timestamp})
	lostMode := map[string]any{"oneOf": []any{closedOpenAPIObject([]string{"actions", "parked"}, map[string]any{"actions": map[string]any{"type": "array", "items": lostModeAction}, "parked": map[string]any{"type": "array", "items": parked}}), map[string]any{"type": "null"}}, "description": "Null unless the target is an iPhone or iPad, Lost Mode routes are composed and the role holds mdm.lost-mode.manage or mdm.location.read. Parked lists commands the device refused with 12078 while in Lost Mode; they are parked, never retried."}
	channelHold := map[string]any{"oneOf": []any{
		closedOpenAPIObject([]string{"state", "heldUntil"}, map[string]any{"state": map[string]any{"enum": []string{"open", "held"}}, "heldUntil": map[string]any{"type": "null"}}),
		closedOpenAPIObject([]string{"state", "heldUntil"}, map[string]any{"state": map[string]any{"const": "awaiting-token-update"}, "heldUntil": timestamp}),
		map[string]any{"type": "null"},
	}, "description": "Whether the device channel refuses an Authenticate from another enrolment profile lineage, exactly as the check-in guard enforces it. open: a newly installed profile may enrol the device. held: refused until CheckOut, an administrative release or retirement. awaiting-token-update: a profile installed after CheckOut or release has Authenticated but not completed its first TokenUpdate; refused until heldUntil, 15 minutes after that profile's SCEP issuance, which retries do not extend. Null for a retired enrolment."}
	refusal := closedOpenAPIObject([]string{"subjectKind", "subjectId", "enrolmentId", "reason", "lastRefusedAt", "channelHold"}, map[string]any{
		"subjectKind": map[string]any{"enum": []string{"enrolment", "device-channel"}}, "subjectId": id,
		"enrolmentId": map[string]any{"type": []string{"string", "null"}, "format": "uuid"},
		"reason":      map[string]any{"const": "foreign-lineage-held-channel"}, "lastRefusedAt": timestamp, "channelHold": channelHold,
	})
	approval := closedOpenAPIObject([]string{"subjectKind", "subjectId", "enrolmentId", "reason", "lastRefusedAt", "channelHold", "requestId", "expiresAt", "approvalState"}, map[string]any{
		"subjectKind": map[string]any{"const": "enrolment"}, "subjectId": id, "enrolmentId": id, "reason": map[string]any{"const": "approval-required"}, "lastRefusedAt": timestamp, "channelHold": channelHold, "requestId": id, "expiresAt": timestamp, "approvalState": map[string]any{"enum": []string{"pending", "approved"}}})
	schemas["MDMEnrolmentRebindRefusalPage"] = closedOpenAPIObject([]string{"refusals", "nextCursor"}, map[string]any{
		"refusals":   map[string]any{"type": "array", "maxItems": limits.PageItems, "items": map[string]any{"oneOf": []any{refusal, approval}}},
		"nextCursor": map[string]any{"type": []string{"string", "null"}, "maxLength": limits.CursorUTF8Bytes, "pattern": "^[0-9a-f]{64}$"},
	})
	applicationProperties := map[string]any{}
	for key, kind := range mdminventory.InstalledApplicationKinds() {
		applicationProperties[key] = map[string]any{"type": kind}
	}
	application := closedOpenAPIObject([]string{"Identifier"}, applicationProperties)
	application["description"] = "One app, holding only the generated Apple InstalledApplicationListItem response keys the device's target permits, with their generated value types."
	installedApplications := map[string]any{"oneOf": []any{closedOpenAPIObject([]string{"status", "observedAt", "observedCount", "items"}, map[string]any{
		"status":        map[string]any{"enum": []string{"observed", "invalid", "unavailable"}},
		"observedAt":    map[string]any{"type": []string{"string", "null"}, "format": "date-time"},
		"observedCount": map[string]any{"type": "integer", "minimum": 0},
		"items":         map[string]any{"type": "array", "items": application},
	}), map[string]any{"type": "null"}}, "description": "The last acknowledged InstalledApplicationList reply of an iPhone, iPad, Apple TV, Apple Watch or Apple Vision: managed and unmanaged apps for a supervised or device-enrolled device, managed apps only under User Enrollment (Apple's limit). observed lists every app once per identifier (a repeated identifier keeps its first entry, so items can be fewer than observedCount, which is what the device reported); invalid means the last reply could not be stored as a complete list (items empty, observedCount is what the device reported); unavailable means no acknowledged reply. Null for any other platform."}
	nullableTimestamp := map[string]any{"type": []string{"string", "null"}, "format": "date-time"}
	answerProperties := map[string]any{}
	for _, query := range mdminventory.QueryTypes() {
		answerProperties[query] = nullableTimestamp
	}
	inventoryAnswers := closedOpenAPIObject([]string{}, answerProperties)
	inventoryAnswers["description"] = "Last acknowledged answer per supported, profile-authorised inventory query. Mac and Shared iPad UserList need a valid list, including an explicit empty list. Null means no observed answer; queueing or failing a query does not change the time."
	byteCount := map[string]any{"type": "string", "pattern": "^(0|[1-9][0-9]*)$", "description": "Reported bytes as an exact decimal string. Omitted when not reported."}
	sharedIPadUser := closedOpenAPIObject([]string{"userName"}, map[string]any{
		"userName":       map[string]any{"type": "string", "minLength": 1},
		"isLoggedIn":     map[string]any{"type": "boolean"},
		"hasDataToSync":  map[string]any{"type": "boolean"},
		"dataQuotaBytes": byteCount,
		"dataUsedBytes":  byteCount,
	})
	sharedIPadRoster := map[string]any{
		"description": "Optional. Present only for an active Shared iPad with profile-authorised UserList inventory. Both fields are null before a valid device-channel observation. An empty array with an observation time means the device reported no users. Fields describe that observation, not live state.",
		"oneOf": []any{
			closedOpenAPIObject([]string{"observedAt", "users"}, map[string]any{"observedAt": null, "users": null}),
			closedOpenAPIObject([]string{"observedAt", "users"}, map[string]any{"observedAt": observationTimestamp, "users": map[string]any{"type": "array", "items": sharedIPadUser}}),
		},
	}
	certificate := closedOpenAPIObject([]string{"source", "identifier", "state", "commonName", "subject", "issuer", "serialNumber", "notBefore", "notAfter", "isIdentity", "sha256", "declarationIdentifier", "expiry", "observedAt"}, map[string]any{
		"source":                map[string]any{"enum": []string{mdminventory.CertificateSourceList, mdminventory.CertificateSourceDeclarative}},
		"identifier":            map[string]any{"type": "string", "minLength": 1, "maxLength": 1024},
		"state":                 map[string]any{"enum": []string{mdminventory.CertificateParsed, mdminventory.CertificateUnreadable}},
		"commonName":            nullableString,
		"subject":               nullableString,
		"issuer":                nullableString,
		"serialNumber":          map[string]any{"type": []string{"string", "null"}, "pattern": "^-?[0-9A-F]{1,128}$"},
		"notBefore":             nullableTimestamp,
		"notAfter":              nullableTimestamp,
		"isIdentity":            map[string]any{"type": []string{"boolean", "null"}},
		"sha256":                map[string]any{"type": []string{"string", "null"}, "pattern": "^[0-9a-f]{64}$"},
		"declarationIdentifier": nullableString,
		"expiry":                map[string]any{"enum": []string{mdminventory.CertificateExpired, mdminventory.CertificateExpiring, mdminventory.CertificateValid, mdminventory.CertificateUnknown}},
		"observedAt":            timestamp,
	})
	certificate["description"] = "One certificate the device reported. source is certificate-list (the last CertificateList reply; identifier is its list index) or declarative (the security.certificate.list status item; identifier is the item identifier). state unreadable means the DER the device sent could not be parsed: only commonName, isIdentity and sha256 (of the bytes sent) are known and expiry is unknown."
	certificates := closedOpenAPIObject([]string{"status", "expiryWarningSeconds", "evaluatedAt", "truncated", "items"}, map[string]any{
		"truncated":            map[string]any{"type": "boolean", "description": "The list may be incomplete: the last CertificateList reply reported more certificates than are stored"},
		"status":               map[string]any{"enum": []string{"observed", "unavailable"}},
		"expiryWarningSeconds": map[string]any{"type": "integer", "minimum": 1},
		"evaluatedAt":          nullableTimestamp,
		"items":                map[string]any{"type": "array", "items": certificate},
	})
	certificates["description"] = "The device's certificate inventory, soonest expiry first. expiry is expired at or after notAfter, expiring when notAfter is within expiryWarningSeconds of evaluatedAt (the server clock), otherwise valid. observed once either source has reported; unavailable before that or for an enrolment that is not active."
	fileVaultReveal := closedOpenAPIObject([]string{"deviceChannelId"}, map[string]any{
		"deviceChannelId":              map[string]any{"type": "string", "minLength": 1, "maxLength": 255},
		"agentRevealApprovalAvailable": map[string]any{"type": "boolean", "description": "Present and true only for an eligible issuer's browser when single-device agent approval is mounted. Not proof of eligible custody."},
	})
	proof := "a current step-up window or a per-reveal passkey assertion"
	if oidcOnly {
		proof = "a recent confirmation with the identity provider"
	}
	fileVaultReveal["description"] = "Optional. The FileVault recovery key reveal locator: present only while the reveal routes are composed, for a browser session holding device-secrets.reveal, on the one current Mac device enrolment of its channel. Absent for bearer and agent callers. It never depends on escrow state and is not authority: the reveal route rechecks the session, " + proof + ", and custody."
	settingsAction := closedOpenAPIObject([]string{"action", "available", "reason"}, map[string]any{"action": map[string]any{"enum": []string{"device-name", "time-zone", "wallpaper", "data-roaming", "personal-hotspot", "refresh-cellular-plans", "clear-restrictions-password"}}, "available": map[string]any{"type": "boolean"}, "reason": nullableString})
	settingsCommands := map[string]any{"oneOf": []any{closedOpenAPIObject([]string{"actions"}, map[string]any{"actions": map[string]any{"type": "array", "items": settingsAction}}), map[string]any{"type": "null"}}, "description": "Null unless the Settings commands route is composed and the browser user may request Settings for this target. On iPhone and iPad, mdm.remote-operations on a signed-in OIDC session offers the Settings items. Only an Owner or Admin sees the stand-alone commands and Mac device-name. The mutation rechecks authority and availability."}
	enrolledBy := closedOpenAPIObject([]string{"provider", "subjectId", "userName", "signedInAt"}, map[string]any{
		"provider": map[string]any{"type": "string"}, "subjectId": map[string]any{"type": "string"},
		"userName": nullableString, "signedInAt": timestamp,
	})
	enrolledBy["description"] = "Optional. The signed-in custodian of the profile used by this enrolment."
	identity := closedOpenAPIObject([]string{"expiresAt", "state", "issuer"}, map[string]any{
		"issuer": map[string]any{"oneOf": []any{
			closedOpenAPIObject([]string{"kind"}, map[string]any{"kind": map[string]any{"const": "built-in"}}),
			closedOpenAPIObject([]string{"kind", "id", "name"}, map[string]any{
				"kind": map[string]any{"const": "external"}, "id": map[string]any{"type": "string", "format": "uuid"}, "name": map[string]any{"type": "string"},
			}),
		}, "description": "The CA that signed this identity: the built-in one, or an external enrolment identity issuer, which may since have been retired."},
		"acmeReplacementRevision": map[string]any{"type": "string", "pattern": "^[0-9a-f]{64}$", "description": "Opaque revision for an eligible OTA SCEP identity. Send as expectedIdentity when requesting ACME replacement."},
		"expiresAt":               timestamp, "state": map[string]any{"enum": []string{"current", "due", "pending", "failed", "expired", "unavailable"}},
	})
	identity["description"] = "Optional. Expiry and renewal state of the current server-issued management identity, not a device inventory observation."
	managedMigration := closedOpenAPIObject([]string{"movedAt", "releaseOutcome", "releasedAt"}, map[string]any{
		"movedAt": timestamp, "releaseOutcome": map[string]any{"enum": []any{"ready", "incomplete", nil}}, "releasedAt": nullableTimestamp,
	})
	managedMigration["description"] = "Optional. Present when this enrolment arrived by Apple's managed migration. A null releaseOutcome means the device is still held in Setup Assistant, ready means it was released with its setup complete, and incomplete means the hold reached its limit first."
	activationLockAtEnrolment := map[string]any{
		"enum":        []string{"pending", "enabled", "refused", "unknown", "unavailable"},
		"description": "Optional. The outcome of the Activation Lock request that the mdm.ade.activationLock setting made while this iPhone or iPad waited in Setup Assistant. Pending has no answer yet. Enabled and refused are Apple's answers. Unknown means the request was sent or may have been sent and has no confirmed answer. Unavailable means that no request reached Apple before the device was released. It is not the device's current lock state.",
	}
	timeZoneAtEnrolment := closedOpenAPIObject([]string{"timeZone", "state", "reason"}, map[string]any{
		"timeZone": map[string]any{"type": "string"},
		"state":    map[string]any{"enum": []string{"pending", "accepted", "refused", "unknown"}},
		"reason":   map[string]any{"type": []string{"string", "null"}},
	})
	timeZoneAtEnrolment["description"] = "Optional. What became of the mdm.ade.defaultTimeZone setting sent to this iPhone or iPad for its current enrolment. The state follows the device's answer for the time zone itself, not for the command that carried it. Unknown means the device gave no answer for it. Reason explains a refusal. It is not the zone the device uses now."
	intendedDeviceName := map[string]any{"type": "string", "description": "Current resolved ADE name template result, not an observed or acknowledged name. Omitted when no eligible name resolves."}
	removeManagement := closedOpenAPIObject([]string{"status", "reason", "observedAt", "releaseUsable"}, map[string]any{
		"status":        map[string]any{"enum": []string{"not-requested", "queued", "sent", "awaiting-check-out", "checked-out", "released", "unconfirmed"}},
		"reason":        nullableString,
		"observedAt":    nullableTimestamp,
		"releaseUsable": map[string]any{"type": "boolean", "description": "Whether server-side release is a possible fallback. Release still requires separate Owner or Admin authority."},
	})
	removeManagement["description"] = "Optional. Browser Owner/Admin availability and last retained request. Null reason means eligible. A command acknowledgement or a server release does not confirm device CheckOut."
	enrolmentHistory := map[string]any{
		"type": "array", "minItems": 1,
		"description": "Latest retained server-side events for the exact enrolment. Checked-out records an accepted signed ADE CheckOut for that enrolment. Profile replacement records the next Authenticate, not when the old profile was removed. Reinstatement records Authenticate, not a completed enrolment. Omitted when no events are retained.",
		"items": closedOpenAPIObject([]string{"kind", "at"}, map[string]any{
			"kind": map[string]any{"enum": []string{"released", "retired", "reinstated", "profile-replaced", "checked-out"}},
			"at":   timestamp,
		}),
	}
	schemas["MDMEnrolmentDeclarativeChannel"] = enrolmentDeclarativeChannelSchema()
	schemas["MDMFleetEnrolmentDetail"] = closedOpenAPIObject([]string{"enrolment", "inventory", "declarativeStatus", "deviceFacts", "actions", "lostMode", "settingsCommands", "channelHold", "personallyOwned", "installedApplications", "certificates"}, map[string]any{"agentPackages": agentPackageHistorySchema(), "agentPackagesTruncated": agentPackageHistoryTruncatedSchema(), "installedApplications": installedApplications, "certificates": certificates, "enrolment": summary, "inventory": inventory, "inventoryAnswers": inventoryAnswers, "intendedDeviceName": intendedDeviceName, "declarativeStatus": map[string]any{"enum": []string{"observed", "unavailable"}}, "deviceFacts": map[string]any{"$ref": "#/components/schemas/MDMTypedDeviceFacts"}, "actions": map[string]any{"type": "array", "items": action}, "lostMode": lostMode, "settingsCommands": settingsCommands, "channelHold": channelHold, "personallyOwned": map[string]any{"type": "boolean"}, "managementApp": closedOpenAPIObject([]string{"appVersion", "lastSeenAt"}, map[string]any{"appVersion": map[string]any{"type": []string{"string", "null"}}, "lastSeenAt": map[string]any{"type": "string", "format": "date-time"}}), "fileVaultReveal": fileVaultReveal, "enrolledBy": enrolledBy, "identity": identity, "removeManagement": removeManagement,
		"checkInWarning":            map[string]any{"type": "string", "enum": []string{"certificate", "request"}},
		"managedMigration":          managedMigration,
		"activationLockAtEnrolment": activationLockAtEnrolment,
		"timeZoneAtEnrolment":       timeZoneAtEnrolment,
		"sharedIpadRoster":          sharedIPadRoster,
		"declarativeChannel":        map[string]any{"$ref": "#/components/schemas/MDMEnrolmentDeclarativeChannel", "description": "Current declarations, receipts and enablement for the exact active enrolment, independent of agent correlation. A queued receipt is not device application evidence."},
		"statusFacts": map[string]any{
			"type":        "array",
			"description": "Optional raw DDM projection from the current authentication generation of this active organisation-managed iOS device enrolment. Source is the Apple status item; observedAt is server observation time. This is not a full status report or a substitute for typed facts.",
			"items": closedOpenAPIObject([]string{"path", "source", "value", "observedAt"}, map[string]any{
				"path": map[string]any{"type": "string"}, "source": map[string]any{"type": "string"}, "value": map[string]any{}, "observedAt": timestamp,
			}),
		},
		"enrolmentHistory":          enrolmentHistory,
		"enrolmentHistoryTruncated": map[string]any{"const": true, "description": "Present if more retained events exist than can be shown."},
	})
	schemas["MDMFleetEnrolmentEligibility"] = closedOpenAPIObject([]string{"enrolment", "actions", "lostMode"}, map[string]any{
		"enrolment":             summary,
		"actions":               map[string]any{"type": "array", "items": action},
		"lostMode":              lostMode,
		"verifiedAgentDeviceId": map[string]any{"type": "string", "format": "uuid", "description": "Present only for an active Mac with a unique verified link to an active agent record that the browser session can read independently."},
	})
	operation := func(summary, description, schema string) map[string]any {
		responses := map[string]any{"200": map[string]any{"description": "Authorized enrolment read", "headers": map[string]any{"Cache-Control": map[string]any{"schema": map[string]any{"const": "no-store"}}}, "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"$ref": "#/components/schemas/" + schema}}}}}
		for code, description := range map[string]string{"400": "Invalid request", "401": "Unauthorized", "403": "Forbidden", "404": "Enrolment not found", "503": "Unavailable or response budget exceeded"} {
			responses[code] = map[string]any{"description": description}
		}
		value := map[string]any{"summary": summary, "description": description, "security": []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}}, "parameters": []map[string]any{{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": map[string]any{"type": "string"}}, {"name": "Sec-Fetch-Site", "in": "header", "required": true, "schema": map[string]any{"const": "same-origin"}}, {"name": "Sec-Fetch-Mode", "in": "header", "required": true, "schema": map[string]any{"const": "cors"}}}, "responses": responses}
		addOpenAPIErrorSchemas(value, map[string]string{"400": "invalid-request", "401": "unauthorized", "403": "forbidden", "404": "not-found", "503": "unavailable"})
		return value
	}
	list := operation("List MDM-only device enrolments by state", "FleetRead is reauthorized in the page transaction. Device-channel enrolments without a verified agent link, filtered by the optional state parameter; an absent state lists active enrolments only. State is a closed set and equals the state each listed enrolment reports: active, disabled (not enabled and not checked out), checked-out, retired, or all of them. A retired enrolment is listed only under retired and all, even when it is also checked out. Ascending UUID keyset; single nonempty cursor is the last returned canonical enrolment UUID, and state and search are repeated on each page request. Search is literal, case-insensitive and applies before pagination to the displayed name, ID, OS version and visible serial number, and for browser sessions to the existing inventory search terms. Reject unknown/duplicate parameters, a state outside the closed set and strict GET violations. SQL reads pageItems+1; the full serialized wrapper is responseBytes bounded with adaptive cutting. Refuse a row that cannot fit. No cross-page snapshot under concurrent updates. Internal channels and credentials are excluded, and User Enrollment serials are not searched.", "MDMFleetEnrolmentPage")
	list["parameters"] = append(list["parameters"].([]map[string]any),
		map[string]any{"name": "cursor", "in": "query", "required": false, "schema": map[string]any{"type": "string", "format": "uuid", "maxLength": limits.CursorUTF8Bytes}},
		map[string]any{"name": "state", "in": "query", "required": false, "schema": map[string]any{"type": "string", "enum": []string{"active", "disabled", "checked-out", "retired", "all"}, "default": "active"}},
		map[string]any{"name": "search", "in": "query", "required": false, "schema": map[string]any{"type": "string", "maxLength": limits.CursorUTF8Bytes}})
	paths["/api/v1/mdm/enrolments"] = map[string]any{"get": list}
	refusals := operation("Read refused MDM re-enrolments", "FleetRead is reauthorized in a read-only repeatable-read snapshot. Each page scans at most pageItems device channels and current approval requests, including correlated devices. It reports the latest retained hold refusal per channel and each pending or approved return separately. A page may be empty with a nextCursor; continue until null. The opaque SHA-256 scan cursor is never a channel name or an enrolment UUID. Audit subjectKind/subjectId retain the actual subject. enrolmentId is the current real device enrolment, or null before its first TokenUpdate; never use subjectId as a release target. channelHold is current, not the state at refusal, and null for retirement. lastRefusedAt is the latest retained audit time, not every retry: refusal audits are deduplicated per certificate/subject/hour. A released hold does not un-revoke a refused certificate; install a freshly issued profile. The complete response envelope is responseBytes bounded with adaptive cutting; an unfit row is unavailable. Strict browser GET rules apply; only an optional singleton cursor is accepted. No raw channel names, certificate digests or identity material are exposed.", "MDMEnrolmentRebindRefusalPage")
	refusals["parameters"] = append(refusals["parameters"].([]map[string]any), map[string]any{"name": "cursor", "in": "query", "required": false, "schema": map[string]any{"type": "string", "maxLength": limits.CursorUTF8Bytes, "pattern": "^[0-9a-f]{64}$"}})
	paths["/api/v1/mdm/enrolment-rebind-refusals"] = map[string]any{"get": refusals}
	detail := operation("Read an exact MDM device enrolment", "Exact enrolment UUID, never serial matching or agent ownership. FleetRead and strict browser GET rules match the list. Disabled/retired enrolments remain readable with actions disabled. Inventory requires exact current acknowledged queue/result ownership. UUID survives Authenticate, and retained typed DDM facts lack a provable generation witness, so declarativeStatus is unavailable with the unreported typed shape. Availability includes canonical generated schema, issued rights, fresh session and composed runtime. Mutations reauthorize their own guards. Generic iOS remote actions are unavailable; supervised Lost Mode actions are listed under lostMode and use their own routes. Pass view=eligibility to read the enrolment, actions, Lost Mode and any unique verified agent link without inventory, certificates, command history or declarative evidence.", "MDMFleetEnrolmentDetail")
	detail["parameters"] = append(detail["parameters"].([]map[string]any),
		map[string]any{"name": "enrolmentId", "in": "path", "required": true, "schema": id},
		map[string]any{"name": "view", "in": "query", "required": false, "schema": map[string]any{"type": "string", "enum": []string{"eligibility"}}, "description": "Select the lighter eligibility and identity projection without inventory, certificates, command history or declarative evidence."},
		map[string]any{"name": "Prefer", "in": "header", "required": false, "schema": map[string]any{"const": returnToServiceChoicesPreference}, "description": "Request the Return to Service readback on the existing action. ADE and profile re-enrolment are qualified independently. The action gives eligible stored Wi-Fi choices for each available mode, or a bounded refusal if neither is available. This GET does not queue a command, issue a profile or refresh evidence."})
	detailContent := detail["responses"].(map[string]any)["200"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)
	detailContent["schema"] = map[string]any{"oneOf": []any{
		map[string]any{"$ref": "#/components/schemas/MDMFleetEnrolmentDetail"},
		map[string]any{"$ref": "#/components/schemas/MDMFleetEnrolmentEligibility"},
	}}
	paths["/api/v1/mdm/enrolments/{enrolmentId}"] = map[string]any{"get": detail}

	failure := closedOpenAPIObject([]string{"domain", "code", "reason"}, map[string]any{
		"domain": map[string]any{"type": []string{"string", "null"}, "pattern": `^([A-Za-z][A-Za-z0-9.]{0,63}ErrorDomain|` + command.OtherErrorDomain + `)$`, "description": "The error domain the device named, or other when a hosted install named one that is not a known Apple domain."},
		"code":   map[string]any{"type": []string{"string", "null"}, "pattern": `^-?[0-9]+$`}, "reason": map[string]any{"type": "string"},
	})
	command := closedOpenAPIObject([]string{"commandUuid", "requestType", "queuedAt", "state", "failure"}, map[string]any{
		"commandUuid": map[string]any{"type": "string"}, "requestType": map[string]any{"type": "string"}, "queuedAt": timestamp,
		"state":   map[string]any{"enum": []string{"queued", "sent", "acknowledged", "failed", "deferred", "parked", "expired", "cancelled", "requester-ended"}},
		"failure": map[string]any{"oneOf": []any{failure, null}},
	})
	schemas["MDMCommandHistoryPage"] = closedOpenAPIObject([]string{"commands", "nextCursor"}, map[string]any{
		"commands":   map[string]any{"type": "array", "maxItems": limits.PageItems, "items": command},
		"nextCursor": map[string]any{"type": []string{"string", "null"}, "format": "uuid", "maxLength": limits.CursorUTF8Bytes},
	})
	history := operation("Read MDM command history for an exact device enrolment", "FleetRead is reauthorized in a read-only transaction. Newest queue time first. A single cursor continues the list; alternatively commandUuid finds the exact row identified by an action receipt. Sent means the server offered the command, not that the device ran it. Acknowledged is the device response, not proof of the effect. A Settings command is failed when the device acknowledged it but refused a setting inside it, and the reason names that setting. Failure carries the device's error domain and numeric code when it reported them. Failure reasons are safe server wording, never raw device text or command bodies.", "MDMCommandHistoryPage")
	history["parameters"] = append(history["parameters"].([]map[string]any),
		map[string]any{"name": "enrolmentId", "in": "path", "required": true, "schema": id},
		map[string]any{"name": "cursor", "in": "query", "required": false, "schema": id},
		map[string]any{"name": "commandUuid", "in": "query", "required": false, "schema": id})
	paths["/api/v1/mdm/enrolments/{enrolmentId}/commands"] = map[string]any{"get": history}
}

func enrolmentStatusFactsSchema(timestamp map[string]any) map[string]any {
	fact := func(source string, path, value map[string]any) map[string]any {
		if path == nil {
			path = map[string]any{"const": source}
		}
		return closedOpenAPIObject([]string{"path", "source", "observedAt", "value"}, map[string]any{
			"path": path, "source": map[string]any{"const": source}, "observedAt": timestamp, "value": value,
		})
	}
	status := map[string]any{"enum": []string{"observed", "invalid", "unknown"}}
	count := map[string]any{"type": "string", "pattern": "^[0-9]+$"}
	variants := []map[string]any{
		fact(declarative.BetaEnrollmentStatus, nil, map[string]any{}),
		fact("management.client-capabilities", nil, map[string]any{}),
		fact("enhanced-logging.noninteractive-eligibility", nil, map[string]any{"type": "boolean", "description": "Reported eligibility for non-interactive log collection on supervised tvOS 27.2 or later, not collection status."}),
		fact("mdm.app", map[string]any{"type": "string", "description": "mdm.app followed by the bracketed bundle identifier."}, closedOpenAPIObject([]string{"identifier"}, map[string]any{
			"identifier":          map[string]any{"type": "string", "minLength": 1},
			"name":                map[string]any{"type": "string"},
			"version":             map[string]any{"type": "string"},
			"short-version":       map[string]any{"type": "string"},
			"external-version-id": map[string]any{"type": "string"},
			"state":               map[string]any{"type": "string", "enum": deviceread.EnrolmentAppStates()},
		})),
		fact("content-cache.info", nil, map[string]any{}),
		fact("content-cache.status", nil, map[string]any{}),
		fact(declarative.MigrationStatePath, nil, closedOpenAPIObject([]string{"status"}, map[string]any{
			"status": status, "state": map[string]any{"enum": []string{"waiting", "migrating", "completed", "failed", "cancelled", "unknown"}},
		})),
		fact(declarative.MigrationReportPath, nil, closedOpenAPIObject([]string{"status"}, map[string]any{
			"status": status, "completedDataSize": count, "totalDataSize": count, "completedFileCount": count, "totalFileCount": count,
			"startTime": timestamp, "completionTime": timestamp, "errorCount": map[string]any{"type": "integer", "minimum": 0},
		})),
	}
	for _, source := range []string{"content-cache.parents", "content-cache.peers", "screensharing.connection.group.unresolved-connection"} {
		variants = append(variants, fact(source, map[string]any{"type": "string", "description": "Source with a bracketed member identifier."}, map[string]any{}))
	}
	return map[string]any{"type": "array", "items": map[string]any{"oneOf": variants},
		"description": "Selected current-generation device reports for active organisation-managed enrolments only. Mac Inventory includes eligible Content Caching, unresolved Screen Sharing connections and closed Migration Assistant summaries. Mac, Apple TV, Apple Watch and Apple Vision can report capabilities here. Eligible Apple TV, Apple Watch and Apple Vision enrolments also show MDM-installed apps. iOS Inventory uses the separate top-level statusFacts. observedAt is server receipt time; absence does not imply a negative result."}
}

func enrolmentDeclarativeChannelSchema() map[string]any {
	text := map[string]any{"type": "string"}
	nullableText := map[string]any{"type": []string{"string", "null"}}
	boolean := map[string]any{"type": "boolean"}
	nullableBool := map[string]any{"type": []string{"boolean", "null"}}
	uuid := map[string]any{"type": "string", "format": "uuid"}
	timestamp := map[string]any{"type": "string", "format": "date-time"}
	nullableTime := map[string]any{"type": []string{"string", "null"}, "format": "date-time"}
	array := func(items map[string]any) map[string]any { return map[string]any{"type": "array", "items": items} }
	return closedOpenAPIObject([]string{"enrolmentId", "channel", "enabled", "enabledAt", "enabledBy", "enabledByDisplayName", "supervisionKnown", "supervised", "preSyncRefusal", "capabilities", "manifestWithheld", "manifestRecomputeFailedAt", "assignedCount", "lastReportAt", "lastFullReportAt", "drift", "declarations", "receipts", "statusFacts", "inventoryFacts", "deviceFacts", "agentPackages"}, map[string]any{
		"enrolmentId": uuid, "channel": map[string]any{"const": "device"},
		"enabled": boolean, "enabledAt": nullableTime, "enabledBy": nullableText, "enabledByDisplayName": nullableText,
		"supervisionKnown": boolean, "supervised": nullableBool,
		"preSyncRefusal":   closedOpenAPIObject([]string{"refused", "reason"}, map[string]any{"refused": boolean, "reason": nullableText}),
		"capabilities":     map[string]any{"enum": []string{"advertised", "not-reported", "unreadable"}},
		"manifestWithheld": boolean, "manifestRecomputeFailedAt": nullableTime,
		"maintenanceRetries":     maintenanceRetriesSchema(),
		"manifestEvaluationKind": map[string]any{"enum": []string{"stale-answer", "evaluation-failed"}},
		"assignedCount":          map[string]any{"type": "integer", "minimum": 0},
		"lastReportAt":           nullableTime, "lastFullReportAt": nullableTime,
		"statusEntriesDropped": map[string]any{"type": "integer", "minimum": 1},
		"drift":                map[string]any{"enum": []string{"converged", "drifting", "unreported"}},
		"declarations": array(closedOpenAPIObject([]string{"identifier", "class", "state", "active", "valid", "reasonCodes"}, map[string]any{
			"identifier": text, "class": text, "state": text, "active": nullableBool, "valid": nullableText, "reasonCodes": array(text),
		})),
		"receipts": array(closedOpenAPIObject([]string{"commandUuid", "queueId", "requestedAt", "queueStage", "resultStage", "receivedAt", "failureStage"}, map[string]any{
			"commandUuid": uuid, "queueId": uuid, "requestedAt": timestamp, "queueStage": text, "resultStage": nullableText, "receivedAt": nullableTime, "failureStage": nullableText,
		})),
		"statusFacts":    enrolmentStatusFactsSchema(timestamp),
		"inventoryFacts": map[string]any{"type": "array", "maxItems": 0},
		"deviceFacts":    map[string]any{"$ref": "#/components/schemas/MDMTypedDeviceFacts"},
		"agentPackages":  map[string]any{"type": "array", "maxItems": 0},
	})
}

func maintenanceRetriesSchema() map[string]any {
	return map[string]any{"type": "array", "minItems": 1, "uniqueItems": true,
		"description": "Scheduled work that failed for this enrolment and will retry on this server. Only the maintenance lease holder reports pending retries. Omitted when none are known locally.",
		"items":       map[string]any{"type": "string", "enum": []string{"status-subscriptions", "app-configuration", "enterprise-verification", "push-rewake"}}}
}
