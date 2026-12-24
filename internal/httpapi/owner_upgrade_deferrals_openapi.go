package httpapi

import (
	"maps"
	"slices"

	protocol "github.com/m7kni/brewmdm-protocol/go/upgradesafety"
)

func addOwnerUpgradeDeferralsOpenAPI(document map[string]any) {
	text := map[string]any{"type": "string"}
	id := map[string]any{"type": "string", "format": "uuid"}
	item := closedOpenAPIObject([]string{"deferralId", "deviceId", "deviceName", "packageKind", "packageIdentity", "targetVersion", "state", "deadlineAt", "deadlineDisposition", "deferralCount", "blockingProcessEvidence", "offerLeaseElapsed", "acceptedAt"}, map[string]any{
		"deferralId": id, "deviceId": id, "deviceName": text, "packageIdentity": text, "targetVersion": text,
		"packageKind": map[string]any{"type": "string", "enum": []string{"formula", "cask"}},
		"state":       map[string]any{"type": "string", "enum": slices.Sorted(maps.Keys(protocol.TransitionsV1))},
		"deadlineAt":  map[string]any{"type": []string{"string", "null"}, "format": "date-time"},
		"deadlineDisposition": map[string]any{"type": "string", "enum": []protocol.DeadlineDispositionV1{
			protocol.DeadlineDispositionV1NotReached, protocol.DeadlineDispositionV1BlockedDetectionUnavailable, protocol.DeadlineDispositionV1Forced,
		}},
		"deferralCount": map[string]any{"type": "integer", "minimum": 0, "maximum": protocol.MaximumDeferralCount},
		"blockingProcessEvidence": map[string]any{
			"type": "string", "enum": []string{"present", "detection-unavailable", "not-known"},
			"description": "What the accepted state establishes about blocking apps. Not known does not mean no blocking apps.",
		},
		"offerLeaseElapsed": map[string]any{
			"type":        []string{"boolean", "null"},
			"description": "Whether the bound ordinary offer lease had elapsed at asOf, independently of the reported upgrade deadline. Null if the attempt is not retained. Not an operation state or outcome.",
		},
		"acceptedAt": map[string]any{"type": "string", "format": "date-time"},
	})
	page := closedOpenAPIObject([]string{"items", "truncated", "asOf"}, map[string]any{
		"items": map[string]any{"type": "array", "items": item}, "truncated": map[string]any{"type": "boolean"},
		"asOf": map[string]any{"type": "string", "format": "date-time", "description": "Server time of the read, not the time a device observed or entered a deferral."},
	})
	operation := waveSixBrowserOperation("List the newest accepted upgrade-safety reports on active devices, one per reported offer. Requires policy.activate. A report describes the last accepted state, not current upgrade activity or outcome.", nil, page, "200")
	operation["security"] = []map[string]any{{"OwnerSessionCookie": []string{}, "OwnerCSRFCookie": []string{}}}
	operation["parameters"] = browserSessionHeaders(false)
	delete(operation["responses"].(map[string]any), "409")
	document["paths"].(map[string]any)[ownerUpgradeDeferralsPath] = map[string]any{"get": operation}
}
