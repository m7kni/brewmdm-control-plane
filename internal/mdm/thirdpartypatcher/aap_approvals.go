package thirdpartypatcher

import (
	"fmt"

	"github.com/google/uuid"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/thirdpartypatcher/aaprelease"
)

// appAutoPatchApprovals tells the reviewer, in plain words, what
// appAutoPatchApprovalPayloads grants. Change the two together.
var appAutoPatchApprovals = []string{
	"Its root helper and login item run in the background, only when signed by App Auto-Patch's publisher (" + aaprelease.Pinned().PublisherTeam + "). The user is not asked and cannot turn them off.",
	"Its root helper, signed by the same publisher, can change other apps (App Management). It gets no Full Disk Access.",
	"It can show notifications. The user is not asked.",
}

// appAutoPatchApprovalPayloads are the approvals a person would otherwise have
// to give at the Mac. They share the preferences profile, so they reach the Mac
// before the app does and leave with the preferences once it is gone. Each
// follows the upstream sample, without the parts this rollout does not use:
//   - https://appautopatch.app/admin/approve-helper/ (label rules, because the
//     others do not match the helper or name it badly in System Settings). Unlike the
//     sample, each rule also requires the publisher's team: any app can register a
//     daemon under another's label, and the label alone would approve it.
//   - https://appautopatch.app/admin/app-management/ (only the helper replaces apps)
//   - https://appautopatch.app/admin/notifications/ (one identity for banners and
//     one for alerts that stay)
func appAutoPatchApprovalPayloads(profileIdentifier string) []any {
	pin := aaprelease.Pinned()
	helper := pin.BundleIdentifier + ".roothelper"
	payload := func(name, payloadType, displayName string, content map[string]any) map[string]any {
		identifier := profileIdentifier + "." + name
		content["PayloadType"] = payloadType
		content["PayloadVersion"] = 1
		content["PayloadIdentifier"] = identifier
		content["PayloadUUID"] = uuid.NewSHA1(uuid.NameSpaceOID, []byte("brewmdm.third-party-patcher.approval.v1\x00"+identifier)).String()
		content["PayloadDisplayName"] = displayName
		return content
	}
	label := func(value string) map[string]any {
		return map[string]any{"RuleType": "Label", "RuleValue": value, "TeamIdentifier": pin.PublisherTeam}
	}
	notices := func(bundle string, alertType int, badges bool) map[string]any {
		return map[string]any{
			"BundleIdentifier": bundle, "NotificationsEnabled": true, "AlertType": alertType, "BadgesEnabled": badges,
			"SoundsEnabled": true, "CriticalAlertEnabled": false, "ShowInLockScreen": true, "ShowInNotificationCenter": true,
		}
	}
	return []any{
		payload("background-items", "com.apple.servicemanagement", "App Auto-Patch background items", map[string]any{
			"Rules": []any{label(helper), label(pin.BundleIdentifier + ".login")},
		}),
		payload("app-management", "com.apple.TCC.configuration-profile-policy", "App Auto-Patch App Management", map[string]any{
			"Services": map[string]any{"SystemPolicyAppBundles": []any{map[string]any{
				"Identifier": helper, "IdentifierType": "bundleID", "Allowed": true,
				"CodeRequirement": fmt.Sprintf(`identifier "%s" and anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] /* exists */ and `+
					`certificate leaf[field.1.2.840.113635.100.6.1.13] /* exists */ and certificate leaf[subject.OU] = "%s"`, helper, pin.PublisherTeam),
			}}},
		}),
		payload("notifications", "com.apple.notificationsettings", "App Auto-Patch notifications", map[string]any{
			"NotificationSettings": []any{notices(pin.BundleIdentifier, 1, true), notices(pin.BundleIdentifier+"-persistent", 2, false)},
		}),
	}
}
