package emailtmpl

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNotificationAndReportTemplatesMatchGoldens(t *testing.T) {
	t.Parallel()
	eventTemplates := []string{
		"operation-failed",
		"endpoint-enrolled",
		"endpoint-retired",
		"endpoint-authentication-anomaly",
		"endpoint-stopped-reporting",
		"operation-dead-lettered",
		"advisory-provider-failed",
		"advisory-provider-stale",
		"vulnerability-critical-found",
		"vulnerability-remediation-overdue",
		"vulnerability-risk-expired",
		"mdm-push-token-dead",
		"mdm-enrolment-inactive",
		"mdm-push-routing-failure",
		"mdm-credential-expiring",
		"mdm-activation-lock-bypass-code-missed",
		"mdm-filevault-rotation-alarm",
		"mdm-filevault-rotation-failed",
		"mdm-bootstrap-token-missing",
		"posture-device-non-compliant",
		"operation-completed",
		"endpoint-unenrolled",
		"inventory-changed",
		"group-member-joined",
		"group-member-left",
		"mdm-command-completed",
		"mdm-command-failed",
		"mdm-migration-wave-devices-failed",
		"mdm-migration-wave-finished",
	}
	for _, name := range eventTemplates {
		name := name
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			data := NotificationEventData{
				Common:      Common{Preheader: name + " preheader", Eyebrow: "Notification", Title: name + " title", PublicOrigin: "https://control.example.test"},
				StatusLabel: name + " status",
				Summary:     name + " summary",
				Facts:       []Fact{{Label: "Object", Value: name + "-object"}, {Label: "Occurred", Value: "30 Aug 2026, 12:00 UTC"}},
				Link:        "https://control.example.test/" + name,
				LinkLabel:   "Review " + name,
				SafetyNote:  "No state was changed by this notification.",
			}
			assertTemplateGolden(t, name, data, data.Link)
		})
	}
	t.Run("scheduled-report", func(t *testing.T) {
		t.Parallel()
		data := ScheduledReportData{
			Common:     Common{Preheader: "Report ready", Eyebrow: "Scheduled report", Title: "Scheduled report ready", PublicOrigin: "https://control.example.test"},
			Documents:  `[{"kind":"fleet-summary","rows":2}]`,
			Link:       "https://control.example.test/reports",
			LinkLabel:  "Open reports",
			SafetyNote: "No state was changed by this report.",
		}
		assertTemplateGolden(t, "scheduled-report", data, data.Link)
	})
}

func assertTemplateGolden(t *testing.T, name string, data any, link string) {
	t.Helper()
	htmlBody, textBody, err := Render(name, data)
	if err != nil {
		t.Fatalf("Render(%q): %v", name, err)
	}
	if !strings.Contains(htmlBody, `href="`+link+`"`) {
		t.Fatalf("Render(%q) HTML has no deep link %q", name, link)
	}
	for _, forbidden := range []string{"<img", "<script", "@font-face", "url(", `src="http`, `background="http`} {
		if strings.Contains(strings.ToLower(htmlBody), forbidden) {
			t.Fatalf("Render(%q) contains remote or executable asset marker %q", name, forbidden)
		}
	}
	// #nosec G304 -- name comes only from the closed template-name list in this test.
	want, err := os.ReadFile(filepath.Join("testdata", "golden", name+".gotxt"))
	if err != nil {
		t.Fatalf("read golden: %v", err)
	}
	if textBody != string(want) {
		t.Fatalf("Render(%q) text mismatch\n--- got ---\n%s\n--- want ---\n%s", name, textBody, want)
	}
}
