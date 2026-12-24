package notification

import (
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/email/emailtmpl"
)

// The missed-window alarm reaches subscribers through the existing audit
// bridge and catalogue, with the same name on both sides.
func TestActivationLockMissedAlarmIsBridgedAndCatalogued(t *testing.T) {
	event, ok := notificationEventForAudit("mdm.activation-lock.bypass-code-missed", "")
	if !ok || event != MDMActivationLockBypassMissed || !KnownEvent(event) {
		t.Fatalf("bridge=%q ok=%v known=%v", event, ok, KnownEvent(event))
	}
	presentation, ok := notificationEmailPresentations[MDMActivationLockBypassMissed]
	if !ok {
		t.Fatal("missed alarm has no email presentation")
	}
	// The presentation must name a template the renderer actually serves, or
	// the alarm is accepted by the bridge and then never delivered.
	data := emailtmpl.NotificationEventData{
		Common:      emailtmpl.Common{Preheader: presentation.Summary, Eyebrow: "Notification", Title: presentation.Title, PublicOrigin: "https://control.example.test"},
		StatusLabel: presentation.StatusLabel, Summary: presentation.Summary,
		Facts: []emailtmpl.Fact{{Label: "MDM enrolment", Value: "55555555-5555-4555-8555-555555555555"}},
		Link:  "https://control.example.test/notifications", LinkLabel: presentation.LinkLabel, SafetyNote: "No state was changed by this notification.",
	}
	if htmlBody, textBody, err := emailtmpl.Render(presentation.Template, data); err != nil || htmlBody == "" || textBody == "" {
		t.Fatalf("missed alarm template %q does not render: %v", presentation.Template, err)
	}
	for _, other := range []string{"mdm.activation-lock.bypass-code-revealed", "mdm.activation-lock.bypass-code-escrowed", "mdm.activation-lock.policy-requested"} {
		if _, ok := notificationEventForAudit(other, ""); ok {
			t.Fatalf("%s unexpectedly notifies", other)
		}
	}
}
