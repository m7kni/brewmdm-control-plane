package notification

import (
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/email/emailtmpl"
)

func TestNotificationEmailCatalogueCoversEveryEventWithDistinctTemplateAndSubject(t *testing.T) {
	t.Parallel()
	seenTemplates := make(map[string]EventType, len(cataloguedEvents))
	seenSubjects := make(map[string]EventType, len(cataloguedEvents))
	for eventType := range cataloguedEvents {
		presentation, ok := notificationEmailPresentations[eventType]
		if !ok {
			t.Errorf("event %q has no email presentation", eventType)
			continue
		}
		if presentation.Template == "security-alert" || presentation.Template == "" {
			t.Errorf("event %q template = %q", eventType, presentation.Template)
		}
		if previous, exists := seenTemplates[presentation.Template]; exists {
			t.Errorf("events %q and %q share template %q", previous, eventType, presentation.Template)
		}
		seenTemplates[presentation.Template] = eventType
		if presentation.Subject == "" {
			t.Errorf("event %q has no subject", eventType)
		}
		if previous, exists := seenSubjects[presentation.Subject]; exists {
			t.Errorf("events %q and %q share subject %q", previous, eventType, presentation.Subject)
		}
		seenSubjects[presentation.Subject] = eventType
		if presentation.LinkLabel == "" {
			t.Errorf("event %q has no deep-link label", eventType)
		}
	}
	if len(notificationEmailPresentations) != len(cataloguedEvents) {
		t.Fatalf("email presentation count = %d, catalogue count = %d", len(notificationEmailPresentations), len(cataloguedEvents))
	}
}

// Every catalogued event names a template; the renderer must actually serve
// each one, or the alarm is accepted and then never delivered. The loop
// enumerates the catalogue, so a future event that names an unserved template
// fails here.
func TestEveryCataloguedEmailTemplateRendersThroughEmailtmpl(t *testing.T) {
	t.Parallel()
	for eventType := range cataloguedEvents {
		presentation, ok := notificationEmailPresentations[eventType]
		if !ok {
			t.Errorf("event %q has no email presentation", eventType)
			continue
		}
		data := emailtmpl.NotificationEventData{
			Common:      emailtmpl.Common{Preheader: presentation.Summary, Eyebrow: "Notification", Title: presentation.Title, PublicOrigin: "https://control.example.test"},
			StatusLabel: presentation.StatusLabel, Summary: presentation.Summary,
			Facts: []emailtmpl.Fact{{Label: "Event record", Value: "55555555-5555-4555-8555-555555555555"}},
			Link:  "https://control.example.test/notifications", LinkLabel: presentation.LinkLabel, SafetyNote: "No state was changed by this notification.",
		}
		htmlBody, textBody, err := emailtmpl.Render(presentation.Template, data)
		if err != nil || htmlBody == "" || textBody == "" {
			t.Errorf("event %q template %q does not render through emailtmpl: %v", eventType, presentation.Template, err)
		}
	}
}
