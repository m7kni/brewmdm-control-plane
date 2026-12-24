package report

import (
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/email"
	"github.com/m7kni/brewmdm-control-plane/internal/email/emailtmpl"
)

func TestDigestMessageUsesScheduledReportTemplate(t *testing.T) {
	t.Parallel()
	message, err := digestMessage(
		email.Address{Address: "sender@example.test"},
		"https://control.example.test",
		"recipient@example.test",
		"Compliance posture: 2 of 2 Macs compliant; 0 non-compliant, 0 unknown.",
		"123e4567-e89b-42d3-a456-426614174000",
		emailtmpl.Contact{},
	)
	if err != nil {
		t.Fatalf("digestMessage: %v", err)
	}
	for _, body := range []string{message.HTML, message.Text} {
		if !strings.Contains(body, "Scheduled report") || !strings.Contains(body, "Open reports") {
			t.Fatalf("scheduled-report body does not carry report presentation: %q", body)
		}
		if strings.Contains(body, "security alert") || strings.Contains(body, "Security alert") {
			t.Fatalf("scheduled-report body still carries security-alert presentation: %q", body)
		}
	}
}
