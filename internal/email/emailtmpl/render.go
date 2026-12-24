// Package emailtmpl renders the transactional email bodies. It is the only
// place message HTML is produced; senders supply data and never concatenate
// markup. html/template escapes every field, so callers must not pre-escape.
package emailtmpl

import (
	"bytes"
	"embed"
	"errors"
	htmltemplate "html/template"
	"strconv"
	"strings"
	texttemplate "text/template"
	"time"
)

//go:embed layout.gohtml *.gohtml text/*.gotxt
var files embed.FS

// ErrUnavailable keeps the failure mode identical to the email boundary:
// callers never surface template internals.
var ErrUnavailable = errors.New("email template is unavailable")

// Fact is one row of the shared two-column table.
type Fact struct{ Label, Value string }

// Common carries the fields the shell reads. Every template's data type
// embeds it.
type Common struct {
	Preheader       string
	Eyebrow         string // "Operator notice" on operator mail, empty otherwise
	Title           string
	PublicOrigin    string
	ExpiresAbsolute string
	ExpiresRelative string
	// Contact is set on mail addressed to a person; the zero value adds
	// nothing.
	Contact Contact
}

// Contact is the organisation name and employee support contact an Owner set
// in Settings. The shell shows the fields that are set below the message. It
// never changes who a message is from or where a reply goes.
type Contact struct {
	OrganisationName string
	HelpDeskName     string
	SupportEmail     string
	SupportPhone     string
	SupportLink      string
}

// Identity says which organisation manages the recipient's devices, empty when
// no name is set.
func (contact Contact) Identity() string {
	if contact.OrganisationName == "" {
		return ""
	}
	return contact.OrganisationName + " uses BrewMDM to manage its devices."
}

// Help introduces the support contact, empty when no part of it is set.
func (contact Contact) Help() string {
	switch {
	case contact.HelpDeskName != "":
		return "Need help? Contact " + contact.HelpDeskName + "."
	case contact.SupportEmail != "" || contact.SupportPhone != "" || contact.SupportLink != "":
		return "Need help? Contact your help desk."
	default:
		return ""
	}
}

// Shown reports whether the contact has anything to show.
func (contact Contact) Shown() bool { return contact.Identity() != "" || contact.Help() != "" }

// SignInData carries the one-time sign-in action.
type SignInData struct {
	Common
	Link string
}

// InvitationData carries the one-time invitation presentation.
type InvitationData struct {
	Common
	Role string
	Code string
}

// AuthenticatorResetData carries the one-time recovery action.
type AuthenticatorResetData struct {
	Common
	Link string
}

// SecurityAlertData carries a factual account or control-plane notice.
type SecurityAlertData struct {
	Common
	Summary    string
	Facts      []Fact
	SafetyNote string
}

// QuotaWarningData carries an operator-facing quota notice.
type QuotaWarningData struct {
	Common
	StatusLabel string
	Summary     string
	Facts       []Fact
	SafetyNote  string
}

// DeliveryFailureData carries an operator-facing held-delivery notice.
type DeliveryFailureData struct {
	Common
	StatusLabel string
	Summary     string
	Facts       []Fact
	SafetyNote  string
}

// NotificationEventData carries one closed-catalogue notification. The
// catalogue selects the template; callers cannot supply template markup.
type NotificationEventData struct {
	Common
	StatusLabel string
	Summary     string
	Facts       []Fact
	Link        string
	LinkLabel   string
	SafetyNote  string
}

// ScheduledReportData presents generated report documents as a report, not
// as an account or security alert.
type ScheduledReportData struct {
	Common
	Documents  string
	Link       string
	LinkLabel  string
	SafetyNote string
}

// SetExpiry fills both expiry fields from one instant. Values are literal and
// unrounded, matching the rest of the product surface.
func (common *Common) SetExpiry(expiresAt, now time.Time) {
	common.ExpiresAbsolute = FormatAbsolute(expiresAt)
	common.ExpiresRelative = FormatRelative(expiresAt, now)
}

// FormatAbsolute renders "8 Aug 2026, 09:41 UTC".
func FormatAbsolute(value time.Time) string {
	return value.UTC().Format("2 Jan 2006, 15:04") + " UTC"
}

// FormatRelative renders "in 15 minutes" / "in 3 days". An instant already
// past renders "expired", which no correctly sequenced send should reach.
func FormatRelative(expiresAt, now time.Time) string {
	remaining := expiresAt.UTC().Sub(now.UTC())
	switch {
	case remaining <= 0:
		return "expired"
	case remaining < time.Minute:
		return "in under a minute"
	case remaining < time.Hour:
		return plural(int(remaining.Minutes()), "minute")
	case remaining < 48*time.Hour:
		return plural(int(remaining.Hours()), "hour")
	default:
		return plural(int(remaining.Hours()/24), "day")
	}
}

func plural(count int, unit string) string {
	if count == 1 {
		return "in 1 " + unit
	}
	return "in " + strconv.Itoa(count) + " " + unit + "s"
}

// Render returns the HTML and plain-text bodies for one template name, e.g.
// "sign-in". Both renderings are mandatory: email.validateMessage rejects a
// message with an empty HTML or Text field.
func Render(name string, data any) (string, string, error) {
	if !knownTemplate(name) || data == nil {
		return "", "", ErrUnavailable
	}
	htmlTemplate, err := htmltemplate.ParseFS(files, "layout.gohtml", "notification-event.gohtml", name+".gohtml")
	if err != nil {
		return "", "", ErrUnavailable
	}
	var htmlBody bytes.Buffer
	defer clear(htmlBody.Bytes())
	if err := htmlTemplate.ExecuteTemplate(&htmlBody, "layout", data); err != nil {
		return "", "", ErrUnavailable
	}
	textTemplate, err := texttemplate.ParseFS(files, "text/contact.gotxt", "text/notification-event.gotxt", "text/"+name+".gotxt")
	if err != nil {
		return "", "", ErrUnavailable
	}
	var textBody bytes.Buffer
	defer clear(textBody.Bytes())
	if err := textTemplate.ExecuteTemplate(&textBody, name+".gotxt", data); err != nil {
		return "", "", ErrUnavailable
	}
	if err := textTemplate.ExecuteTemplate(&textBody, "contact-text", data); err != nil {
		return "", "", ErrUnavailable
	}
	if htmlBody.Len() == 0 || textBody.Len() == 0 {
		return "", "", ErrUnavailable
	}
	return strings.Clone(htmlBody.String()), strings.Clone(textBody.String()), nil
}

func knownTemplate(name string) bool {
	switch name {
	case "sign-in", "invitation", "authenticator-reset", "security-alert", "quota-warning", "delivery-failure":
		return true
	case "mdm-ade-sync-failed", "sensitive-reveal-burst", "sensitive-value-read", "operation-failed", "endpoint-enrolled", "endpoint-retired", "endpoint-authentication-anomaly",
		"endpoint-stopped-reporting", "operation-dead-lettered", "advisory-provider-failed",
		"advisory-provider-stale", "vulnerability-critical-found", "vulnerability-remediation-overdue", "vulnerability-risk-expired", "mdm-push-token-dead",
		"mdm-enrolment-inactive", "mdm-push-routing-failure", "mdm-credential-expiring", "mdm-device-certificate-expiry", "mdm-enrolment-issuer-unavailable", "mdm-enrolment-issuer-revocation-due", "mdm-activation-lock-bypass-code-missed", "mdm-filevault-rotation-alarm",
		"operation-completed", "endpoint-unenrolled", "inventory-changed", "group-member-joined", "group-member-left",
		"mdm-command-completed", "mdm-command-failed",
		"device-warranty-ending", "device-lease-ending",
		"mdm-bootstrap-token-missing", "posture-device-non-compliant", "security-emergency-access-used", "security-emergency-access-denied", "posture-device-recovered", "posture-exception-expired", "mdm-filevault-rotation-failed",
		"catalogue-request-awaiting-approval", "catalogue-delivery-failed", "catalogue-retry-exhausted",
		"mdm-migration-wave-devices-failed", "mdm-migration-wave-finished",
		"scheduled-report":
		return true
	default:
		return false
	}
}
