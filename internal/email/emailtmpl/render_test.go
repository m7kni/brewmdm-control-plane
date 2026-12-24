package emailtmpl

import (
	"errors"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestRenderProvidesSafeHTMLAndTextForEveryTemplate(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, time.August, 9, 22, 0, 0, 0, time.UTC)
	common := Common{Preheader: "Preheader", Title: "Title", PublicOrigin: "https://control.example.test"}
	common.SetExpiry(now.Add(time.Hour), now)
	tests := map[string]any{
		"sign-in":             SignInData{Common: common, Link: "https://control.example.test/email/confirm#t=secret"},
		"invitation":          InvitationData{Common: common, Role: "operator", Code: "one-time-secret"},
		"authenticator-reset": AuthenticatorResetData{Common: common, Link: "https://control.example.test/#recovery-token=secret"},
		"security-alert": SecurityAlertData{Common: common, Summary: "A fact changed.", Facts: []Fact{{Label: "Report", Value: "value"}},
			SafetyNote: "Nothing was changed. If this was unexpected, tell your administrator."},
		"quota-warning": QuotaWarningData{Common: common, StatusLabel: "Approaching limit", Summary: "A quota is nearing its limit.", Facts: []Fact{{Label: "Usage", Value: "82%"}},
			SafetyNote: "No delivery was retried. If this was unexpected, tell your administrator."},
		"delivery-failure": DeliveryFailureData{Common: common, StatusLabel: "Held", Summary: "A delivery is held.", Facts: []Fact{{Label: "Delivery", Value: "identifier"}},
			SafetyNote: "No message was resent. If this was unexpected, tell your administrator."},
	}
	for name, data := range tests {
		name, data := name, data
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			htmlBody, textBody, err := Render(name, data)
			if err != nil {
				t.Fatalf("Render(%q) error = %v", name, err)
			}
			if htmlBody == "" || textBody == "" || !strings.Contains(htmlBody, `<table role="presentation"`) || !strings.Contains(htmlBody, `style="`) {
				t.Fatalf("Render(%q) did not produce table-based inline HTML and text", name)
			}
			for _, forbidden := range []string{"<img", "<script", "@font-face", "url(", `src="http`, `background="http`} {
				if strings.Contains(strings.ToLower(htmlBody), forbidden) {
					t.Fatalf("Render(%q) contains remote or executable asset marker %q", name, forbidden)
				}
			}
		})
	}
}

func TestRenderSecretBearingSafetyGuidanceMatchesHTMLAndText(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, time.August, 9, 22, 0, 0, 0, time.UTC)
	common := Common{Preheader: "Preheader", Title: "Title", PublicOrigin: "https://control.example.test"}
	common.SetExpiry(now.Add(time.Hour), now)
	tests := []struct {
		name    string
		data    any
		clauses []string
	}{
		{
			name:    "sign-in",
			data:    SignInData{Common: common, Link: "https://control.example.test/email/confirm#t=secret"},
			clauses: []string{"no one can sign in to your account without it"},
		},
		{
			name: "invitation",
			data: InvitationData{Common: common, Role: "operator", Code: "one-time-secret"},
			clauses: []string{
				"grants no access in the meantime",
				"anyone holding the code can use it",
			},
		},
		{
			name: "authenticator-reset",
			data: AuthenticatorResetData{Common: common, Link: "https://control.example.test/#recovery-token=secret"},
			clauses: []string{
				"your account is unchanged",
				"tell your administrator",
			},
		},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			htmlBody, textBody, err := Render(test.name, test.data)
			if err != nil {
				t.Fatalf("Render(%q) error = %v", test.name, err)
			}
			for _, clause := range test.clauses {
				if !strings.Contains(htmlBody, clause) {
					t.Errorf("Render(%q) HTML body does not contain safety clause %q", test.name, clause)
				}
				if !strings.Contains(textBody, clause) {
					t.Errorf("Render(%q) text body does not contain safety clause %q", test.name, clause)
				}
			}
		})
	}
}

func TestRenderEscapesEveryInterpolatedContextAndReturnsNoPartialFailure(t *testing.T) {
	t.Parallel()
	attack := `<script data-x="&">alert('secret')</script>`
	htmlBody, textBody, err := Render("security-alert", SecurityAlertData{
		Common:  Common{Preheader: attack, Eyebrow: attack, Title: attack, PublicOrigin: "https://control.example.test/?value=" + attack},
		Summary: attack, Facts: []Fact{{Label: attack, Value: attack}}, SafetyNote: attack,
	})
	if err != nil {
		t.Fatalf("Render(security-alert) error = %v", err)
	}
	if strings.Contains(htmlBody, attack) || strings.Contains(htmlBody, "<script") || !strings.Contains(htmlBody, "&lt;script") || !strings.Contains(textBody, attack) {
		t.Fatalf("interpolation escaping mismatch: html=%q text=%q", htmlBody, textBody)
	}

	data := &failDuringTextRenderData{Common: Common{Title: "Secret failure", PublicOrigin: "https://control.example.test"}}
	htmlBody, textBody, err = Render("sign-in", data)
	if !errors.Is(err, ErrUnavailable) || htmlBody != "" || textBody != "" {
		t.Fatalf("failed Render returned partial bodies: html=%q text=%q err=%v", htmlBody, textBody, err)
	}
}

func TestRenderDoesNotRetainSecretBearingInput(t *testing.T) {
	finalized := make(chan struct{}, 1)
	htmlBody, textBody, err := renderCollectibleInput(finalized)
	if err != nil {
		t.Fatalf("Render(sign-in) error = %v", err)
	}
	if !strings.Contains(htmlBody, "one-time-secret") || !strings.Contains(textBody, "one-time-secret") {
		t.Fatal("rendered bodies do not carry the supplied one-time value")
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		runtime.GC()
		runtime.Gosched()
		select {
		case <-finalized:
			runtime.KeepAlive(htmlBody)
			runtime.KeepAlive(textBody)
			return
		default:
		}
	}
	t.Fatal("renderer retained the secret-bearing input after returning")
}

type failDuringTextRenderData struct {
	Common
	calls int
}

func (data *failDuringTextRenderData) Link() (string, error) {
	data.calls++
	if data.calls == 3 {
		return "secret-that-must-not-escape-a-failure", errors.New("forced text rendering failure")
	}
	return "https://control.example.test/#one-time-secret", nil
}

type collectibleSignInData struct {
	Common
	Link string
}

//go:noinline
func renderCollectibleInput(finalized chan<- struct{}) (string, string, error) {
	data := &collectibleSignInData{
		Common: Common{Preheader: "One-time sign-in", Title: "Sign in", PublicOrigin: "https://control.example.test"},
		Link:   "https://control.example.test/#one-time-secret",
	}
	runtime.SetFinalizer(data, func(*collectibleSignInData) { finalized <- struct{}{} })
	htmlBody, textBody, err := Render("sign-in", data)
	runtime.KeepAlive(data)
	return htmlBody, textBody, err
}
