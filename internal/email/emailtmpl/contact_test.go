package emailtmpl

import (
	"encoding/json"
	"html"
	"os"
	"regexp"
	"strings"
	"testing"
)

var htmlTag = regexp.MustCompile("<[^>]*>")

// The console previews the same cases (web/src/features/organisation).
func TestSupportContactShowsExactlyTheFieldsThatAreSet(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile("testdata/contact.v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors struct {
		Cases []struct {
			Name    string
			Contact Contact
			Lines   []string
		}
	}
	if err := json.Unmarshal(raw, &vectors); err != nil || len(vectors.Cases) == 0 {
		t.Fatalf("vectors: %d cases, %v", len(vectors.Cases), err)
	}
	common := Common{Preheader: "Preheader", Title: "Title", PublicOrigin: "https://control.example.test", ExpiresAbsolute: "absolute", ExpiresRelative: "relative"}
	data := func(name string, common Common) any {
		switch name {
		case "sign-in":
			return SignInData{Common: common, Link: "https://control.example.test/email/confirm"}
		case "invitation":
			return InvitationData{Common: common, Role: "operator", Code: "code"}
		case "authenticator-reset":
			return AuthenticatorResetData{Common: common, Link: "https://control.example.test/"}
		default:
			return ScheduledReportData{Common: common, Documents: "[]", Link: "https://control.example.test/reports", LinkLabel: "Open reports", SafetyNote: "Note."}
		}
	}
	for _, name := range []string{"sign-in", "invitation", "authenticator-reset", "scheduled-report"} {
		_, plainText, err := Render(name, data(name, common))
		if err != nil {
			t.Fatal(err)
		}
		for _, tc := range vectors.Cases {
			with := common
			with.Contact = tc.Contact
			htmlBody, text, err := Render(name, data(name, with))
			if err != nil {
				t.Fatalf("%s %s: %v", name, tc.Name, err)
			}
			block := ""
			if len(tc.Lines) > 0 {
				block = "\n" + strings.Join(tc.Lines, "\n") + "\n"
			}
			if text != plainText+block {
				t.Errorf("%s %s text ends\n%q\nwant\n%q", name, tc.Name, strings.TrimPrefix(text, plainText), block)
			}
			visible := html.UnescapeString(htmlTag.ReplaceAllString(htmlBody, ""))
			for _, line := range tc.Lines {
				if !strings.Contains(visible, line) {
					t.Errorf("%s %s HTML does not show %q", name, tc.Name, line)
				}
			}
			for _, label := range []string{"uses BrewMDM to manage", "Need help?", "Email: ", "Phone: ", "Help: "} {
				wanted := strings.Contains(strings.Join(tc.Lines, "\n"), label)
				if strings.Contains(visible, label) != wanted {
					t.Errorf("%s %s HTML shows %q = %t, want %t", name, tc.Name, label, !wanted, wanted)
				}
			}
			if tc.Contact.SupportEmail != "" && !strings.Contains(htmlBody, `href="mailto:help@example.test"`) {
				t.Errorf("%s %s has no mail link", name, tc.Name)
			}
			if tc.Contact.SupportLink != "" && !strings.Contains(htmlBody, `href="https://help.example.test/mac"`) {
				t.Errorf("%s %s has no help link", name, tc.Name)
			}
		}
	}
}

func TestSupportContactIsEscaped(t *testing.T) {
	t.Parallel()
	attack := `<script>alert("contact")</script>`
	htmlBody, _, err := Render("sign-in", SignInData{
		Common: Common{Title: "Title", PublicOrigin: "https://control.example.test", Contact: Contact{OrganisationName: attack, HelpDeskName: attack, SupportEmail: attack, SupportPhone: attack, SupportLink: "javascript:alert(1)"}},
		Link:   "https://control.example.test/",
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(htmlBody, "<script") || strings.Contains(htmlBody, `href="javascript:`) {
		t.Fatalf("contact reached the markup unescaped: %q", htmlBody)
	}
}
