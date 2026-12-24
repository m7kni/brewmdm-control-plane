package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/email/emailtmpl"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adesync"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
)

// #1702: what an Owner saves in Settings is what the next message, enrolment
// profile and ADE profile definition read, with no restart.
func TestSavedOrganisationReachesMailEnrolmentAndNewADEProfiles(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startLedgerSchemaHarness(t)
	owner := seedAuditStreamOwner(ctx, t, harness)
	settings := runtimesettings.NewStore(harness.ApplicationPool(), runtimesettings.Shipped)
	contact, organisation, defaults := employeeContactSource(settings), enrolmentOrganisationSource(settings), adeContactDefaultsSource(settings)
	check := func(wantContact emailtmpl.Contact, wantDefaults adesync.ContactDefaults) {
		t.Helper()
		if got := contact(ctx); got != wantContact {
			t.Errorf("mail contact = %+v, want %+v", got, wantContact)
		}
		tx, err := harness.ApplicationPool().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		if pooled, within := organisation(ctx, nil), organisation(ctx, tx); pooled != wantContact.OrganisationName || within != pooled {
			t.Errorf("enrolment organisation = %q, %q in a transaction, want %q", pooled, within, wantContact.OrganisationName)
		}
		if got, err := defaults(ctx); err != nil || got != wantDefaults {
			t.Errorf("ADE defaults = %+v, %v; want %+v", got, err, wantDefaults)
		}
	}
	check(emailtmpl.Contact{}, adesync.ContactDefaults{})
	for key, value := range map[string]string{
		"organisation.displayName":  "Example Ltd",
		"organisation.helpDeskName": "Example IT",
		"organisation.supportEmail": "help@example.test",
		"organisation.supportPhone": "+44 20 7946 0000",
		"organisation.supportLink":  "https://help.example.test/mac",
	} {
		encoded, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := settings.Update(ctx, owner, key, encoded, 0); err != nil {
			t.Fatalf("%s: %v", key, err)
		}
	}
	check(emailtmpl.Contact{OrganisationName: "Example Ltd", HelpDeskName: "Example IT", SupportEmail: "help@example.test", SupportPhone: "+44 20 7946 0000", SupportLink: "https://help.example.test/mac"},
		adesync.ContactDefaults{SupportEmailAddress: "help@example.test", SupportPhoneNumber: "+44 20 7946 0000"})
}

// Mail and enrolment go on without the organisation when it cannot be read; a
// new ADE profile is refused, because a published one cannot be given it later.
func TestUnreadableOrganisationNeverStopsMailOrEnrolment(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	settings := unreadableSettings(t)
	if got := employeeContactSource(settings)(ctx); got != (emailtmpl.Contact{}) {
		t.Errorf("mail contact on a read error = %+v", got)
	}
	if got := enrolmentOrganisationSource(settings)(ctx, nil); got != "" {
		t.Errorf("enrolment organisation on a read error = %q", got)
	}
	if _, err := adeContactDefaultsSource(settings)(ctx); err == nil {
		t.Error("ADE contact defaults answered on a read error")
	}
}

// Report digests remain person-addressed. They still read the saved support
// contact when sending, now through the OIDC-only composition.
func TestEveryPersonAddressedSenderIsComposedWithTheSupportContact(t *testing.T) {
	source, err := os.ReadFile("oidc_only_services.go")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(source, []byte("\treportDelivery.WithContact(employeeContactSource(runtimeSettingsSource(pool)))\n")) {
		t.Error("report delivery is composed without the support contact")
	}
}

// Check all non-test command source, including the imports: renaming a
// retired sender's local variable does not make its package safe to compose.
func TestServingSourceDoesNotComposeRetiredPersonAddressedSenders(t *testing.T) {
	assertServingSourceSites(t, map[string][]string{
		"magicEmailSender":   nil,
		"recoveryWorker":     nil,
		"invitationDelivery": nil,
	})
}

// A new ADE profile takes the support email and phone only for a field its
// document leaves out. What the document states, null included, is sent as it
// is, and no field Apple's profile does not have is ever sent.
func TestADEDefineProfileTakesOmittedContactFieldsFromSettings(t *testing.T) {
	both := adesync.ContactDefaults{SupportEmailAddress: "help@example.test", SupportPhoneNumber: "+44 20 7946 0000"}
	const base = `"profile_name":"P","skip_setup_items":[],"is_mandatory":false,"is_supervised":true,"is_mdm_removable":true,"await_device_configured":false`
	for _, tc := range []struct {
		name, stated string
		source       func(context.Context) (adesync.ContactDefaults, error)
		email, phone string
		output       string
	}{
		{"nothing set", "", func(context.Context) (adesync.ContactDefaults, error) { return adesync.ContactDefaults{}, nil }, "", "", `{"profile_uuid":"profile"}`},
		{"both omitted", "", func(context.Context) (adesync.ContactDefaults, error) { return both, nil }, "help@example.test", "+44 20 7946 0000", `{"profile_uuid":"profile","contact_defaults":["support_email_address","support_phone_number"]}`},
		{"email stated", `,"support_email_address":"own@example.test"`, func(context.Context) (adesync.ContactDefaults, error) { return both, nil }, "own@example.test", "+44 20 7946 0000", `{"profile_uuid":"profile","contact_defaults":["support_phone_number"]}`},
		{"none wanted", `,"support_email_address":null,"support_phone_number":null`, func(context.Context) (adesync.ContactDefaults, error) { return both, nil }, "", "", `{"profile_uuid":"profile"}`},
		{"both stated are sent though settings are unreadable", `,"support_email_address":"own@example.test","support_phone_number":"123"`, func(context.Context) (adesync.ContactDefaults, error) {
			return adesync.ContactDefaults{}, errors.New("unreadable")
		}, "own@example.test", "123", `{"profile_uuid":"profile"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sent, _, output, err := defineADEProfile(t, "{"+base+tc.stated+"}", tc.source)
			if err != nil {
				t.Fatal(err)
			}
			var wire map[string]any
			if err := json.Unmarshal(sent, &wire); err != nil {
				t.Fatal(err)
			}
			fields := 7
			for key, want := range map[string]string{"support_email_address": tc.email, "support_phone_number": tc.phone} {
				got, present := wire[key]
				if want == "" {
					if present {
						t.Errorf("%s = %v was sent", key, got)
					}
					continue
				}
				fields++
				if got != want {
					t.Errorf("%s = %v, want %q", key, got, want)
				}
			}
			if len(wire) != fields {
				t.Errorf("the wire profile has other fields: %s", sent)
			}
			if output != tc.output+"\n" {
				t.Errorf("output = %q, want %q", output, tc.output)
			}
		})
	}
	t.Run("an unreadable contact publishes nothing", func(t *testing.T) {
		sent, calls, output, err := defineADEProfile(t, "{"+base+"}", func(context.Context) (adesync.ContactDefaults, error) {
			return adesync.ContactDefaults{}, errors.New("unreadable")
		})
		if !errors.Is(err, adesync.ErrUnavailable) || sent != nil || calls != 0 || output != "" {
			t.Fatalf("define = %v, %d provider calls, output %q", err, calls, output)
		}
	})
}

func defineADEProfile(t *testing.T, document string, source func(context.Context) (adesync.ContactDefaults, error)) (sent []byte, calls int, output string, err error) {
	t.Helper()
	client, err := ade.NewClient(ade.ClientConfig{UserAgent: "BrewMDM constructed host test", Now: func() time.Time { return time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC) }, Transport: lifecycleTransportFixture(func(r *http.Request) (*http.Response, error) {
		calls++
		body := `{"auth_session_token":"CONSTRUCTED-SESSION"}`
		if r.URL.Path == "/profile" {
			sent, _ = io.ReadAll(r.Body)
			body = `{"profile_uuid":"profile"}`
		}
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
	})}, lifecycleTokenFixture{})
	if err != nil {
		t.Fatal(err)
	}
	defer client.ClearCredential()
	if err = client.BindCredential(t.Context(), ade.CredentialCoordinates{Reference: "constructed-custody", Version: "v1"}); err != nil {
		t.Fatal(err)
	}
	service, err := adesync.New(client, &lifecycleStoreFixture{}, adesync.Binding{ServerID: "constructed-server", CredentialVersion: "v1"}, "https://control.example.invalid")
	if err != nil {
		t.Fatal(err)
	}
	service.WithContactDefaults(source)
	file := filepath.Join(t.TempDir(), "profile.json")
	if err = os.WriteFile(file, []byte(document), 0o600); err != nil {
		t.Fatal(err)
	}
	var written bytes.Buffer
	err = executeADELifecycle(t.Context(), service, []string{"define-profile", "macos", "27.0", file}, &written)
	return sent, calls, written.String(), err
}
