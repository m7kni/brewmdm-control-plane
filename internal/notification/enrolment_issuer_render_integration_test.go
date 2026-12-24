package notification

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// The two issuer notices name the operator's CA, what happened and what to
// revoke, and link to the issuer page. They never carry the CA's address.
func TestEnrolmentIssuerNoticesNameTheCAAndTheCertificate(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	h := testdb.StartWithSchema(t, fullSchemaSource(t))
	dispatcher := &Dispatcher{pool: h.ApplicationPool(), publicOrigin: "https://console.example.test"}
	issuer, user := uuid.New(), uuid.New()
	if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO mdm_enrolment_issuers(id,kind,state,display_name,url_scheme,url_host,connection_dek_generation,connection_aad_version,connection_nonce,connection_ciphertext,connection_tag,
 trust_anchor_der,trust_anchor_sha256,trust_not_after,saved_by_user_id,saved_at,activated_by_user_id,activated_at)
VALUES($1,'external-scep','active','Corporate device CA','https','ca.example.test',1,1,decode(repeat('00',12),'hex'),'\x01',decode(repeat('00',16),'hex'),
 '\x01',decode(repeat('00',32),'hex'),clock_timestamp()+interval '5 years',$2,clock_timestamp(),$2,clock_timestamp())`, issuer, user); err != nil {
		t.Fatal(err)
	}
	render := func(event EventType, id uuid.UUID, wants ...string) {
		t.Helper()
		_, data, err := dispatcher.notificationMessageData(ctx, event, id)
		if err != nil {
			t.Fatalf("%s: %v", event, err)
		}
		var facts strings.Builder
		for _, fact := range data.Facts {
			facts.WriteString(fact.Label + "=" + fact.Value + ";")
		}
		for _, want := range append(wants, "Certificate authority=Corporate device CA;") {
			if !strings.Contains(facts.String(), want) {
				t.Fatalf("%s facts %q lack %q", event, facts.String(), want)
			}
		}
		if data.Link != "https://console.example.test/settings/enrolment-identity-issuer" || strings.Contains(facts.String(), "ca.example.test") {
			t.Fatalf("%s link %q, facts %q", event, data.Link, facts.String())
		}
	}

	// Every cause the database can hold has a sentence.
	if len(enrolmentIssuerCauses) != 15 {
		t.Fatalf("%d causes are worded, want 15", len(enrolmentIssuerCauses))
	}
	for cause, sentence := range enrolmentIssuerCauses {
		var outage uuid.UUID
		if err := dispatcher.pool.QueryRow(ctx, `INSERT INTO mdm_enrolment_issuer_outages(issuer_id,cause,failures,cleared_at) VALUES($1,$2,3,clock_timestamp()) RETURNING id`, issuer, cause).Scan(&outage); err != nil {
			t.Fatalf("%s: %v", cause, err)
		}
		render(MDMEnrolmentIssuerUnavailable, outage, "Last failure="+sentence+";", "Failures in a row=3;")
	}
	for cause, sentence := range map[string]string{"refused-leaf": "It failed BrewMDM's checks", "record-failed": "It could not be recorded"} {
		var leaf uuid.UUID
		if err := dispatcher.pool.QueryRow(ctx, `INSERT INTO mdm_enrolment_issuer_unrecorded_leaves(certificate_sha256,issuer_id,serial,not_after,cause)
VALUES(sha256($2::text::bytea),$1,'\x0aff',$3,$2) RETURNING id`, issuer, cause, time.Date(2027, 1, 2, 3, 4, 0, 0, time.UTC)).Scan(&leaf); err != nil {
			t.Fatal(err)
		}
		render(MDMEnrolmentIssuerRevocationDue, leaf, "Serial number=0aff;", "Certificate expiry=2 Jan 2027, 03:04 UTC;", "Reason="+sentence+";")
	}
	// A certificate above the device identities uses the device certificate
	// event, and says which CA it belongs to.
	for authority, source := range map[string]string{"built-in": "Built-in enrolment CA", "external": "External enrolment CA"} {
		var alarm uuid.UUID
		if err := dispatcher.pool.QueryRow(ctx, `INSERT INTO mdm_enrolment_chain_expiry_alarms(certificate_sha256,authority,subject,expires_at,transition,recorded_at)
VALUES(sha256($1::text::bytea),$1,'CN=Operator root',$2,'expiring',clock_timestamp()) RETURNING id`, authority, time.Date(2027, 1, 2, 3, 4, 0, 0, time.UTC)).Scan(&alarm); err != nil {
			t.Fatal(err)
		}
		details, err := dispatcher.notificationSourceDetails(ctx, MDMDeviceCertificateExpiry, alarm)
		if err != nil {
			t.Fatal(err)
		}
		facts := map[string]string{}
		for _, fact := range details.Facts {
			facts[fact.Label] = fact.Value
		}
		if facts["Certificate authority"] != source || facts["Certificate"] != "CN=Operator root" || facts["Certificate expiry"] != "2 Jan 2027, 03:04 UTC" ||
			facts["Condition"] != "Expiry warning window reached" || details.Link != "https://console.example.test/settings/enrolment-identity-issuer" {
			t.Fatalf("%s chain alarm = %+v", authority, details)
		}
	}
	if _, _, err := dispatcher.notificationMessageData(ctx, MDMEnrolmentIssuerUnavailable, uuid.New()); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("an unknown outage = %v", err)
	}
}
