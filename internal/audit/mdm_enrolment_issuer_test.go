package audit

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
)

// An Owner's issuer change names the issuer, its CA's host and the root's
// fingerprint and nothing else, and is part of the admitted vocabulary.
func TestMDMEnrolmentIssuerEventsNameTheHostAndTheRootOnly(t *testing.T) {
	actor := uuid.MustParse("11111111-1111-4111-8111-111111111111")
	issuer := uuid.MustParse("22222222-2222-4222-8222-222222222222")
	previous := uuid.MustParse("33333333-3333-4333-8333-333333333333")
	const host = "ca.example.test:8443"
	anchor := [32]byte{0xab}
	fingerprint := "ab" + strings.Repeat("00", 31)
	for name, entry := range map[FoundationEventName]Entry{
		MDMEnrolmentIssuerSaved:     NewMDMEnrolmentIssuerSaved(actor, issuer, host, anchor),
		MDMEnrolmentIssuerActivated: NewMDMEnrolmentIssuerActivated(actor, issuer, uuid.Nil, host, anchor),
		MDMEnrolmentIssuerRetired:   NewMDMEnrolmentIssuerRetired(actor, issuer, host, anchor),
		MDMEnrolmentIssuerDiscarded: NewMDMEnrolmentIssuerDiscarded(actor, issuer, host, anchor),
	} {
		if !slices.Contains(KnownFoundationEventNames(), string(name)) {
			t.Fatalf("%s is not in the admitted vocabulary", name)
		}
		record, err := postgresEvent(entry)
		if err != nil || record.eventType != string(name) || !record.actor.Valid || record.actor.Bytes != [16]byte(actor) || !record.subject.Valid || record.subject.Bytes != [16]byte(issuer) {
			t.Fatalf("%s record = %+v, %v", name, record, err)
		}
		var data map[string]any
		if err := json.Unmarshal(record.data, &data); err != nil || len(data) != 4 || data["schemaVersion"] != float64(1) ||
			data["issuerId"] != issuer.String() || data["urlHost"] != host || data["trustAnchorSha256"] != fingerprint {
			t.Fatalf("%s data = %s", name, record.data)
		}
	}

	record, err := postgresEvent(NewMDMEnrolmentIssuerActivated(actor, issuer, previous, host, anchor))
	var data map[string]any
	if err != nil || json.Unmarshal(record.data, &data) != nil || len(data) != 5 || data["previousIssuerId"] != previous.String() {
		t.Fatalf("replacing activation data = %s, %v", record.data, err)
	}

	for name, entry := range map[string]Entry{
		"no actor":                         NewMDMEnrolmentIssuerSaved(uuid.Nil, issuer, host, anchor),
		"no issuer":                        NewMDMEnrolmentIssuerSaved(actor, uuid.Nil, host, anchor),
		"no host":                          NewMDMEnrolmentIssuerSaved(actor, issuer, "", anchor),
		"host over the bound":              NewMDMEnrolmentIssuerRetired(actor, issuer, strings.Repeat("h", mdmEnrolmentIssuerHostBytes+1), anchor),
		"issuer replaces itself":           NewMDMEnrolmentIssuerActivated(actor, issuer, issuer, host, anchor),
		"saved with a previous issuer":     mdmEnrolmentIssuerEntry{name: MDMEnrolmentIssuerSaved, actor: actor, issuer: issuer, previous: previous, host: host, anchor: anchor},
		"discarded with a previous issuer": mdmEnrolmentIssuerEntry{name: MDMEnrolmentIssuerDiscarded, actor: actor, issuer: issuer, previous: previous, host: host, anchor: anchor},
		"unknown fact":                     mdmEnrolmentIssuerEntry{name: "mdm.enrolment-issuer.replaced", actor: actor, issuer: issuer, host: host, anchor: anchor},
	} {
		if _, err := postgresEvent(entry); err == nil {
			t.Errorf("%s: an invalid issuer fact was accepted", name)
		}
	}
}

// The server records an externally issued identity with no actor, by the
// issuer and the certificate's fingerprint.
func TestMDMEnrolmentExternalIdentityIssuedEventHasNoActor(t *testing.T) {
	issuer := uuid.MustParse("22222222-2222-4222-8222-222222222222")
	record, err := postgresEvent(NewMDMEnrolmentExternalIdentityIssuedEvent(issuer, [32]byte{0xcd}))
	if err != nil || record.eventType != "mdm.enrolment.external-identity-issued" || record.actor.Valid || !record.subject.Valid || record.subject.Bytes != [16]byte(issuer) {
		t.Fatalf("record = %+v, %v", record, err)
	}
	var data map[string]any
	if err := json.Unmarshal(record.data, &data); err != nil || len(data) != 3 || data["schemaVersion"] != float64(1) ||
		data["issuerId"] != issuer.String() || data["certificateSha256"] != "cd"+strings.Repeat("00", 31) {
		t.Fatalf("data = %s", record.data)
	}
	if _, err := postgresEvent(NewMDMEnrolmentExternalIdentityIssuedEvent(uuid.Nil, [32]byte{})); err == nil {
		t.Fatal("an issuance fact with no issuer was accepted")
	}
}
