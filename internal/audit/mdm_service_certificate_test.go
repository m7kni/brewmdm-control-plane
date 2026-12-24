package audit

import (
	"slices"
	"strings"
	"testing"
)

const (
	serviceCertificateActor         = "11111111-1111-4111-8111-111111111111"
	serviceCertificateConfiguration = "22222222-2222-4222-8222-222222222222"
	serviceCertificateEnrolment     = "33333333-3333-4333-8333-333333333333"
)

func TestMDMServiceCertificateFactsAreClosedAndValueFree(t *testing.T) {
	t.Parallel()
	saved, err := NewMDMServiceCertificateConfigurationSavedEvent(serviceCertificateActor, serviceCertificateConfiguration, 3, true)
	if err != nil {
		t.Fatal(err)
	}
	record, err := postgresEvent(saved)
	if err != nil || record.eventType != string(MDMServiceCertificateConfigurationSaved) || !record.actor.Valid || record.subject.Valid || record.actorDevice.Valid ||
		string(record.data) != `{"schemaVersion":1,"configurationId":"22222222-2222-4222-8222-222222222222","revision":3,"challengeReplaced":true}` {
		t.Fatalf("record = %#v err=%v", record, err)
	}
	requested, err := NewMDMServiceCertificateDeliveryRequestedEvent(serviceCertificateActor, serviceCertificateConfiguration, 3, serviceCertificateEnrolment)
	if err != nil {
		t.Fatal(err)
	}
	record, err = postgresEvent(requested)
	if err != nil || record.eventType != string(MDMServiceCertificateDeliveryRequested) ||
		string(record.data) != `{"schemaVersion":1,"configurationId":"22222222-2222-4222-8222-222222222222","revision":3,"enrolmentId":"33333333-3333-4333-8333-333333333333"}` {
		t.Fatalf("record = %#v err=%v", record, err)
	}
}

func TestMDMServiceCertificateFactsRefuseAnythingOutsideTheClosedVocabulary(t *testing.T) {
	t.Parallel()
	canary := "CANARY-CHALLENGE-5e1c"
	for name, build := range map[string]func() (Entry, error){
		"saved actor": func() (Entry, error) {
			return NewMDMServiceCertificateConfigurationSavedEvent(canary, serviceCertificateConfiguration, 1, false)
		},
		"saved configuration": func() (Entry, error) {
			return NewMDMServiceCertificateConfigurationSavedEvent(serviceCertificateActor, canary, 1, false)
		},
		"saved revision": func() (Entry, error) {
			return NewMDMServiceCertificateConfigurationSavedEvent(serviceCertificateActor, serviceCertificateConfiguration, 0, false)
		},
		"requested enrolment": func() (Entry, error) {
			return NewMDMServiceCertificateDeliveryRequestedEvent(serviceCertificateActor, serviceCertificateConfiguration, 1, canary)
		},
	} {
		if _, err := build(); err == nil {
			t.Errorf("%s: constructor accepted the input", name)
		} else if strings.Contains(err.Error(), "CANARY") {
			t.Errorf("%s: error echoed the input", name)
		}
	}
}

// BMC-0206.07: a recorded revocation is a closed fact naming the configuration,
// revision, enrolment and installed generation, and nothing else.
func TestMDMServiceCertificateRevocationFactIsClosed(t *testing.T) {
	t.Parallel()
	revoked, err := NewMDMServiceCertificateRevocationRecordedEvent(serviceCertificateActor, serviceCertificateConfiguration, 3, serviceCertificateEnrolment, 2)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(KnownFoundationEventNames(), "mdm.service-certificate.revocation-recorded") {
		t.Fatal("the revocation fact is not in the known event vocabulary, so the audit timeline cannot filter or search it")
	}
	record, err := postgresEvent(revoked)
	if err != nil || record.eventType != "mdm.service-certificate.revocation-recorded" || !record.actor.Valid || record.subject.Valid || record.actorDevice.Valid ||
		string(record.data) != `{"schemaVersion":1,"configurationId":"22222222-2222-4222-8222-222222222222","revision":3,"enrolmentId":"33333333-3333-4333-8333-333333333333","generation":2}` {
		t.Fatalf("record = %#v err=%v", record, err)
	}
	for name, build := range map[string]func() (Entry, error){
		"generation": func() (Entry, error) {
			return NewMDMServiceCertificateRevocationRecordedEvent(serviceCertificateActor, serviceCertificateConfiguration, 3, serviceCertificateEnrolment, 0)
		},
		"enrolment": func() (Entry, error) {
			return NewMDMServiceCertificateRevocationRecordedEvent(serviceCertificateActor, serviceCertificateConfiguration, 3, "CANARY", 1)
		},
	} {
		if _, err := build(); err == nil || strings.Contains(err.Error(), "CANARY") {
			t.Errorf("%s: %v", name, err)
		}
	}
}
