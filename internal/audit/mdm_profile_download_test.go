package audit

import (
	"encoding/json"
	"testing"

	"github.com/google/uuid"
)

func TestProfileDownloadIdentifiesOneAgentUse(t *testing.T) {
	fact := ProfileDeliveryDownload{
		Actor: uuid.New(), Profile: uuid.New(), Enrolment: uuid.New(), Delivery: uuid.New(),
		AgentCredential: uuid.New(), AgentUse: uuid.New(),
	}
	entry, err := NewProfileDeliveryDownload(fact)
	if err != nil {
		t.Fatal(err)
	}
	record, err := postgresEvent(entry)
	if err != nil {
		t.Fatal(err)
	}
	var data map[string]any
	if err := json.Unmarshal(record.data, &data); err != nil {
		t.Fatal(err)
	}
	if _, browser := data["sessionId"]; browser || data["agentCredentialId"] != fact.AgentCredential.String() || data["agentUseId"] != fact.AgentUse.String() {
		t.Fatal("agent download must identify only the credential and its admitted use")
	}
	fact.Session = uuid.New()
	if _, err := NewProfileDeliveryDownload(fact); err == nil {
		t.Fatal("accepted both session and agent attribution")
	}
	fact.Session, fact.AgentUse = uuid.Nil, uuid.Nil
	if _, err := NewProfileDeliveryDownload(fact); err == nil {
		t.Fatal("accepted an agent credential without an admitted use")
	}
}
