package mdmreadsuite

import (
	"encoding/json"
	"maps"
	"net/http"
	"reflect"
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
)

// The declaration and account report follow Apple's 27.3 pin (4247d808).
// The signed fixture does not install an account or contact a mail server.
func TestMDMReleaseExchangeMountedDeliveryAndLinkedStatus(t *testing.T) {
	t.Parallel()
	const (
		kind              = "com.apple.configuration.account.exchange"
		identifier        = "com.example.release-exchange"
		payload           = `{"HostName":"exchange.example.test","EnabledProtocolTypes":["EWS","Graph"]}`
		activation        = identifier + ".activation"
		activationPayload = `{"StandardConfigurations":["` + identifier + `"]}`
		statusItem        = "account.list.exchange"
		managedAccount    = "managed-exchange-fixture"
		otherAccount      = "other-exchange-fixture"
		capabilities      = `"management":{"client-capabilities":{"supported-versions":["1.0.0"],"supported-features":{},"supported-payloads":{"declarations":{"activations":["` + activationType + `"],"configurations":["` + kind + `","` + mailSubscribe + `"]},"status-items":["` + statusItem + `"]}}}`
	)
	device := newManagementFixture(t)
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := device.harness.MigrationPool().Exec(t.Context(), query, args...); err != nil {
			t.Fatal(err)
		}
	}
	user := newManagementUserChannel(t, device, uuid.NewString(), exec)
	reader := newReleaseMailReader(t, device, releaseMailMacEndpoint(device, exec))
	signer := newSignedDDMFixtureDevice(t, user)
	status := func(channel mdm.EnrolmentChannel, report string) {
		t.Helper()
		out := signer.send(t, channel, "status", []byte(report))
		if out.Code != http.StatusOK || out.Body.Len() != 0 {
			t.Fatalf("signed %s status = HTTP %d with %d bytes, want empty 200", channel.Type, out.Code, out.Body.Len())
		}
	}
	manifest := func() declarative.Manifest {
		t.Helper()
		out := signer.checkIn(t, "declaration-items")
		var result declarative.Manifest
		if out.Code != http.StatusOK || json.Unmarshal(out.Body.Bytes(), &result) != nil || result.DeclarationsToken == "" {
			t.Fatalf("signed user manifest = HTTP %d, want a versioned manifest", out.Code)
		}
		return result
	}
	fetch := func(items []declarative.Item, class, name, declarationType, wantPayload string) {
		t.Helper()
		out := signer.checkIn(t, "declaration/"+class+"/"+name)
		var served servedDeclaration
		if out.Code != http.StatusOK || out.Header().Get("Content-Type") != "application/json" ||
			json.Unmarshal(out.Body.Bytes(), &served) != nil || served.Identifier != name || served.Type != declarationType ||
			served.ServerToken == "" || !slices.Contains(items, declarative.Item{Identifier: name, ServerToken: served.ServerToken}) {
			t.Fatalf("signed user fetch of %s did not match its manifest (HTTP %d)", name, out.Code)
		}
		var got, want any
		if json.Unmarshal(served.Payload, &got) != nil || json.Unmarshal([]byte(wantPayload), &want) != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("signed user fetch of %s returned %s, want %s", name, served.Payload, wantPayload)
		}
	}

	status(device.channel, `{"StatusItems":{"device.operating-system.version":"27.2"},"Errors":[]}`)
	status(user.channel, `{"StatusItems":{`+capabilities+`},"Errors":[]}`)
	older := manifest()
	if code, _ := user.save("", "configuration", kind, identifier, payload, "exchange-older"); code != http.StatusBadRequest {
		t.Fatalf("Graph authoring for the 27.2 user channel = HTTP %d, want 400", code)
	}
	if _, exists := user.read()[identifier]; exists || !reflect.DeepEqual(manifest(), older) {
		t.Fatal("refused Graph authoring persisted a declaration or changed its target manifest")
	}

	status(device.channel, `{"StatusItems":{"device.operating-system.version":"27.3"},"Errors":[]}`)
	before := manifest()
	id := user.mustSave("", "configuration", kind, identifier, payload, "exchange-save")
	user.mustSave("", "activation", activationType, activation, activationPayload, "exchange-activate")
	item := user.read()[identifier]
	if item.ID != id || len(item.Assignments) != 1 || item.Assignments[0].Channel != "user" || item.Assignments[0].EnrolmentID != user.identity.enrolment.String() {
		t.Fatal("Owner read did not link the saved Exchange declaration to its Mac user enrolment")
	}
	assigned := manifest()
	if assigned.DeclarationsToken == before.DeclarationsToken {
		t.Fatal("Exchange assignment did not change the user manifest token")
	}
	fetch(assigned.Declarations.Configurations, "configuration", identifier, kind, payload)
	fetch(assigned.Declarations.Activations, "activation", activation, activationType, activationPayload)
	fetch(assigned.Declarations.Configurations, "configuration", "com.brewmdm.status-subscriptions."+user.identity.enrolment.String(), mailSubscribe,
		`{"StatusItems":[{"Name":"`+statusItem+`"}]}`)

	type account struct {
		Identifier string `json:"identifier"`
		DeclaredBy string `json:"declaration-identifier"`
		Protocol   string `json:"protocol-type"`
	}
	accounts := func() map[string]account {
		t.Helper()
		rows := map[string]account{}
		for _, fact := range reader(user).StatusFacts {
			if fact.Source != statusItem {
				continue
			}
			var row account
			if err := json.Unmarshal(fact.Value, &row); err != nil || row.Identifier == "" ||
				fact.Path != statusItem+"["+row.Identifier+"]" || fact.ObservedAt.IsZero() {
				t.Fatalf("invalid observed Exchange account fact at %q: %v", fact.Path, err)
			}
			rows[row.Identifier] = row
		}
		return rows
	}
	if got := accounts(); len(got) != 0 {
		t.Fatalf("delivery alone appeared as an observed account: %v", got)
	}

	// Graph is second in the delivered preference list. The read must show
	// the account's reported protocol, not infer it from the declaration.
	status(user.channel, `{"StatusItems":{`+capabilities+`,"account":{"list":{"exchange":[{"identifier":"`+managedAccount+`","declaration-identifier":"`+identifier+`","protocol-type":"Graph"},{"identifier":"`+otherAccount+`","protocol-type":"EWS"}]}}},"Errors":[],"FullReport":true}`)
	other := account{Identifier: otherAccount, Protocol: "EWS"}
	if got := accounts(); !maps.Equal(got, map[string]account{managedAccount: {Identifier: managedAccount, DeclaredBy: identifier, Protocol: "Graph"}, otherAccount: other}) {
		t.Fatalf("current Exchange accounts did not show the declaration link and reported protocols: %v", got)
	}
	status(user.channel, `{"StatusItems":{"account":{"list":{"exchange":[{"identifier":"`+managedAccount+`","_removed":true}]}}},"Errors":[],"FullReport":false}`)
	if got := accounts(); !maps.Equal(got, map[string]account{otherAccount: other}) {
		t.Fatalf("incremental removal did not remove only the linked Exchange account: %v", got)
	}
}
