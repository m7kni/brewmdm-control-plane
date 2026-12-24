//go:build !no_testdb

package command

import (
	"bytes"
	"context"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/commandorigin"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/micromdm/plist"
)

func TestAuthenticatedGuestQueriesThroughMDMQueue(t *testing.T) {
	t.Parallel()
	h := startCommandSchema(t)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	const device = "fixture-guest-ipad"
	id := seedQueueEnrolment(ctx, t, h, device)
	pool := h.ApplicationPool()
	if _, err := pool.Exec(ctx, `UPDATE mdm_devices SET platform='ios',model_family='iPad',operating_system='iOS',os_version='27.3',authentication_generation=gen_random_uuid() WHERE device_channel_id=$1`, device); err != nil {
		t.Fatal(err)
	}
	if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_enrolments SET ade=true,supervised=true WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,16)`, id); err != nil {
		t.Fatal(err)
	}
	queue := NewPostgresQueue(pool)
	verifier, err := mdmboundary.NewSignatureVerifier(5 * time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(NewHandler(HandlerConfig{Verifier: verifier, Service: queue}))
	defer server.Close()
	transport, certificate := commandSimulatorTransportWithIdentity(t, server)
	seedCertificateAssociation(ctx, t, h, device, certificate)
	encode := func(v map[string]any) []byte {
		t.Helper()
		raw, err := plist.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	baseQueries := []string{"OSVersion", "BuildVersion", "IsMultiUser"}
	for range 13 {
		commandID := uuid.NewString()
		raw := encode(map[string]any{"CommandUUID": commandID, "Command": map[string]any{"RequestType": "DeviceInformation", "Queries": baseQueries}})
		if err := queue.Enqueue(ctx, commandorigin.Automatic("fixture"), QueueCommand{EnrolmentID: id, UUID: commandID, RequestType: "DeviceInformation", Raw: raw, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
	}
	guestKeys := []string{"AuthenticatedTemporarySession", "UseManagedAccountPasswordAsDevicePasscode"}
	send := func(raw []byte, wantGuest bool) string {
		t.Helper()
		response, err := transport.DoReportResultsAndFetchNext(ctx, bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = response.Body.Close() }()
		body, err := io.ReadAll(response.Body)
		if err != nil || response.StatusCode != http.StatusOK {
			t.Fatalf("DeviceInformation HTTP status=%d err=%v", response.StatusCode, err)
		}
		var wire struct {
			CommandUUID string
			Command     struct{ Queries []string }
		}
		if err := plist.Unmarshal(body, &wire); err != nil || wire.CommandUUID == "" {
			t.Fatalf("read next DeviceInformation: %v", err)
		}
		wantQueries := slices.Clone(baseQueries)
		if wantGuest {
			wantQueries = append(wantQueries, guestKeys...)
		}
		if !slices.Equal(wire.Command.Queries, wantQueries) {
			t.Fatalf("queries = %v; want %v", wire.Command.Queries, wantQueries)
		}
		return wire.CommandUUID
	}
	acknowledge := func(commandID, version, build string, multiUser, wantGuest bool) string {
		t.Helper()
		return send(encode(map[string]any{"CommandUUID": commandID, "UDID": device, "Status": "Acknowledged", "QueryResponses": map[string]any{
			"OSVersion": version, "BuildVersion": build, "IsMultiUser": multiUser,
			guestKeys[0]: false, guestKeys[1]: true,
		}}), wantGuest)
	}
	readFacts := func(want int) {
		t.Helper()
		var count int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM mdm_inventory_facts WHERE enrolment_id=$1 AND path IN ('DeviceInformation/QueryResponses/AuthenticatedTemporarySession','DeviceInformation/QueryResponses/UseManagedAccountPasswordAsDevicePasscode')`, id).Scan(&count); err != nil || count != want {
			t.Fatalf("guest facts count=%d want=%d err=%v", count, want, err)
		}
	}
	commandID := send(encode(map[string]any{"UDID": device, "Status": "Idle"}), false)
	commandID = acknowledge(commandID, "27.2", "24B100", true, false)
	commandID = acknowledge(commandID, "27.3", "24C100", false, false) // ordinary iPad
	commandID = acknowledge(commandID, "27.3", "24C100", true, true)
	readFacts(0) // unsolicited fields from the bootstrap reply are not collected
	commandID = acknowledge(commandID, "27.3.1", "24C110", true, true)
	readFacts(2)
	for i, key := range guestKeys {
		var value string
		if err := pool.QueryRow(ctx, `SELECT value::text FROM mdm_inventory_facts WHERE enrolment_id=$1 AND path=$2`, id, "DeviceInformation/QueryResponses/"+key).Scan(&value); err != nil || value != []string{"false", "true"}[i] {
			t.Fatalf("guest fact %s = %q err=%v", key, value, err)
		}
	}
	// Withdraw both queries and facts on a downgrade or leaving Shared iPad mode.
	commandID = acknowledge(commandID, "27.2.1", "24B110", true, false)
	readFacts(0)
	commandID = acknowledge(commandID, "28.0", "25A100", true, true)
	readFacts(0)
	commandID = acknowledge(commandID, "28.0", "25A100", true, true)
	readFacts(2)
	commandID = acknowledge(commandID, "28.0", "25A100", false, false)
	readFacts(0)
	// A build identifier is no longer required.
	commandID = send(encode(map[string]any{"CommandUUID": commandID, "UDID": device, "Status": "Acknowledged", "QueryResponses": map[string]any{
		"OSVersion": "27.3.0", "IsMultiUser": true,
	}}), true)
	readFacts(0)
	for _, sql := range []string{
		`UPDATE mdm_enrolments SET ade=false`,
		`UPDATE mdm_enrolments SET ade=true,supervised=false`,
		`UPDATE mdm_enrolments SET supervised=true; UPDATE mdm_issued_access_rights SET rights_mask=2048`,
	} {
		if _, err := h.MigrationPool().Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
		commandID = acknowledge(commandID, "27.3", "24C100", true, false)
		readFacts(0)
	}
}
