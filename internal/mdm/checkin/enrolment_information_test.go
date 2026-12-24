package checkin

import (
	"bytes"
	"context"
	"crypto/sha256"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	mdmschema "github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/validationtarget"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
	"github.com/micromdm/nanomdm/mdm"
	"github.com/micromdm/plist"
)

// Signed check-ins AND Connect, persisted queue delivery and actual projection.
// Issuance (including ADE) is an explicit storage precondition, not CMS proof.
func testEnrolmentInformationRefresh(t *testing.T) {
	for _, tc := range []struct {
		name, product, version                     string
		ade, provisional, user, closed, concurrent bool
		rights                                     int64
	}{
		{name: "ADE-iPhone", product: "iPhone17,1", version: "27.0", ade: true, provisional: true},
		{name: "ADE-iPad", product: "iPad16,1", version: "27.0", ade: true, provisional: true},
		{name: "ADE-Mac", product: "MacBookPro18,2", version: "27.0", ade: true},
		{name: "manual-iPhone", product: "iPhone17,1", version: "27.0"},
		{name: "unknown-target"},
		{name: "ADE-unknown-target", ade: true},
		{name: "ADE-iPhone-missing-version", product: "iPhone17,1", ade: true, provisional: true},
		{name: "Mac-malformed-version", product: "MacBookPro18,2", version: "invalid"},
		{name: "UE-unknown-with-right", user: true, closed: true, rights: 16},
		{name: "UE-unknown-without-right", user: true, closed: true, rights: 1},
		{name: "UE-iPhone", product: "iPhone17,1", version: "27.0", user: true, rights: 16},
		{name: "UE-Mac", product: "MacBookPro18,2", version: "27.0", user: true, rights: 16},
		{name: "device-bootstrap-without-right", closed: true, rights: 1},
		{name: "device-bootstrap-with-right", rights: 16, concurrent: true},
		{name: "iPhone-without-network-right", product: "iPhone17,1", version: "27.0", rights: 16},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
			defer cancel()
			graph := newOwnedCheckinGraph(t)
			verifier, err := mdmboundary.NewSignatureVerifier(0)
			if err != nil {
				t.Fatal(err)
			}
			mux := http.NewServeMux()
			mux.Handle(mdmboundary.CheckInPath, graph.server.Config.Handler)
			mux.Handle(mdmboundary.ConnectPath, command.NewHandler(command.HandlerConfig{Verifier: verifier, Service: command.NewPostgresQueue(graph.f.pool)}))
			server := httptest.NewServer(mux)
			t.Cleanup(server.Close)
			graph.server = server
			graph.transport, graph.f.cert = issuedSuccessorTransport(t, graph.f.h, server, graph.f.cert)
			if tc.rights != 0 {
				// Set the synthetic issuance precondition before any Authenticate or
				// rights archive exists. Runtime only gets SELECT/INSERT authority.
				digest := sha256.Sum256(graph.f.cert.Raw)
				if _, err := graph.f.h.MigrationPool().Exec(ctx, `UPDATE mdm_issued_profile_rights SET rights_mask=$1 WHERE challenge_sha256=(SELECT challenge_sha256 FROM mdm_issued_profile_identities WHERE certificate_sha256=$2)`, tc.rights, digest[:]); err != nil {
					t.Fatal(err)
				}
			}
			identityKey := "UDID"
			if tc.user {
				identityKey = "EnrollmentID"
			}
			token := func(marker string) any {
				message := raceToken(t, graph.f.channel, marker)
				if tc.user {
					message.EnrollmentID, message.UDID = message.UDID, ""
				}
				return message
			}
			connect := func(message map[string]any) []byte {
				t.Helper()
				message[identityKey] = graph.f.channel
				raw, err := plist.Marshal(message)
				if err != nil {
					t.Fatal(err)
				}
				defer clear(raw)
				response, err := graph.transport.DoReportResultsAndFetchNext(ctx, bytes.NewReader(raw))
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = response.Body.Close() }()
				body, err := io.ReadAll(response.Body)
				if err != nil || response.StatusCode != http.StatusOK {
					clear(body)
					t.Fatalf("signed Connect status=%d err=%v", response.StatusCode, err)
				}
				return body
			}
			var assignment *ownedADEAssignment
			if tc.ade {
				assignment = seedOwnedIssuedADE(t, graph)
			}
			var retained uuid.UUID
			for epoch := 0; epoch < 2; epoch++ {
				if epoch != 0 {
					if tc.ade {
						transport, cert := issuedSignerTransport(t, graph.f.h, graph.server)
						seedOwnedIssuedBridge(t, graph, assignment, cert)
						graph.transport, graph.f.cert = transport, cert
					} else {
						graph.transport, graph.f.cert = issuedSuccessorTransport(t, graph.f.h, graph.server, graph.f.cert)
					}
				}
				authenticate := map[string]any{"MessageType": "Authenticate", identityKey: graph.f.channel}
				if tc.product != "" {
					authenticate["ProductName"] = tc.product
				}
				if tc.version != "" {
					authenticate["OSVersion"] = tc.version
				}
				requireSignedStatus(ctx, t, graph.transport, authenticate, 200)
				tally := 1
				if tc.concurrent {
					// Both signed first-token contenders use the real locked producer.
					// A contender whose prepared preimage went stale is refused by
					// compareTokenUpdateLocked with ErrEscrowUnavailable, and the
					// check-in handler answers that refusal as a zero-byte 200
					// (checkin-service-degraded), exactly like a commit; it has no 401
					// path. So every reply must be a 200 with an empty body, and any
					// other reply is a defect.
					message := token("refresh")
					done := make(chan signedReply, 2)
					for range 2 {
						go func() { done <- runSignedCheckin(ctx, graph.transport, message) }()
					}
					for range 2 {
						select {
						case reply := <-done:
							if reply.err != nil || reply.status != 200 || len(reply.body) != 0 {
								t.Fatal("concurrent first TokenUpdate failed")
							}
						case <-ctx.Done():
							t.Fatal(ctx.Err())
						}
					}
					// One or both tokens commit. The refused contender leaves nothing:
					// the tally stays within the commits and exactly one query exists.
					tally = 2
				} else {
					requireSignedStatus(ctx, t, graph.transport, token("refresh"), 200)
				}
				var id uuid.UUID
				var supervised pgtype.Bool
				if err := graph.f.pool.QueryRow(ctx, `SELECT id,supervised FROM mdm_enrolments WHERE normalised_id=$1 AND enabled AND token_update_tally BETWEEN 1 AND $2`, graph.f.channel, tally).Scan(&id, &supervised); err != nil {
					t.Fatal("first TokenUpdate did not persist", err)
				}
				if epoch != 0 && id != retained {
					t.Fatal("re-enrolment replaced enrolment identity")
				}
				retained = id
				if tc.provisional {
					if !supervised.Valid || !supervised.Bool {
						t.Errorf("epoch %d: ADE mobile supervision not provisionally known true", epoch)
					}
				} else if epoch == 0 && supervised.Valid {
					t.Errorf("epoch %d: supervision inferred without ADE mobile evidence", epoch)
				}
				target, err := validationtarget.Read(ctx, mdmdb.New(graph.f.pool), id)
				if err != nil {
					t.Fatal(err)
				}
				if tc.user && target.Enrollment != "user" {
					t.Fatal("fixture did not reach canonical User Enrollment")
				}
				if tc.version != "27.0" && target.OSVersion != "" {
					t.Fatal("incomplete target acquired an invented version")
				}
				if tc.product == "" && target.Platform != "" {
					t.Fatal("unknown target acquired an invented platform")
				}
				var count int
				countQueue := func() int {
					t.Helper()
					if err := graph.f.pool.QueryRow(ctx, `SELECT count(*) FROM mdm_enrolment_queue WHERE enrolment_id=$1`, id).Scan(&count); err != nil {
						t.Fatal(err)
					}
					return count
				}
				want := 1
				if tc.closed {
					want = 0
				}
				if countQueue() != want {
					t.Fatalf("epoch %d: initial command count=%d, want %d", epoch, count, want)
				}
				if tc.closed {
					if body := connect(map[string]any{"Status": "Idle"}); len(body) != 0 {
						clear(body)
						t.Fatal("closed target received a command")
					}
					if err := graph.f.pool.QueryRow(ctx, `SELECT count(*) FROM mdm_commands`).Scan(&count); err != nil || count != 0 {
						t.Fatal("closed target left command rows", err)
					}
					requireSignedStatus(ctx, t, graph.transport, token("repeat"), 200)
					if countQueue() != 0 {
						t.Fatal("repeat bypassed closed eligibility")
					}
					continue
				}
				body := connect(map[string]any{"Status": "Idle"})
				var wire struct {
					CommandUUID string
					Command     struct {
						RequestType string
						Queries     []string
					}
				}
				err = plist.Unmarshal(body, &wire)
				clear(body)
				if err != nil || wire.Command.RequestType != "DeviceInformation" {
					t.Fatal("initial queue did not deliver DeviceInformation")
				}
				common := []string{"Model", "ModelName", "OSVersion", "BuildVersion", "ProductName", "IsSupervised"}
				for _, key := range common {
					if !slices.Contains(wire.Command.Queries, key) {
						t.Fatalf("common fact %s is unreachable", key)
					}
				}
				for _, key := range wire.Command.Queries {
					if tc.version != "27.0" {
						if !slices.Contains(common, key) {
							t.Fatal("bootstrap exceeded common facts")
						}
					} else if err := mdmschema.ValidateKey(mdmschema.FamilyCommand, "DeviceInformation", "Queries.QueriesItem."+key, target); err != nil {
						t.Fatalf("query lacks positive key legality: %v", err)
					}
					if tc.rights == 16 && slices.Contains([]string{"ServiceSubscriptions", "IsNetworkTethered", "DataRoamingEnabled", "PersonalHotspotEnabled"}, key) {
						t.Fatal("query exceeded issued network rights")
					}
				}
				if tc.version == "27.0" {
					if _, err := mdmschema.RequiredAccessRight("DeviceInformation", target); err != nil {
						t.Fatalf("command lacks positive legality: %v", err)
					}
				}
				body = connect(map[string]any{"CommandUUID": wire.CommandUUID, "Status": "Acknowledged", "QueryResponses": map[string]any{"IsSupervised": false}})
				if len(body) != 0 {
					clear(body)
					t.Fatal("acknowledgement did not end empty session")
				}
				var recorded bool
				if err := graph.f.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_command_results r JOIN mdm_commands c ON c.id=r.command_id JOIN mdm_enrolment_queue q ON q.id=r.queue_id WHERE r.enrolment_id=$1 AND c.command_uuid=$2 AND c.request_type='DeviceInformation' AND r.status='Acknowledged' AND q.state='acknowledged')`, id, wire.CommandUUID).Scan(&recorded); err != nil || !recorded {
					t.Fatal("signed response was not persisted", err)
				}
				requireSignedStatus(ctx, t, graph.transport, token("repeat"), 200)
				if err := graph.f.pool.QueryRow(ctx, `SELECT supervised FROM mdm_enrolments WHERE id=$1`, id).Scan(&supervised); err != nil {
					t.Fatal(err)
				}
				if tc.user {
					// The existing physical projector requires a UDID response;
					// EnrollmentID-only replies must not fabricate that authority.
					if supervised.Valid {
						t.Fatal("User Enrollment unexpectedly acquired physical supervision")
					}
				} else if !supervised.Valid || supervised.Bool {
					t.Fatal("actual false supervision masked by provisional state or repeated TokenUpdate")
				}
				if countQueue() != 1 {
					t.Fatal("repeated TokenUpdate added another DeviceInformation")
				}
			}
		})
	}
}

// A macOS user channel and a Shared iPad user channel are channels of their
// own: each first TokenUpdate queues that channel's own DeviceInformation,
// legal for the user-channel target and delivered over the signed user-channel
// Connect, and a repeated TokenUpdate adds none. The device channel keeps its
// separate query. Shared iPad is a storage precondition (no producer sets it).
func testEnrolmentInformationUserChannels(t *testing.T) {
	for _, tc := range []struct {
		name, product, userID, shortName, enrolmentType string
		shared                                          bool
	}{
		{name: "macOS-user", product: "MacBookPro18,2", userID: "0A1B2C3D-0000-4000-8000-00000000F1C7", shortName: "fixture-user", enrolmentType: "user"},
		{name: "Shared-iPad-user", product: "iPad16,1", userID: mdm.SharediPadUserID, shortName: "fixture-shared-user", enrolmentType: "shared-ipad", shared: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
			defer cancel()
			graph := newOwnedCheckinGraph(t)
			verifier, err := mdmboundary.NewSignatureVerifier(0)
			if err != nil {
				t.Fatal(err)
			}
			mux := http.NewServeMux()
			mux.Handle(mdmboundary.CheckInPath, graph.server.Config.Handler)
			mux.Handle(mdmboundary.ConnectPath, command.NewHandler(command.HandlerConfig{Verifier: verifier, Service: command.NewPostgresQueue(graph.f.pool)}))
			server := httptest.NewServer(mux)
			t.Cleanup(server.Close)
			graph.server = server
			graph.transport, graph.f.cert = issuedSuccessorTransport(t, graph.f.h, server, graph.f.cert)
			requireSignedStatus(ctx, t, graph.transport, map[string]any{"MessageType": "Authenticate", "UDID": graph.f.channel, "ProductName": tc.product, "OSVersion": "27.0"}, 200)
			requireSignedStatus(ctx, t, graph.transport, raceToken(t, graph.f.channel, "device"), 200)
			if tc.shared {
				if _, err := graph.f.h.MigrationPool().Exec(ctx, `UPDATE mdm_devices SET shared_ipad=true WHERE device_channel_id=$1`, graph.f.channel); err != nil {
					t.Fatal(err)
				}
			}
			userToken := func() *mdm.TokenUpdate {
				message := raceToken(t, graph.f.channel, "user")
				message.UserID, message.UserShortName = tc.userID, tc.shortName
				return message
			}
			requireSignedStatus(ctx, t, graph.transport, userToken(), 200)
			var device, user uuid.UUID
			var tally int
			if err := graph.f.pool.QueryRow(ctx, `SELECT id FROM mdm_enrolments WHERE device_channel_id=$1 AND user_channel_id IS NULL`, graph.f.channel).Scan(&device); err != nil {
				t.Fatal(err)
			}
			if err := graph.f.pool.QueryRow(ctx, `SELECT id,token_update_tally FROM mdm_enrolments WHERE device_channel_id=$1 AND user_channel_id IS NOT NULL AND enrolment_type=$2`, graph.f.channel, tc.enrolmentType).Scan(&user, &tally); err != nil || tally != 1 {
				t.Fatalf("first user-channel TokenUpdate did not persist: tally=%d err=%v", tally, err)
			}
			target, err := validationtarget.Read(ctx, mdmdb.New(graph.f.pool), user)
			if err != nil {
				t.Fatal(err)
			}
			if target.Channel != "user" || target.Scope != "user" || target.SharedIPad != tc.shared || target.OSVersion != "27.0" {
				t.Fatalf("user-channel target channel=%s scope=%s shared=%v version=%q", target.Channel, target.Scope, target.SharedIPad, target.OSVersion)
			}
			queued := func(enrolment uuid.UUID) (count int, commandUUID string) {
				t.Helper()
				if err := graph.f.pool.QueryRow(ctx, `SELECT count(*),COALESCE(max(c.command_uuid) FILTER (WHERE c.request_type='DeviceInformation' AND q.state='queued'),'') FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE q.enrolment_id=$1`, enrolment).Scan(&count, &commandUUID); err != nil {
					t.Fatal(err)
				}
				return count, commandUUID
			}
			deviceCount, deviceCommand := queued(device)
			userCount, userCommand := queued(user)
			if deviceCount != 1 || userCount != 1 || deviceCommand == "" || userCommand == "" || deviceCommand == userCommand {
				t.Fatalf("device and user channels need one DeviceInformation each: device=%d user=%d", deviceCount, userCount)
			}
			if _, err := mdmschema.RequiredAccessRight("DeviceInformation", target); err != nil {
				t.Fatalf("user-channel DeviceInformation lacks positive legality: %v", err)
			}
			connect := map[string]any{"UDID": graph.f.channel, "UserID": tc.userID, "UserShortName": tc.shortName, "Status": "Idle"}
			raw, err := plist.Marshal(connect)
			if err != nil {
				t.Fatal(err)
			}
			response, err := graph.transport.DoReportResultsAndFetchNext(ctx, bytes.NewReader(raw))
			if err != nil {
				t.Fatal(err)
			}
			body, err := io.ReadAll(response.Body)
			_ = response.Body.Close()
			if err != nil || response.StatusCode != http.StatusOK {
				t.Fatalf("signed user-channel Connect status=%d err=%v", response.StatusCode, err)
			}
			var wire struct {
				CommandUUID string
				Command     struct {
					RequestType string
					Queries     []string
				}
			}
			if err := plist.Unmarshal(body, &wire); err != nil || wire.CommandUUID != userCommand || wire.Command.RequestType != "DeviceInformation" || len(wire.Command.Queries) == 0 {
				t.Fatal("user-channel Connect did not deliver that channel's own DeviceInformation")
			}
			for _, key := range wire.Command.Queries {
				if err := mdmschema.ValidateKey(mdmschema.FamilyCommand, "DeviceInformation", "Queries.QueriesItem."+key, target); err != nil {
					t.Fatalf("user-channel query lacks positive key legality: %v", err)
				}
			}
			requireSignedStatus(ctx, t, graph.transport, userToken(), 200)
			if count, _ := queued(user); count != 1 {
				t.Fatal("repeated user-channel TokenUpdate added another DeviceInformation")
			}
			if count, again := queued(device); count != 1 || again != deviceCommand {
				t.Fatal("user-channel delivery touched the device channel's query")
			}
		})
	}
}
