package checkin

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adesync"
)

type ownedProviderWire func(*http.Request) (*http.Response, error)

func (f ownedProviderWire) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// Exact persisted initial-issuance STORAGE PRECONDITION. This does not create
// VerifiedClaims, prove MachineInfo/SCEP issuance, or grant production authoring.
// Real custody/import, assignment/receipt reader and core admission are used by
// the subsequent real signed handler -> native producer -> owned commit graph.
func seedOwnedIssuedADE(t *testing.T, graph *ownedCheckinGraph) *ownedADEAssignment {
	t.Helper()
	return seedOwnedIssuedADEUntil(t, graph, time.Now().Add(time.Hour))
}

// ownedADEAssignment is the real ADE custody, sync store and assignment
// state for serial SERIAL on owned-server, before any bridge exists.
type ownedADEAssignment struct {
	custody     *ade.PostgresTokenCustody
	config      ade.ClientConfig
	store       *adesync.PostgresStore
	binding     adesync.Binding
	coordinates ade.CredentialCoordinates
}

// seedOwnedADEAssignment imports the token, reads SERIAL back, defines and
// assigns owned-profile and reads the assignment back, all through the
// production custody, client, assigner and sync store.
func seedOwnedADEAssignment(t *testing.T, graph *ownedCheckinGraph, expiry time.Time) *ownedADEAssignment {
	t.Helper()
	return seedOwnedADEAssignmentForSerials(t, graph, expiry, []string{"SERIAL"})
}

// Additional serials use the same real import, sync, assignment and readback
// producers; each subsequent bridge still needs its own issued provenance.
func seedOwnedADEAssignmentForSerials(t *testing.T, graph *ownedCheckinGraph, expiry time.Time, serials []string) *ownedADEAssignment {
	t.Helper()
	return seedOwnedADEAssignmentWithReplay(t, graph, expiry, serials, "")
}

func seedOwnedADEAssignmentWithReplay(t *testing.T, graph *ownedCheckinGraph, expiry time.Time, serials []string, replay string) *ownedADEAssignment {
	t.Helper()
	f, s := graph.f, graph.service
	custody, err := ade.NewPreparedTokenCustody(f.pool, s.credentials)
	if err != nil {
		t.Fatal(err)
	}
	wire := ownedProviderWire(func(r *http.Request) (*http.Response, error) {
		if r.URL.Scheme != "https" || r.URL.Host != "mdmenrollment.apple.com" {
			t.Fatal("fixture egress refused")
		}
		body := ""
		switch r.URL.Path {
		case "/session":
			body = `{"auth_session_token":"synthetic-session"}`
		case "/account":
			body = `{"server_uuid":"owned-server","server_name":"fixture","admin_id":"fixture","org_id":"owned-org"}`
		case "/server/devices":
			if replay == "" {
				t.Fatal("readback fixture not configured")
			}
			body = replay
		case "/profile/devices":
			devices := map[string]string{}
			for _, serial := range serials {
				devices[serial] = "SUCCESS"
			}
			raw, err := json.Marshal(struct {
				Profile string            `json:"profile_uuid"`
				Devices map[string]string `json:"devices"`
			}{"owned-profile", devices})
			if err != nil {
				t.Fatal(err)
			}
			body = string(raw)
		default:
			t.Fatalf("unexpected fixture request: %s", r.URL.Path)
		}
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	config := ade.ClientConfig{UserAgent: "BrewMDM owned checkin fixture", Transport: wire}
	token, err := json.Marshal(map[string]string{"consumer_key": "synthetic", "consumer_secret": "synthetic", "access_token": "synthetic", "access_secret": "synthetic", "access_token_expiry": expiry.UTC().Format(time.RFC3339Nano)})
	if err != nil {
		t.Fatal(err)
	}
	defer clear(token)
	if err = custody.Import(f.ctx, token, "", config); err != nil {
		t.Fatal(err)
	}
	coordinates, err := custody.Coordinates(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	client, err := ade.NewClient(config, custody)
	if err != nil {
		t.Fatal(err)
	}
	if err = client.BindCredential(f.ctx, coordinates); err != nil {
		t.Fatal(err)
	}
	store, err := adesync.NewPostgresStore(f.pool)
	if err != nil {
		t.Fatal(err)
	}
	binding := adesync.Binding{ServerID: "owned-server", CredentialVersion: coordinates.Version}
	readback := func() {
		profile, status := "owned-profile", ade.ProfileStatus("assigned")
		devices := make([]ade.Device, 0, len(serials))
		for _, serial := range serials {
			devices = append(devices, ade.Device{SerialNumber: serial, ProfileUUID: &profile, ProfileStatus: &status})
		}
		if replay != "" {
			// The client revalidates prepared custody through f.pool before
			// each exchange. Fetch before BeginSync holds its only connection.
			page, e := client.FetchDevices(f.ctx, "")
			if e != nil {
				t.Fatal(e)
			}
			devices, _, _, _ = page.Snapshot()
		}
		tx, e := store.BeginSync(f.ctx, binding)
		if e != nil {
			t.Fatal(e)
		}
		defer tx.Close(f.ctx)
		if e = tx.Reset(f.ctx); e != nil {
			t.Fatal(e)
		}
		if e = tx.Apply(f.ctx, devices, time.Now()); e != nil {
			t.Fatal(e)
		}
		if e = tx.Commit(f.ctx, adesync.Cursor{Value: "owned-readback", ObservedAt: time.Now()}); e != nil {
			t.Fatal(e)
		}
	}
	readback()
	target := adesync.Target{Platform: "macos", Major: 27}
	if replay != "" {
		target.Platform = "ios"
	}
	if err = store.PutDefinedProfile(f.ctx, binding, "owned-profile", target, ade.ProfileDefinition{ProfileName: "Fixture", AwaitDeviceConfigured: replay != ""}); err != nil {
		t.Fatal(err)
	}
	assigner, err := adesync.New(client, store, binding, "https://control.example.invalid")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = assigner.Assign(f.ctx, "owned-profile", serials); err != nil {
		t.Fatal(err)
	}
	readback()
	return &ownedADEAssignment{custody: custody, config: config, store: store, binding: binding, coordinates: coordinates}
}

func seedOwnedIssuedADEUntil(t *testing.T, graph *ownedCheckinGraph, expiry time.Time) *ownedADEAssignment {
	t.Helper()
	seeded := seedOwnedADEAssignment(t, graph, expiry)
	seedOwnedIssuedBridge(t, graph, seeded, graph.f.cert)
	return seeded
}

// seedOwnedIssuedBridge records the reserved and issued ADE bridge for the
// issued identity of cert, for SERIAL on the fixture channel, against the
// current assignment evidence. The same storage precondition as above.
func seedOwnedIssuedBridge(t *testing.T, graph *ownedCheckinGraph, seeded *ownedADEAssignment, cert *x509.Certificate) {
	t.Helper()
	seedOwnedIssuedBridgeForSerial(t, graph, seeded, cert, "SERIAL")
}

func seedOwnedIssuedBridgeForSerial(t *testing.T, graph *ownedCheckinGraph, seeded *ownedADEAssignment, cert *x509.Certificate, serial string) {
	t.Helper()
	f, s := graph.f, graph.service
	binding, coordinates := seeded.binding, seeded.coordinates
	prepared, err := s.credentials.Prepare(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer prepared.Close()
	tx, err := f.pool.BeginTx(f.ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(f.ctx) }()
	if err = prepared.CompareResources(f.ctx, tx); err != nil {
		t.Fatal(err)
	}
	evidence, err := adesync.ReadBridgeAssignment(f.ctx, tx, binding, serial, "owned-profile")
	if err != nil {
		t.Fatal(err)
	}
	signer := sha256.Sum256(cert.Raw)
	var challenge []byte
	var reserved, deadline time.Time
	if err = tx.QueryRow(f.ctx, `SELECT p.challenge_sha256,p.issued_at,p.issued_at+interval '15 minutes' FROM mdm_issued_profile_identities i JOIN mdm_issued_profile_rights p USING(challenge_sha256) WHERE i.certificate_sha256=$1`, signer[:]).Scan(&challenge, &reserved, &deadline); err != nil {
		t.Fatal(err)
	}
	if _, err = f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_scep_challenges SET expires_at=$2 WHERE digest=$1`, challenge, deadline); err != nil {
		t.Fatal(err)
	}
	proof := sha256.Sum256([]byte("explicit persisted MachineInfo precondition, not VerifiedClaims"))
	if _, err = tx.Exec(f.ctx, `INSERT INTO mdm_ade_profile_provenance(challenge_sha256,server_id,credential_reference,credential_version,intended_profile_uuid,serial_number,claimed_udid,signer_policy_id,machineinfo_sha256,machineinfo_signer_sha256,machineinfo_anchor_sha256,machineinfo_metadata,rights_mask,reserved_at,pending_deadline) VALUES($1,'owned-server','postgres:mdm-ade-token',$2,'owned-profile',$7,$3,'brewmdm.ade.machineinfo.signed-claim-lineage.v1',$4,$4,$4,'{}',8191,$5,$6)`, challenge, coordinates.Version, f.channel, proof[:], reserved, deadline, serial); err != nil {
		t.Fatal(err)
	}
	for revision := 1; revision <= 2; revision++ {
		kind := "reserved"
		var certificate []byte
		var previous *int
		if revision == 2 {
			kind = "issued"
			certificate = signer[:]
			n := 1
			previous = &n
		}
		if _, err = tx.Exec(f.ctx, `INSERT INTO mdm_ade_bridge_events(challenge_sha256,revision,previous_revision,kind,state,initial_certificate_sha256,current_certificate_sha256,occurred_at) VALUES($1,$2,$3,$4,'reserved',$5,$5,$6)`, challenge, revision, previous, kind, certificate, reserved); err != nil {
			t.Fatal(err)
		}
		if _, err = tx.Exec(f.ctx, `INSERT INTO mdm_ade_bridge_admissions(challenge_sha256,revision,envelope_revision,credential_expires_at,receipt_id,baseline_receipt_id,readback_receipt_id,assignment_intent_id,assignment_receipt_id,sync_started_at,sync_completed_at,checked_at)
 SELECT $1,$2,e.envelope_revision,$3,$4,$5,h.receipt_id,a.intent_id,r.assignment_receipt_id,$6,$7,clock_timestamp()
 FROM instance_dek_envelopes e JOIN mdm_ade_bridge_readbacks h ON h.server_id='owned-server' AND h.serial_number=$8 JOIN mdm_ade_profile_assignments a ON a.server_id=h.server_id AND a.serial_number=h.serial_number AND a.profile_uuid='owned-profile' JOIN mdm_ade_bridge_assignment_receipts r ON r.intent_id=a.intent_id AND r.serial_number=a.serial_number WHERE e.singleton`, challenge, revision, prepared.Facts().ExpiresAt, evidence.ReceiptID, evidence.BaselineReceiptID, evidence.SyncStartedAt, evidence.SyncCompletedAt, serial); err != nil {
			t.Fatal(err)
		}
		if revision == 1 {
			_, err = tx.Exec(f.ctx, `INSERT INTO mdm_ade_enrolment_bridges(challenge_sha256,server_id,serial_number,claimed_udid,revision,state,updated_at) VALUES($1,'owned-server',$4,$2,1,'reserved',$3)`, challenge, f.channel, reserved, serial)
		} else {
			_, err = tx.Exec(f.ctx, `UPDATE mdm_ade_enrolment_bridges SET revision=2,initial_certificate_sha256=$2,current_certificate_sha256=$2 WHERE challenge_sha256=$1`, challenge, signer[:])
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	if err = tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
}

func TestOwnedAuthenticateRawAndActualProducers(t *testing.T) {
	t.Parallel()
	t.Run("enrolment-information-refresh", testEnrolmentInformationRefresh)
	t.Run("enrolment-information-user-channels", testEnrolmentInformationUserChannels)
	for _, reuse := range []bool{false, true} {
		t.Run(map[bool]string{false: "new-UUID", true: "reused-disabled-UUID"}[reuse], func(t *testing.T) {
			graph := newOwnedCheckinGraph(t)
			f := graph.f
			seedOwnedIssuedADE(t, graph)
			var retained uuid.UUID
			var prior *uuid.UUID
			if reuse {
				retained = uuid.New()
				if _, err := f.h.ApplicationPool().Exec(f.ctx, `INSERT INTO mdm_devices(device_channel_id) VALUES($1)`, f.channel); err != nil {
					t.Fatal(err)
				}
				if _, err := f.h.ApplicationPool().Exec(f.ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type) VALUES($1,$2,$2,'device')`, retained, f.channel); err != nil {
					t.Fatal(err)
				}
				if err := f.pool.QueryRow(f.ctx, `SELECT authentication_generation FROM mdm_devices WHERE device_channel_id=$1`, f.channel).Scan(&prior); err != nil {
					t.Fatal(err)
				}
			}
			// NanoMDM's DTO cannot distinguish this present-empty scalar from absence.
			// The original signed bytes MUST reach the core before binding/generation.
			invalid := map[string]any{"MessageType": "Authenticate", "UDID": f.channel, "SerialNumber": ""}
			requireSignedStatus(f.ctx, t, graph.transport, invalid, 503)
			var unchanged bool
			if err := f.pool.QueryRow(f.ctx, `SELECT b.revision=2 AND NOT EXISTS(SELECT 1 FROM mdm_ade_bridge_authentications WHERE challenge_sha256=b.challenge_sha256) AND (SELECT device_channel_id IS NULL FROM mdm_scep_identities WHERE certificate_sha256=b.initial_certificate_sha256) FROM mdm_ade_enrolment_bridges b WHERE claimed_udid=$1`, f.channel).Scan(&unchanged); err != nil || !unchanged {
				t.Fatal("invalid original RAW mutated authority", err)
			}
			requireSignedStatus(f.ctx, t, graph.transport, map[string]any{"MessageType": "Authenticate", "UDID": f.channel}, 200)
			var generation, history uuid.UUID
			var serial *string
			if err := f.pool.QueryRow(f.ctx, `SELECT d.authentication_generation,h.authentication_generation,d.serial_number FROM mdm_devices d JOIN mdm_ade_bridge_authentications h USING(device_channel_id) WHERE d.device_channel_id=$1`, f.channel).Scan(&generation, &history, &serial); err != nil || generation == uuid.Nil || history != generation || prior != nil && generation == *prior || serial != nil {
				t.Fatal("native producer H/absence witness mismatch", err)
			}
			message := raceToken(t, f.channel, "actual-producer")
			message.UnlockToken = []byte("actual-producer-unlock")
			requireSignedStatus(f.ctx, t, graph.transport, message, 200)
			var id, actual uuid.UUID
			if err := f.pool.QueryRow(f.ctx, `SELECT e.id,b.actual_enrolment_id FROM mdm_enrolments e JOIN mdm_ade_enrolment_bridges b ON b.device_channel_id=e.device_channel_id WHERE e.normalised_id=$1 AND e.enabled AND b.state='active'`, f.channel).Scan(&id, &actual); err != nil || id != actual || reuse && id != retained {
				t.Fatal("actual returned/reused UUID did not activate atomically", err)
			}
			// Same-signer active retry must not rotate/disable/clear escrow.
			requireSignedStatus(f.ctx, t, graph.transport, map[string]any{"MessageType": "Authenticate", "UDID": f.channel}, 200)
			var same bool
			if err := f.pool.QueryRow(f.ctx, `SELECT d.authentication_generation=$2 AND e.id=$3 AND e.enabled AND EXISTS(SELECT 1 FROM mdm_device_escrow WHERE device_channel_id=$1 AND token_kind='unlock') FROM mdm_devices d JOIN mdm_enrolments e USING(device_channel_id) WHERE d.device_channel_id=$1`, f.channel, generation, id).Scan(&same); err != nil || !same {
				t.Fatal("active retry destructively changed lifecycle", err)
			}
			if f.pool.Stat().CanceledAcquireCount() != 0 {
				t.Fatal("held native producer reacquired pool")
			}
		})
	}
}
