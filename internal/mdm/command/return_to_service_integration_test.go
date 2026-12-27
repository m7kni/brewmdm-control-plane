//go:build !no_testdb

package command

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/micromdm/plist"

	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestReturnToServiceQueueNeverDeliversPlainErase(t *testing.T) {
	t.Parallel()
	h := startCommandSchema(t)
	ctx := t.Context()
	for _, tc := range []struct {
		name        string
		materialise func(t *testing.T, id string) SecretMaterialiser
		otherTarget bool
	}{
		{name: "missing materialiser"},
		{name: "ordinary erase instead", materialise: func(t *testing.T, id string) SecretMaterialiser {
			return &recordingMaterialiser{body: syntheticRTSErase(t, id, nil)}
		}},
		{name: "return to service missing Wi-Fi", materialise: func(t *testing.T, id string) SecretMaterialiser {
			return &recordingMaterialiser{body: syntheticRTSErase(t, id, map[string]any{"Enabled": true})}
		}},
		{name: "return to service for another command", materialise: func(t *testing.T, _ string) SecretMaterialiser {
			return &recordingMaterialiser{body: syntheticRTSErase(t, uuid.NewString(), syntheticRTSWiFi())}
		}},
		{name: "return to service for another enrolment", otherTarget: true, materialise: func(t *testing.T, id string) SecretMaterialiser {
			return &recordingMaterialiser{body: syntheticRTSErase(t, id, syntheticRTSWiFi())}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			enrolment, id := seedQueuedRTSErase(ctx, t, h)
			if tc.otherTarget {
				enrolment = seedQueueEnrolment(ctx, t, h, "other-erase-target")
				if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state)
					SELECT $1,$2,id,1,'queued' FROM mdm_commands WHERE command_uuid=$3`, uuid.New(), enrolment, id); err != nil {
					t.Fatal(err)
				}
			}
			queue := NewPostgresQueue(h.ApplicationPool())
			if tc.materialise != nil {
				queue.WithSecretMaterialiser(tc.materialise(t, id))
			}
			reply, err := queue.ReportAndNext(ctx, enrolment, Result{Status: "Idle"})
			if err != nil {
				t.Fatal(err)
			}
			if reply.Command != nil || len(reply.Body) != 0 {
				t.Fatal("Return to Service intent emitted a command without the exact enabled Return to Service body")
			}
			var parked, alarm bool
			err = h.ApplicationPool().QueryRow(ctx, `SELECT q.state='parked' AND q.park_reason=$2, EXISTS (
				SELECT 1 FROM mdm_command_queue_alarms a WHERE a.queue_id=q.id AND a.alarm_kind=$2)
				FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE c.command_uuid=$1 AND q.enrolment_id=$3`, id, SecretParkReason, enrolment).Scan(&parked, &alarm)
			if err != nil || !parked || !alarm {
				t.Fatalf("Return to Service park=%t alarm=%t err=%v", parked, alarm, err)
			}
		})
	}

	ordinary := seedQueueEnrolment(ctx, t, h, "ordinary-erase-fixture")
	id := uuid.NewString()
	body := syntheticRTSErase(t, id, nil)
	if _, err := h.ApplicationPool().Exec(ctx, `WITH command AS (
		INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at)
		VALUES($1,$2,'EraseDevice',$3,clock_timestamp()+interval '1 day') RETURNING id)
		INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state)
		SELECT $4,$5,id,1,'queued' FROM command`, uuid.New(), id, body, uuid.New(), ordinary); err != nil {
		t.Fatal(err)
	}
	reply, err := NewPostgresQueue(h.ApplicationPool()).ReportAndNext(ctx, ordinary, Result{Status: "Idle"})
	if err != nil || reply.Command == nil || reply.Command.UUID != id || !bytes.Equal(reply.Body, body) {
		t.Fatalf("ordinary erase was not delivered unchanged: %v", err)
	}
}

type rtsPreparationFunc func(context.Context, pgx.Tx, SecretDelivery) ([]byte, error)

func (f rtsPreparationFunc) Materialise(ctx context.Context, tx pgx.Tx, d SecretDelivery) ([]byte, error) {
	return f(ctx, tx, d)
}

func TestReturnToServiceQueueRollsBackRejectedPreparation(t *testing.T) {
	t.Parallel()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	index := slices.IndexFunc(source.Steps, func(step appschema.Step) bool { return step.ID == "276" })
	if index < 1 || source.Steps[index-1].ID != "275" {
		t.Fatal("missing profile return transition 275 to 276")
	}
	h := testdb.StartWithSchema(t, fingerprinttest.SnapshotSource(t, source, index))
	// Retain the original escrow savepoint proof on the schema where it is
	// legal. Recheck those outcomes after upgrade, then stage the actual
	// profile delivery transition for each refusal on the current schema.
	var retained []func(*testing.T)
	t.Run("predecessor", func(t *testing.T) { exerciseRejectedRTS(t, h, true, &retained) })
	fingerprinttest.Apply(t.Context(), t, h, source)
	for _, verify := range retained {
		verify(t)
	}
	exerciseRejectedRTS(t, h, false, nil)
}

// Schema 275 permits profile escrow but predates the assignment join and
// scope functions in the queue selector. Start at the production savepoint
// on that snapshot. Exercise the full poll after upgrading.
func rejectPredecessorRTS(t *testing.T, h *testdb.Harness, enrolment uuid.UUID, id string, materialiser SecretMaterialiser) error {
	t.Helper()
	ctx := t.Context()
	tx, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	d := SecretDelivery{EnrolmentID: enrolment, CommandUUID: id}
	if err := tx.QueryRow(ctx, `SELECT q.id,c.id,c.request_type FROM mdm_enrolment_queue q
		JOIN mdm_commands c ON c.id=q.command_id
		WHERE q.enrolment_id=$1 AND c.command_uuid=$2 AND q.state='queued' FOR UPDATE OF q`,
		enrolment, id).Scan(&d.QueueID, &d.CommandID, &d.RequestType); err != nil {
		t.Fatal(err)
	}
	body, refusal := materialiseReturnToService(ctx, tx, materialiser, d, nil)
	if len(body) != 0 || refusal == nil {
		t.Fatal("predecessor preparation returned a body or accepted the erase")
	}
	var escrow bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_rts_successor_bootstrap_escrow e
		JOIN mdm_rts_successor_handoffs h ON h.id=e.handoff_id WHERE h.command_id=$1)`, d.CommandID).Scan(&escrow); err != nil || escrow {
		t.Fatalf("escrow survived preparation savepoint: escrow=%t err=%v", escrow, err)
	}
	if !errors.Is(refusal, ErrSecretUnavailable) {
		return refusal
	}
	if err := parkSecretUnavailable(ctx, tx, pgconv.UUID(d.QueueID), time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	return nil
}

func exerciseRejectedRTS(t *testing.T, h *testdb.Harness, legacy bool, retained *[]func(*testing.T)) {
	t.Helper()
	const privateCause = "synthetic-private-rts-preparation-value"
	for _, tc := range []struct {
		name string
		err  error
		park bool
	}{
		{"permanent refusal", ErrSecretUnavailable, true},
		{"unsafe wire body", nil, true},
		{"retryable failure with private cause", errors.New(privateCause), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			enrolment, id := seedProfileQueue(ctx, t, h, legacy)
			plainErase := syntheticRTSErase(t, id, nil)
			staged := false
			materialiser := rtsPreparationFunc(func(ctx context.Context, tx pgx.Tx, d SecretDelivery) ([]byte, error) {
				if !legacy {
					tag, err := tx.Exec(ctx, `UPDATE mdm_rts_successor_handoffs h SET state='delivered',delivered_at=clock_timestamp(),successor_challenge_sha256=r.challenge_sha256
					FROM mdm_profile_issuance_receipts r WHERE h.command_id=$1 AND h.profile_issuance_id=r.id AND h.state='queued'`, d.CommandID)
					if err != nil || tag.RowsAffected() != 1 {
						t.Fatalf("stage profile delivery: rows=%d err=%v", tag.RowsAffected(), err)
					}
					staged = true
					return plainErase, tc.err
				}
				tag, err := tx.Exec(ctx, `INSERT INTO mdm_rts_successor_bootstrap_escrow(handoff_id,dek_generation,aad_version,nonce,ciphertext,tag,created_at)
					SELECT id,1,1,$2,$3,$4,clock_timestamp() FROM mdm_rts_successor_handoffs WHERE command_id=$1`,
					d.CommandID, make([]byte, 12), []byte{1}, make([]byte, 16))
				if err != nil || tag.RowsAffected() != 1 {
					t.Fatalf("stage synthetic escrow: rows=%d err=%v", tag.RowsAffected(), err)
				}
				staged = true
				return plainErase, tc.err
			})
			var err error
			if legacy {
				err = rejectPredecessorRTS(t, h, enrolment, id, materialiser)
			} else {
				queue := NewPostgresQueue(h.ApplicationPool()).WithSecretMaterialiser(materialiser)
				var reply Reply
				reply, err = queue.ReportAndNext(ctx, enrolment, Result{Status: "Idle"})
				if reply.Command != nil || len(reply.Body) != 0 {
					t.Fatal("rejected RTS preparation emitted a response")
				}
			}
			if !staged {
				t.Fatal("preparation was not exercised")
			}
			if (err == nil) != tc.park || (!tc.park && !errors.Is(err, errReturnToServiceDelivery)) {
				t.Fatalf("unexpected RTS preparation error: error=%t park=%t", err != nil, tc.park)
			}
			if err != nil && strings.Contains(err.Error(), privateCause) {
				t.Fatal("a private materialiser error escaped the delivery boundary")
			}
			verify := func(t *testing.T) {
				t.Helper()
				var escrow, alarm, untouched bool
				var state string
				err := h.ApplicationPool().QueryRow(t.Context(), `SELECT
				EXISTS(SELECT 1 FROM mdm_rts_successor_bootstrap_escrow e WHERE e.handoff_id=h.id),
				EXISTS(SELECT 1 FROM mdm_command_queue_alarms a WHERE a.queue_id=q.id AND a.alarm_kind=$2), q.state,
                h.state='queued' AND h.successor_challenge_sha256 IS NULL AND h.delivered_at IS NULL
				FROM mdm_rts_successor_handoffs h JOIN mdm_commands c ON c.id=h.command_id
				JOIN mdm_enrolment_queue q ON q.command_id=c.id WHERE c.command_uuid=$1`, id, SecretParkReason).Scan(&escrow, &alarm, &state, &untouched)
				if !untouched {
					t.Fatalf("profile delivery escaped savepoint: %v", err)
				}
				wantState := "queued"
				if tc.park {
					wantState = "parked"
				}
				if err != nil || escrow || alarm != tc.park || state != wantState {
					t.Fatalf("refusal committed escrow=%t alarm=%t state=%q err=%v; want no escrow, alarm=%t state=%q", escrow, alarm, state, err, tc.park, wantState)
				}
			}
			verify(t)
			if legacy {
				*retained = append(*retained, verify)
			}
		})
	}
}

func TestReturnToServiceQueueDoesNotKeepReplyContent(t *testing.T) {
	t.Parallel()
	h := startCommandSchema(t)
	ctx := t.Context()
	enrolment, id := seedQueuedRTSErase(ctx, t, h)
	body := syntheticRTSErase(t, id, syntheticRTSWiFi())
	queue := NewPostgresQueue(h.ApplicationPool()).WithSecretMaterialiser(&recordingMaterialiser{body: body})
	first, err := queue.ReportAndNext(ctx, enrolment, Result{Status: "Idle"})
	if err != nil || first.Command == nil || first.Command.UUID != id {
		t.Fatalf("Return to Service command was not selected: %v", err)
	}
	// Feed a synthetic error string, not a known plist secret key. A device
	// can echo material in arbitrary reply content, not just in documented keys.
	canary := "synthetic-rts-wifi-material"
	raw, err := plist.Marshal(map[string]any{"Status": "Error", "CommandUUID": id, "ErrorChain": []any{map[string]any{"LocalizedDescription": canary}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = queue.ReportAndNext(ctx, enrolment, Result{Status: "Error", CommandUUID: id, Raw: raw}); err != nil {
		t.Fatal(err)
	}
	var latest, history []byte
	var state string
	if err = h.ApplicationPool().QueryRow(ctx, `SELECT r.raw_payload,h.raw_payload,q.state
		FROM mdm_commands c JOIN mdm_enrolment_queue q ON q.command_id=c.id
		JOIN mdm_command_results r ON r.queue_id=q.id JOIN mdm_command_result_history h ON h.queue_id=q.id
		WHERE c.command_uuid=$1`, id).Scan(&latest, &history, &state); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(latest, []byte(canary)) || bytes.Contains(history, []byte(canary)) {
		t.Fatal("Return to Service reply material reached durable results")
	}
	if state != "failed" || !bytes.Equal(first.Body, body) || bytes.Contains(first.Command.Raw, []byte("<key>ReturnToService</key>")) {
		t.Fatal("expected exact Return to Service body on the wire only, and failed status retained")
	}
}

func syntheticRTSWiFi() map[string]any {
	return map[string]any{"Enabled": true, "WiFiProfileData": []byte("synthetic-rts-wifi-material")}
}

func syntheticRTSErase(t *testing.T, id string, rts map[string]any) []byte {
	t.Helper()
	command := map[string]any{"RequestType": "EraseDevice"}
	if rts != nil {
		command["ReturnToService"] = rts
	}
	body, err := plist.Marshal(map[string]any{"CommandUUID": id, "Command": command})
	if err != nil {
		t.Fatal(err)
	}
	return body
}

// The handoff is an existing schema input, not a synthetic authorisation
// shortcut in the producer. This exercises delivery for any handoff mode;
// a profile-mode row needs no unrelated Apple custody fixtures.
func seedQueuedRTSErase(ctx context.Context, t *testing.T, h *testdb.Harness) (uuid.UUID, string) {
	t.Helper()
	return seedProfileQueue(ctx, t, h, false)
}

func seedProfileQueue(ctx context.Context, t *testing.T, h *testdb.Harness, legacy bool) (uuid.UUID, string) {
	t.Helper()
	channel := "rts-queue-fixture-" + uuid.NewString()
	enrolment := seedQueueEnrolment(ctx, t, h, channel)
	generation, profile, actor, handoff, commandID, queueID := uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New()
	id := uuid.NewString()
	if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_devices SET platform='ios',model_family='iPhone',operating_system='iOS',os_version='27.0',authentication_generation=$2 WHERE device_channel_id=$1`, channel, generation); err != nil {
		t.Fatal(err)
	}
	tx, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	exec := func(statement string, args ...any) {
		t.Helper()
		if tag, err := tx.Exec(ctx, statement, args...); err != nil || tag.RowsAffected() != 1 {
			t.Fatalf("queue fixture rows=%d err=%v", tag.RowsAffected(), err)
		}
	}
	if legacy {
		// The 275 snapshot predates assignment storage and role evidence.
		exec(`INSERT INTO users(id,role,state) VALUES($1,'owner','active')`, actor)
	} else {
		exec(`WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
 INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, actor)
	}
	exec(`INSERT INTO mdm_scep_identities(certificate_sha256,certificate_der,expires_at,device_channel_id) VALUES(sha256(convert_to($1,'UTF8')),convert_to($1,'UTF8'),clock_timestamp()+interval '1 day',$1)`, channel)
	exec(`INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,raw_profile,raw_sha256,payload_types,source)
		VALUES($1,'test.example.rts.wifi',$1,$2,sha256($2),ARRAY['com.apple.wifi.managed'],'raw_upload')`, profile, []byte("synthetic-rts-wifi-material"))
	exec(`INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES($1,$2,'EraseDevice',$3,clock_timestamp()+interval '1 day')`, commandID, id, syntheticRTSErase(t, id, nil))
	exec(`INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state) VALUES($1,$2,$3,1,'queued')`, queueID, enrolment, commandID)
	if !legacy {
		// Use the normal application writer. The receipt, issued rights and
		// challenge share the exact issuance time and 15-minute deadline.
		receipt := uuid.New()
		exec(`INSERT INTO mdm_scep_challenges(digest,expires_at) VALUES(sha256(uuid_send($1)),now()+interval '15 minutes')`, receipt)
		exec(`INSERT INTO mdm_issued_profile_rights(challenge_sha256,rights_mask,issued_at) VALUES(sha256(uuid_send($1)),8191,now())`, receipt)
		exec(`INSERT INTO mdm_profile_issuance_receipts(id,idempotency_digest,actor_user_id,request_fingerprint,challenge_sha256,profile_uuid,mdm_uuid,scep_uuid,profile_sha256,access_rights,issued_at,expires_at)
            VALUES($1,sha256(uuid_send($2)),$3,sha256(uuid_send($4)),sha256(uuid_send($1)),gen_random_uuid(),gen_random_uuid(),gen_random_uuid(),sha256(uuid_send($5)),8191,now(),now()+interval '15 minutes')`, receipt, handoff, actor, commandID, uuid.New())
		exec(`INSERT INTO mdm_rts_successor_handoffs(id,command_id,mode,predecessor_enrolment_id,device_channel_id,
            predecessor_authentication_generation,predecessor_certificate_sha256,wifi_profile_id,wifi_profile_sha256,
            successor_rights_mask,approved_by,approved_session_id,created_at,expires_at,profile_issuance_id)
            SELECT $1,$2,'profile',$3,$4::text,$5,sha256(convert_to($4,'UTF8')),p.id,p.raw_sha256,r.access_rights,$7,$8,r.issued_at,r.expires_at,r.id
            FROM mdm_profiles p CROSS JOIN mdm_profile_issuance_receipts r WHERE p.id=$6 AND r.id=$9`, handoff, commandID, enrolment, channel, generation, profile, actor, uuid.New(), receipt)
	} else {
		exec(`INSERT INTO mdm_rts_successor_handoffs(id,command_id,mode,predecessor_enrolment_id,device_channel_id,
		predecessor_authentication_generation,predecessor_certificate_sha256,wifi_profile_id,wifi_profile_sha256,
		successor_rights_mask,approved_by,approved_session_id,created_at,expires_at)
		SELECT $1,$2,'profile',$3,$4::text,$5,sha256(convert_to($4,'UTF8')),p.id,p.raw_sha256,8,$7,$8,now(),now()+interval '1 day'
		FROM mdm_profiles p WHERE p.id=$6`, handoff, commandID, enrolment, channel, generation, profile, actor, uuid.New())
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	return enrolment, id
}

func TestClosedReturnToServiceReleasesHandoff(t *testing.T) {
	for _, state := range []string{"queued", "delivered"} {
		t.Run(state, func(t *testing.T) {
			ctx := t.Context()
			h := startCommandSchema(t)
			enrolment, wire := seedQueuedRTSErase(ctx, t, h)
			if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_commands c SET requested_by_user_id=h.approved_by,request_authority='native_owner' FROM mdm_rts_successor_handoffs h WHERE h.command_id=c.id AND c.command_uuid=$1`, wire); err != nil {
				t.Fatal(err)
			}
			if state == "delivered" {
				if _, err := h.ApplicationPool().Exec(ctx, `WITH delivered AS (
 UPDATE mdm_rts_successor_handoffs h SET state='delivered',delivered_at=clock_timestamp(),successor_challenge_sha256=r.challenge_sha256
 FROM mdm_profile_issuance_receipts r WHERE h.predecessor_enrolment_id=$1 AND h.profile_issuance_id=r.id AND h.state='queued' RETURNING h.command_id)
 UPDATE mdm_enrolment_queue q SET state='in_flight',attempts=1,sent_at=clock_timestamp() FROM delivered d WHERE d.command_id=q.command_id`, enrolment); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := h.MigrationPool().Exec(ctx, `UPDATE users SET state='disabled',disabled_at=now() WHERE id IN (SELECT approved_by FROM mdm_rts_successor_handoffs)`); err != nil {
				t.Fatal(err)
			}
			q := NewPostgresQueue(h.ApplicationPool())
			if r, err := q.ReportAndNext(ctx, enrolment, Result{Status: "Idle"}); err != nil || r.Command != nil {
				t.Fatalf("closed erase: %v", err)
			}
			var released bool
			if err := h.ApplicationPool().QueryRow(ctx, `SELECT h.state='revoked' AND h.terminal_at IS NOT NULL AND q.closed_reason='requester-ended' FROM mdm_rts_successor_handoffs h JOIN mdm_enrolment_queue q USING(command_id) WHERE q.enrolment_id=$1`, enrolment).Scan(&released); err != nil || !released {
				t.Fatalf("handoff released=%t: %v", released, err)
			}
		})
	}
}
