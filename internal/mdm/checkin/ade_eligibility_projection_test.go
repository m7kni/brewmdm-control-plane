package checkin

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

// BMC-0330: mdm_enrolments.ade is projected from the ADE bridge ledger by the
// database, never written by the application role.

func readADEBit(ctx context.Context, t *testing.T, graph *ownedCheckinGraph) (uuid.UUID, bool) {
	t.Helper()
	var id uuid.UUID
	var bit bool
	if err := graph.f.h.MigrationPool().QueryRow(ctx, `SELECT id,ade FROM mdm_enrolments WHERE normalised_id=$1`, graph.f.channel).Scan(&id, &bit); err != nil {
		t.Fatal(err)
	}
	return id, bit
}

func readTargetADE(ctx context.Context, t *testing.T, graph *ownedCheckinGraph, id uuid.UUID) bool {
	t.Helper()
	var bit bool
	if err := graph.f.h.ApplicationPool().QueryRow(ctx, `SELECT ade FROM mdm_enrolment_validation_target WHERE enrolment_id=$1`, id).Scan(&bit); err != nil {
		t.Fatal(err)
	}
	return bit
}

func requirePrivilegeDenied(t *testing.T, err error, what string) {
	t.Helper()
	var pg *pgconn.PgError
	if !errors.As(err, &pg) || pg.Code != "42501" {
		t.Fatalf("%s: want insufficient_privilege, got %v", what, err)
	}
}

func TestADEEnrolmentThroughProductionProducerProjectsEligibility(t *testing.T) {
	t.Parallel()
	graph := newOwnedCheckinGraph(t)
	f := graph.f
	seedOwnedIssuedADE(t, graph)
	ctx, cancel := context.WithTimeout(f.ctx, 30*time.Second)
	defer cancel()
	requireSignedStatus(ctx, t, graph.transport, map[string]any{"MessageType": "Authenticate", "UDID": f.channel}, 200)
	token := raceToken(t, f.channel, "ade-bit")
	requireSignedStatus(ctx, t, graph.transport, token, 200)
	id, bit := readADEBit(ctx, t, graph)
	if !bit || !readTargetADE(ctx, t, graph, id) {
		t.Fatal("ADE activation through the production producer did not project ade=true")
	}
	var active bool
	if err := f.h.MigrationPool().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_ade_enrolment_bridges WHERE actual_enrolment_id=$1 AND state='active')`, id).Scan(&active); err != nil || !active {
		t.Fatal("bridge not active for the projected enrolment", err)
	}
	// Active-signer retries keep the generation, so they keep the bit.
	requireSignedStatus(ctx, t, graph.transport, map[string]any{"MessageType": "Authenticate", "UDID": f.channel}, 200)
	requireSignedStatus(ctx, t, graph.transport, raceToken(t, f.channel, "ade-bit-repeat"), 200)
	if _, bit = readADEBit(ctx, t, graph); !bit {
		t.Fatal("active retry cleared ade")
	}
	// Any Authenticate rotates the generation through this production query;
	// ADE provenance does not survive into the next generation.
	if _, err := mdmdb.New(f.h.ApplicationPool()).RotateMDMAuthenticationGeneration(ctx, f.channel); err != nil {
		t.Fatal(err)
	}
	if _, bit = readADEBit(ctx, t, graph); bit || readTargetADE(ctx, t, graph, id) {
		t.Fatal("generation rotation left ade=true")
	}
}

func TestNonADEEnrolmentThroughProductionProducerStaysIneligible(t *testing.T) {
	t.Parallel()
	graph := newOwnedCheckinGraph(t)
	f := graph.f
	ctx, cancel := context.WithTimeout(f.ctx, 30*time.Second)
	defer cancel()
	requireSignedStatus(ctx, t, graph.transport, raceAuthenticate(f.channel), 200)
	requireSignedStatus(ctx, t, graph.transport, raceToken(t, f.channel, "manual-bit"), 200)
	id, bit := readADEBit(ctx, t, graph)
	if bit || readTargetADE(ctx, t, graph, id) {
		t.Fatal("non-ADE enrolment projected ade=true")
	}
}

// A stale H generation cannot project eligibility: the projection declines,
// the producer's exact postimage refuses, and the activation rolls back.
func TestADEActivationAfterGenerationChangeCannotProjectEligibility(t *testing.T) {
	t.Parallel()
	graph := newOwnedCheckinGraph(t)
	f := graph.f
	seedOwnedIssuedADE(t, graph)
	ctx, cancel := context.WithTimeout(f.ctx, 30*time.Second)
	defer cancel()
	requireSignedStatus(ctx, t, graph.transport, map[string]any{"MessageType": "Authenticate", "UDID": f.channel}, 200)
	if _, err := mdmdb.New(f.h.ApplicationPool()).RotateMDMAuthenticationGeneration(ctx, f.channel); err != nil {
		t.Fatal(err)
	}
	// The handler degrades a failed TokenUpdate to an empty 200 for device
	// retry semantics, so the committed state is the observable.
	requireSignedStatus(ctx, t, graph.transport, raceToken(t, f.channel, "stale-generation"), 200)
	var state string
	var ade bool
	if err := f.h.MigrationPool().QueryRow(ctx, `SELECT b.state,COALESCE((SELECT bool_or(ade) FROM mdm_enrolments WHERE device_channel_id=$1),false) FROM mdm_ade_enrolment_bridges b WHERE b.claimed_udid=$1`, f.channel).Scan(&state, &ade); err != nil {
		t.Fatal(err)
	}
	if state != "authenticated" || ade {
		t.Fatalf("stale activation state=%s ade=%v", state, ade)
	}
}

// An incomplete forged ledger cannot claim ADE: a bridge driven to active
// without its admission transcript fails the deferred history check at commit
// and takes the projected bit with it. Inside the transaction the projection
// already declines a stale authentication generation. This does not cover a
// forged but complete ledger: the application role is the ledger's producer,
// so the bit is exactly as trustworthy as the ledger the app writes.
func TestForgedBridgeActivationCannotProjectEligibility(t *testing.T) {
	t.Parallel()
	for _, stale := range []bool{false, true} {
		t.Run(map[bool]string{false: "current-generation", true: "stale-generation"}[stale], func(t *testing.T) {
			graph := newOwnedCheckinGraph(t)
			f := graph.f
			seedOwnedIssuedADE(t, graph)
			ctx, cancel := context.WithTimeout(f.ctx, 30*time.Second)
			defer cancel()
			app := f.h.ApplicationPool()
			enrolment := uuid.New()
			if _, err := app.Exec(ctx, `INSERT INTO mdm_devices(device_channel_id) VALUES($1)`, f.channel); err != nil {
				t.Fatal(err)
			}
			if _, err := app.Exec(ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type) VALUES($1,$2,$2,'device')`, enrolment, f.channel); err != nil {
				t.Fatal(err)
			}
			requireSignedStatus(ctx, t, graph.transport, map[string]any{"MessageType": "Authenticate", "UDID": f.channel}, 200)
			tx, err := app.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(ctx) }()
			if stale {
				if _, err = mdmdb.New(tx).RotateMDMAuthenticationGeneration(ctx, f.channel); err != nil {
					t.Fatal(err)
				}
			}
			var challenge []byte
			var revision int64
			if err = tx.QueryRow(ctx, `SELECT challenge_sha256,revision FROM mdm_ade_enrolment_bridges WHERE claimed_udid=$1 AND state='authenticated'`, f.channel).Scan(&challenge, &revision); err != nil {
				t.Fatal(err)
			}
			if _, err = tx.Exec(ctx, `INSERT INTO mdm_ade_bridge_events(challenge_sha256,revision,previous_revision,kind,state,initial_certificate_sha256,current_certificate_sha256,device_channel_id,actual_enrolment_id,occurred_at)
 SELECT challenge_sha256,revision+1,revision,'activated','active',initial_certificate_sha256,current_certificate_sha256,device_channel_id,$2,updated_at FROM mdm_ade_enrolment_bridges WHERE challenge_sha256=$1`, challenge, enrolment); err != nil {
				t.Fatal(err)
			}
			if _, err = tx.Exec(ctx, `UPDATE mdm_ade_enrolment_bridges SET revision=revision+1,state='active',actual_enrolment_id=$2 WHERE challenge_sha256=$1 AND revision=$3`, challenge, enrolment, revision); err != nil {
				t.Fatal(err)
			}
			var tentative bool
			if err = tx.QueryRow(ctx, `SELECT ade FROM mdm_enrolments WHERE id=$1`, enrolment).Scan(&tentative); err != nil {
				t.Fatal(err)
			}
			// Current generation: the trigger projects tentatively and only the
			// deferred ledger history check refuses it. Stale: it never projects.
			if tentative == stale {
				t.Fatalf("tentative in-transaction ade=%v with stale=%v", tentative, stale)
			}
			if err = tx.Commit(ctx); err == nil {
				t.Fatal("forged activation without admission evidence committed")
			}
			if _, bit := readADEBit(ctx, t, graph); bit {
				t.Fatal("forged activation projected ade=true")
			}
		})
	}
}

// The application role holds no INSERT or UPDATE privilege on ade and cannot
// invoke the projection functions; every other enrolment column stays insertable.
func TestApplicationRoleCannotWriteADEEligibility(t *testing.T) {
	t.Parallel()
	graph := newOwnedCheckinGraph(t)
	f := graph.f
	ctx, cancel := context.WithTimeout(f.ctx, 30*time.Second)
	defer cancel()
	app := f.h.ApplicationPool()
	if _, err := app.Exec(ctx, `INSERT INTO mdm_devices(device_channel_id) VALUES($1)`, f.channel); err != nil {
		t.Fatal(err)
	}
	id := uuid.New()
	_, err := app.Exec(ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,ade) VALUES($1,$2,$2,'device',true)`, id, f.channel)
	requirePrivilegeDenied(t, err, "application INSERT of ade=true")
	_, err = app.Exec(ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,ade) VALUES($1,$2,$2,'device',false)`, id, f.channel)
	requirePrivilegeDenied(t, err, "application INSERT naming ade")
	if _, err = app.Exec(ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,user_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,checked_out,token_update_tally,last_seen_at,access_rights,server_capabilities,supervised,ddm_declarations_token,ddm_client_capabilities,created_at,updated_at)
 VALUES($1,$2,$2,NULL,'device',NULL,NULL,NULL,false,false,0,clock_timestamp(),'[]','[]',NULL,NULL,'{}',clock_timestamp(),clock_timestamp())`, id, f.channel); err != nil {
		t.Fatalf("application INSERT of every non-ade column refused: %v", err)
	}
	_, err = app.Exec(ctx, `UPDATE mdm_enrolments SET ade=true WHERE id=$1`, id)
	requirePrivilegeDenied(t, err, "application UPDATE of ade")
	// Synthetic owner seed: a marked row cannot be retyped away from a plain
	// device enrolment through the application's enrolment_type grant.
	if _, err = f.h.MigrationPool().Exec(ctx, `UPDATE mdm_enrolments SET ade=true WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
	_, err = app.Exec(ctx, `UPDATE mdm_enrolments SET enrolment_type='user-enrollment-device' WHERE id=$1`, id)
	var pg *pgconn.PgError
	if !errors.As(err, &pg) || pg.Code != "23514" || pg.ConstraintName != "mdm_enrolments_ade_device_check" {
		t.Fatalf("application retype of an ade=true enrolment: want mdm_enrolments_ade_device_check violation, got %v", err)
	}
	if _, err = f.h.MigrationPool().Exec(ctx, `UPDATE mdm_enrolments SET ade=false WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
	for _, function := range []string{"project_mdm_ade_enrolment_activation", "clear_mdm_ade_enrolment_projection"} {
		_, err = app.Exec(ctx, `SELECT `+function+`()`)
		requirePrivilegeDenied(t, err, "application call of "+function)
	}
	var insert, update, execute bool
	if err = f.h.MigrationPool().QueryRow(ctx, `SELECT has_column_privilege('brewmdm_app','mdm_enrolments','ade','INSERT'),has_column_privilege('brewmdm_app','mdm_enrolments','ade','UPDATE'),
 has_function_privilege('brewmdm_app','project_mdm_ade_enrolment_activation()','EXECUTE') OR has_function_privilege('brewmdm_app','clear_mdm_ade_enrolment_projection()','EXECUTE')`).Scan(&insert, &update, &execute); err != nil {
		t.Fatal(err)
	}
	if insert || update || execute {
		t.Fatalf("application privileges insert=%v update=%v execute=%v", insert, update, execute)
	}
	if _, bit := readADEBit(ctx, t, graph); bit {
		t.Fatal("application role wrote ade")
	}
}
