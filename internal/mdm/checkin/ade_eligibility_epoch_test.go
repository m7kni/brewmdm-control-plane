package checkin

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrolmentlife"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/onboarding"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// BMC-0133.01: mdm_enrolments.ade belongs to one enrolment epoch, the
// enrolment an active ADE bridge activated in the device's current
// authentication generation. Owner retirement, a checkout and a superseding
// ADE enrolment end that epoch: the bit clears at once, and nothing from the
// ended epoch sets it again. Each step runs through a production owner on the
// application role; the issued identities and bridges are the same storage
// preconditions as seedOwnedIssuedADE.

type refusingProfileSigner struct{}

func (refusingProfileSigner) Sign(context.Context, []byte) ([]byte, error) {
	return nil, errors.New("the retirement fixture signs no profile")
}

// adeRetirementService is the production ADE Owner retirement service on the
// check-in fixture pool, bound to the same bridge core. Retirement reads no
// signer, push custody or profile URL; they satisfy the constructor only.
func adeRetirementService(t *testing.T, graph *ownedCheckinGraph) *enrolmentlife.Service {
	t.Helper()
	custody, err := onboarding.NewPostgresCustody(graph.f.pool, graph.f.manager)
	if err != nil {
		t.Fatal(err)
	}
	service, err := enrolmentlife.NewADE(enrolmentlife.Config{Pool: graph.f.pool, Audit: audit.NewPostgresAppender(), Custody: custody, Signer: refusingProfileSigner{}, SigningChain: []*x509.Certificate{graph.f.cert}, Topic: "com.apple.mgmt.synthetic-retirement"}, graph.service.adeCore)
	if err != nil {
		t.Fatal(err)
	}
	return service
}

// adeOwnerRetirement is a fresh Owner session's retirement request for
// target, written through the application role.
func adeOwnerRetirement(ctx context.Context, t *testing.T, graph *ownedCheckinGraph, target uuid.UUID) enrolmentlife.RetirementRequest {
	t.Helper()
	owner, session := uuid.New(), uuid.New()
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
 INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, []any{owner}},
		{`INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',sha256($3),sha256($4),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '2 hours')`, []any{session, owner, []byte(session.String()), []byte(owner.String())}},
	} {
		if _, err := graph.f.h.ApplicationPool().Exec(ctx, statement.sql, statement.args...); err != nil {
			t.Fatal(err)
		}
	}
	testdb.SignIn(ctx, t, graph.f.h.ApplicationPool(), session)
	key, fingerprint := enrolmentlife.Digests(uuid.NewString(), &target)
	return enrolmentlife.RetirementRequest{IssueRequest: enrolmentlife.IssueRequest{OwnerUserID: owner, SessionID: session, IdempotencyDigest: key, RequestFingerprint: fingerprint}, EnrolmentID: target}
}

func bridgeStateFor(ctx context.Context, t *testing.T, graph *ownedCheckinGraph, signer *x509.Certificate) string {
	t.Helper()
	var state string
	if err := graph.f.h.MigrationPool().QueryRow(ctx, `SELECT b.state FROM mdm_ade_enrolment_bridges b JOIN mdm_issued_profile_identities i USING(challenge_sha256) WHERE i.certificate_sha256=sha256($1::bytea)`, signer.Raw).Scan(&state); err != nil {
		t.Fatal(err)
	}
	return state
}

// Owner retirement of an active ADE enrolment ends its epoch: the bit clears
// in the retirement transaction, not at a later Authenticate, and the retired
// signer's TokenUpdate and Authenticate cannot set it again.
func TestADEOwnerRetirementEndsEligibilityEpoch(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	graph, _, id := activeADEBridge(ctx, t)
	generation := adeGeneration(ctx, t, graph)
	if _, err := adeRetirementService(t, graph).Retire(ctx, adeOwnerRetirement(ctx, t, graph, id)); err != nil {
		t.Fatalf("Owner retirement of the active ADE enrolment: %v", err)
	}
	var checkedOut bool
	if err := graph.f.h.MigrationPool().QueryRow(ctx, `SELECT checked_out FROM mdm_enrolments WHERE id=$1`, id).Scan(&checkedOut); err != nil || !checkedOut {
		t.Fatal("retirement precondition: the enrolment is checked out", err)
	}
	if adeBridgeState(ctx, t, graph) != "retired" || adeGeneration(ctx, t, graph) != generation {
		t.Fatal("retirement precondition: bridge retired without a new Authenticate")
	}
	if _, bit := readADEBit(ctx, t, graph); bit || readTargetADE(ctx, t, graph, id) {
		t.Fatal("a retired ADE enrolment kept ade=true")
	}
	for _, message := range []any{raceToken(t, graph.f.channel, "retired-token"), map[string]any{"MessageType": "Authenticate", "UDID": graph.f.channel}, raceToken(t, graph.f.channel, "retired-token-repeat")} {
		if reply := runSignedCheckin(ctx, graph.transport, message); reply.err != nil {
			t.Fatal(reply.err)
		}
	}
	if channelADE(ctx, t, graph) || adeBridgeState(ctx, t, graph) != "retired" {
		t.Fatal("the retired epoch's signer set ade=true again")
	}
}

// A checkout ends the epoch whichever owner writes it: the application role's
// checkout columns and the ADE terminal owner's signed checkout both clear
// the bit on the row they check out, and the still-active signer's TokenUpdate
// cannot revive it.
func TestADECheckoutEndsEligibilityEpoch(t *testing.T) {
	t.Parallel()
	t.Run("application-checkout", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
		defer cancel()
		graph, _, id := activeADEBridge(ctx, t)
		if _, err := graph.f.h.ApplicationPool().Exec(ctx, `UPDATE mdm_enrolments SET enabled=false,checked_out=true,token_update_tally=0,topic=NULL,push_magic=NULL,token_hex=NULL WHERE id=$1`, id); err != nil {
			t.Fatal(err)
		}
		if _, bit := readADEBit(ctx, t, graph); bit || readTargetADE(ctx, t, graph, id) {
			t.Fatal("a checked-out ADE enrolment kept ade=true")
		}
		if reply := runSignedCheckin(ctx, graph.transport, raceToken(t, graph.f.channel, "checked-out-token")); reply.err != nil {
			t.Fatal(reply.err)
		}
		if channelADE(ctx, t, graph) {
			t.Fatal("the checked-out epoch's signer set ade=true again")
		}
	})
	t.Run("terminal-owner-checkout", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
		defer cancel()
		graph, _, id := activeADEBridge(ctx, t)
		tx, err := graph.f.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		if _, err = graph.service.adeCore.CheckOut(ctx, tx, graph.f.cert.Raw, graph.f.channel); err != nil {
			t.Fatalf("ADE terminal checkout: %v", err)
		}
		var state string
		var checkedOut, bit bool
		if err = tx.QueryRow(ctx, `SELECT b.state,e.checked_out,e.ade FROM mdm_ade_enrolment_bridges b JOIN mdm_enrolments e ON e.id=$1 WHERE b.claimed_udid=$2`, id, graph.f.channel).Scan(&state, &checkedOut, &bit); err != nil {
			t.Fatal(err)
		}
		if state != "checked-out" || !checkedOut {
			t.Fatalf("checkout precondition: bridge=%s checked_out=%v", state, checkedOut)
		}
		if bit {
			t.Fatal("the ADE terminal checkout left ade=true")
		}
	})
}

// A superseding ADE enrolment of the same device ends the prior epoch. The
// superseded signer's TokenUpdate cannot set the bit again; the successor's
// own activation is the one that sets it, for its own epoch. When the channel
// is retired between the successor's Authenticate and TokenUpdate, the
// successor cannot set it either; the unretired run is the control that the
// same sequence otherwise projects ade=true.
func TestADESupersededAndRetiredEpochsCannotSetEligibility(t *testing.T) {
	t.Parallel()
	for _, retire := range []bool{false, true} {
		t.Run(map[bool]string{false: "successor-activates", true: "retired-before-activation"}[retire], func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
			defer cancel()
			graph, seeded, id := activeADEBridge(ctx, t)
			successor, certificate := issuedSignerTransport(t, graph.f.h, graph.server)
			seedOwnedIssuedBridge(t, graph, seeded, certificate)
			requireSignedStatus(ctx, t, successor, map[string]any{"MessageType": "Authenticate", "UDID": graph.f.channel}, 200)
			if bridgeStateFor(ctx, t, graph, graph.f.cert) != "superseded" || bridgeStateFor(ctx, t, graph, certificate) != "authenticated" {
				t.Fatal("supersede precondition")
			}
			if channelADE(ctx, t, graph) {
				t.Fatal("a superseded ADE epoch kept ade=true")
			}
			if reply := runSignedCheckin(ctx, graph.transport, raceToken(t, graph.f.channel, "superseded-token")); reply.err != nil {
				t.Fatal(reply.err)
			}
			if channelADE(ctx, t, graph) || bridgeStateFor(ctx, t, graph, graph.f.cert) != "superseded" {
				t.Fatal("the superseded epoch's signer set ade=true again")
			}
			if retire {
				if _, err := adeRetirementService(t, graph).Retire(ctx, adeOwnerRetirement(ctx, t, graph, id)); err != nil {
					t.Fatalf("Owner retirement between Authenticate and TokenUpdate: %v", err)
				}
				if bridgeStateFor(ctx, t, graph, certificate) != "retired" {
					t.Fatal("retirement precondition: the successor bridge is retired")
				}
			}
			if reply := runSignedCheckin(ctx, successor, raceToken(t, graph.f.channel, "successor-token")); reply.err != nil {
				t.Fatal(reply.err)
			}
			if retire {
				if channelADE(ctx, t, graph) || bridgeStateFor(ctx, t, graph, certificate) != "retired" {
					t.Fatal("activation against a retired enrolment set ade=true")
				}
				return
			}
			if bridgeStateFor(ctx, t, graph, certificate) != "active" {
				t.Fatal("control: the successor did not activate")
			}
			if _, bit := readADEBit(ctx, t, graph); !bit {
				t.Fatal("control: the successor's own activation did not set ade=true")
			}
		})
	}
}

// The application role cannot call either epoch-end function.
func TestApplicationRoleCannotInvokeADEEpochEnd(t *testing.T) {
	t.Parallel()
	graph := newOwnedCheckinGraph(t)
	ctx, cancel := context.WithTimeout(graph.f.ctx, 30*time.Second)
	defer cancel()
	app := graph.f.h.ApplicationPool()
	for _, function := range []string{"clear_mdm_ade_eligibility_on_checkout", "clear_mdm_ade_eligibility_on_bridge_end"} {
		_, err := app.Exec(ctx, `SELECT `+function+`()`)
		requirePrivilegeDenied(t, err, "application call of "+function)
		var execute bool
		if err = app.QueryRow(ctx, `SELECT has_function_privilege('brewmdm_app',$1||'()','EXECUTE')`, function).Scan(&execute); err != nil || execute {
			t.Fatal("application EXECUTE on "+function, err)
		}
	}
}

// The fragment 1038 one-off clears a bit an ended epoch kept before the
// fragment applied, and keeps the bit of a live epoch. Each ended case
// recreates the pre-1038 state by switching off what 1038 adds.
func TestADEEpochEndReconciliationClearsEndedEpochs(t *testing.T) {
	t.Parallel()
	raw := currentCheckinFragments(t)["000000001038_mdm_ade_eligibility_epoch_end.sql"]
	if raw == nil {
		t.Fatal("fragment 1038 is absent")
	}
	start := bytes.Index(raw.Data, []byte("UPDATE mdm_enrolments enrolment SET ade=false"))
	end := bytes.Index(raw.Data[max(start, 0):], []byte(";\n"))
	if start < 0 || end < 0 {
		t.Fatal("fragment 1038 reconciliation is absent")
	}
	reconcile := string(raw.Data[start : start+end+1])
	for _, tc := range []struct {
		name string
		end  func(context.Context, *testing.T, *ownedCheckinGraph, *ownedADEAssignment, uuid.UUID)
		keep bool
	}{
		{"live-epoch", func(context.Context, *testing.T, *ownedCheckinGraph, *ownedADEAssignment, uuid.UUID) {}, true},
		{"checked-out-epoch", func(ctx context.Context, t *testing.T, graph *ownedCheckinGraph, _ *ownedADEAssignment, id uuid.UUID) {
			owner := graph.f.h.MigrationPool()
			if _, err := owner.Exec(ctx, `ALTER TABLE mdm_enrolments DROP CONSTRAINT mdm_enrolments_ade_epoch_check; ALTER TABLE mdm_enrolments DISABLE TRIGGER mdm_ade_eligibility_checkout`); err != nil {
				t.Fatal(err)
			}
			if _, err := graph.f.h.ApplicationPool().Exec(ctx, `UPDATE mdm_enrolments SET enabled=false,checked_out=true,token_update_tally=0,topic=NULL,push_magic=NULL,token_hex=NULL WHERE id=$1`, id); err != nil {
				t.Fatal(err)
			}
		}, false},
		{"superseded-epoch", func(ctx context.Context, t *testing.T, graph *ownedCheckinGraph, seeded *ownedADEAssignment, _ uuid.UUID) {
			owner := graph.f.h.MigrationPool()
			if _, err := owner.Exec(ctx, `ALTER TABLE mdm_ade_enrolment_bridges DISABLE TRIGGER mdm_ade_eligibility_bridge_end; ALTER TABLE mdm_devices DISABLE TRIGGER mdm_ade_enrolment_generation_clear`); err != nil {
				t.Fatal(err)
			}
			successor, certificate := issuedSignerTransport(t, graph.f.h, graph.server)
			seedOwnedIssuedBridge(t, graph, seeded, certificate)
			requireSignedStatus(ctx, t, successor, map[string]any{"MessageType": "Authenticate", "UDID": graph.f.channel}, 200)
			if bridgeStateFor(ctx, t, graph, graph.f.cert) != "superseded" {
				t.Fatal("supersede precondition")
			}
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
			defer cancel()
			graph, seeded, id := activeADEBridge(ctx, t)
			tc.end(ctx, t, graph, seeded, id)
			if _, bit := readADEBit(ctx, t, graph); !bit {
				t.Fatal("precondition: without fragment 1038's clears the ended epoch keeps ade=true")
			}
			if _, err := graph.f.h.MigrationPool().Exec(ctx, reconcile); err != nil {
				t.Fatal("re-run the fragment 1038 reconciliation", err)
			}
			if _, bit := readADEBit(ctx, t, graph); bit != tc.keep {
				t.Fatalf("after the reconciliation ade=%v, want %v", bit, tc.keep)
			}
		})
	}
}

// BMC-0133.01: a superseding ADE Authenticate also
// starts a new authentication generation, so the fragment 1033 generation
// clear masks the fragment 1038 bridge-end trigger on this path. With the
// generation clear disabled, the bridge-end trigger alone must clear the
// superseded epoch's bit.
func TestADEBridgeEndTriggerAloneClearsSupersededEpoch(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	graph, seeded, id := activeADEBridge(ctx, t)
	admin := graph.f.h.AdminPool()
	if _, err := admin.Exec(ctx, `ALTER TABLE mdm_devices DISABLE TRIGGER mdm_ade_enrolment_generation_clear`); err != nil {
		t.Fatal(err)
	}
	var enabled string
	if err := admin.QueryRow(ctx, `SELECT tgenabled FROM pg_trigger WHERE tgrelid='mdm_devices'::regclass AND tgname='mdm_ade_enrolment_generation_clear'`).Scan(&enabled); err != nil || enabled != "D" {
		t.Fatal("precondition: the generation clear is disabled", enabled, err)
	}
	if err := admin.QueryRow(ctx, `SELECT tgenabled FROM pg_trigger WHERE tgrelid='mdm_ade_enrolment_bridges'::regclass AND tgname='mdm_ade_eligibility_bridge_end'`).Scan(&enabled); err != nil || enabled != "O" {
		t.Fatal("precondition: the bridge-end trigger is enabled", enabled, err)
	}
	generation := adeGeneration(ctx, t, graph)
	successor, certificate := issuedSignerTransport(t, graph.f.h, graph.server)
	seedOwnedIssuedBridge(t, graph, seeded, certificate)
	requireSignedStatus(ctx, t, successor, map[string]any{"MessageType": "Authenticate", "UDID": graph.f.channel}, 200)
	if bridgeStateFor(ctx, t, graph, graph.f.cert) != "superseded" || bridgeStateFor(ctx, t, graph, certificate) != "authenticated" {
		t.Fatal("supersede precondition")
	}
	// The path would fire the generation clear if it were enabled.
	if adeGeneration(ctx, t, graph) == generation {
		t.Fatal("precondition: the superseding Authenticate starts a new authentication generation")
	}
	var checkedOut bool
	if err := graph.f.h.MigrationPool().QueryRow(ctx, `SELECT checked_out FROM mdm_enrolments WHERE id=$1`, id).Scan(&checkedOut); err != nil || checkedOut {
		t.Fatal("precondition: supersede does not check the enrolment out, so the checkout clear does not fire", err)
	}
	if readTargetADE(ctx, t, graph, id) || channelADE(ctx, t, graph) {
		t.Fatal("the bridge-end trigger alone left ade=true on the superseded epoch")
	}
}
