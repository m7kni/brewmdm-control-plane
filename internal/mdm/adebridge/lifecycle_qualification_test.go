package adebridge

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb/rolefixture"
)

func TestCoreRenewalAttachmentPrecondition(t *testing.T) {
	t.Parallel()
	f, id := activePrecondition(t)
	der := successorDER(t, time.Hour)
	successor := sha256.Sum256(der)
	tx, err := f.lifecycleTx()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(f.ctx) }()
	m, err := f.core.Renew(f.ctx, tx, f.der, der)
	if err != nil {
		t.Fatal(err)
	}
	if err = f.core.RecheckMaintenance(f.ctx, tx, m); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	// Current ADE availability is not active MDM authority. Preserve custody
	// history/FKs while removing only the mutable configuration projection.
	if _, err = f.h.MigrationPool().Exec(f.ctx, `DELETE FROM mdm_instance_credentials WHERE credential_kind='ade-token'`); err != nil {
		t.Fatal(err)
	}
	tx, err = f.lifecycleTx()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(f.ctx) }()
	// NON-DECODER stage precondition: the eventual raw guard must independently
	// validate serial presence/duplicates/mixed channels before this helper.
	attached, err := f.core.attachRenewalLocked(f.ctx, tx, successor, "UDID")
	if err != nil {
		t.Fatalf("qualified renewal attachment refused: %v", err)
	}
	if err = f.core.RecheckMaintenance(f.ctx, tx, attached); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	tx, err = f.lifecycleTx()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(f.ctx) }()
	if err = f.core.RecheckActive(f.ctx, tx, successor, "UDID"); err != nil {
		t.Fatal(err)
	}
	if err = f.core.RecheckActive(f.ctx, tx, f.certificate, "UDID"); err == nil {
		t.Fatal("predecessor remained current after attachment")
	}
	_ = tx.Rollback(f.ctx)
	tx, err = f.lifecycleTx()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(f.ctx) }()
	if err = mdmboundary.ArchiveIssuedRights(f.ctx, tx, "UDID", time.Now()); err != nil {
		t.Fatalf("single current association no longer archives exactly one row: %v", err)
	}
	var archived int
	if err = tx.QueryRow(f.ctx, `SELECT count(*) FROM mdm_issued_access_rights_archive WHERE enrolment_id=$1`, id).Scan(&archived); err != nil || archived != 1 {
		t.Fatalf("archive count %d %v", archived, err)
	}
	_ = tx.Rollback(f.ctx)
	if f.pool.Stat().CanceledAcquireCount() != 0 {
		t.Fatal("maintenance reacquired the held sole connection")
	}
}

func TestCoreRenewalCheckOutBothOrders(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"renewal-first", "checkout-first"} {
		t.Run(name, func(t *testing.T) {
			f, id := activePrecondition(t)
			if name == "renewal-first" {
				tx, err := f.lifecycleTx()
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = tx.Rollback(f.ctx) }()
				m, err := f.core.Renew(f.ctx, tx, f.der, successorDER(t, time.Hour))
				if err != nil {
					t.Fatal(err)
				}
				if err = f.core.RecheckMaintenance(f.ctx, tx, m); err != nil {
					t.Fatal(err)
				}
				if err = tx.Commit(f.ctx); err != nil {
					t.Fatal(err)
				}
			}
			tx, err := f.lifecycleTx()
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(f.ctx) }()
			m, err := f.core.CheckOut(f.ctx, tx, f.der, "UDID")
			if err != nil {
				t.Fatal(err)
			}
			if err = f.core.RecheckMaintenance(f.ctx, tx, m); err != nil {
				t.Fatal(err)
			}
			if err = tx.Commit(f.ctx); err != nil {
				t.Fatal(err)
			}
			var enabled, checked bool
			var actual uuid.UUID
			if err = f.pool.QueryRow(f.ctx, `SELECT n.enabled,n.checked_out,b.actual_enrolment_id FROM mdm_enrolments n JOIN mdm_ade_enrolment_bridges b ON b.actual_enrolment_id=n.id WHERE n.id=$1`, id).Scan(&enabled, &checked, &actual); err != nil || enabled || !checked || actual != id {
				t.Fatalf("checkout did not preserve exact historical UUID: %v", err)
			}
			after, err := f.lifecycleTx()
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = after.Rollback(f.ctx) }()
			if out, e := f.core.Renew(f.ctx, after, f.der, successorDER(t, time.Hour)); e == nil || out != nil {
				t.Fatal("terminal lineage renewed/reactivated")
			}
		})
	}
}

func TestCoreLifecycleAuthorityConjunction(t *testing.T) {
	t.Parallel()
	f, id := activePrecondition(t)
	for _, name := range []string{"generation", "rights", "disabled-actual-row", "revocation", "valid"} {
		t.Run(name, func(t *testing.T) {
			tx, err := f.lifecycleTx()
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(f.ctx) }()
			switch name {
			case "generation":
				_, err = tx.Exec(f.ctx, `UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id='UDID'`)
			case "rights":
				_, err = tx.Exec(f.ctx, `DELETE FROM mdm_issued_access_rights WHERE enrolment_id=$1`, id)
				if err == nil {
					_, err = tx.Exec(f.ctx, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask,issued_at) VALUES($1,1,clock_timestamp())`, id)
				}
			case "disabled-actual-row":
				_, err = tx.Exec(f.ctx, `UPDATE mdm_enrolments SET enabled=false,topic=NULL,push_magic=NULL,token_hex=NULL,token_update_tally=0 WHERE id=$1`, id)
			case "revocation":
				_, err = tx.Exec(f.ctx, `UPDATE mdm_scep_identities SET revoked_at=clock_timestamp() WHERE certificate_sha256=$1`, f.certificate[:])
			}
			if err != nil {
				t.Fatal(err)
			}
			err = f.core.RecheckActive(f.ctx, tx, f.certificate, "UDID")
			if name == "valid" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil {
				t.Fatal("incomplete active conjunction admitted")
			}
		})
	}
}

func TestCoreActivationRejectsUnattachedSigner(t *testing.T) {
	t.Parallel()
	f := authenticatedPrecondition(t)
	p, err := f.preparation.Prepare(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	tx, err := f.lifecycleTx()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(f.ctx) }()
	actual := tokenPrecondition(t, f, tx, false)
	if err = f.core.Activate(f.ctx, tx, p, f.certificate, "UDID", actual); err != nil {
		t.Fatal(err)
	}
	// An additional same-challenge identity is a persisted STORAGE precondition,
	// not accepted renewal or an attached signer. Even while the original
	// initial postimage still matches, Activate must check its supplied signer.
	der := successorDER(t, time.Hour)
	digest := sha256.Sum256(der)
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(f.ctx, `INSERT INTO mdm_scep_identities(certificate_sha256,certificate_der,expires_at) VALUES($1,$2,$3)`, digest[:], der, cert.NotAfter); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(f.ctx, `INSERT INTO mdm_issued_profile_identities(certificate_sha256,challenge_sha256) VALUES($1,$2)`, digest[:], f.challenge[:]); err != nil {
		t.Fatal(err)
	}
	if err = f.core.Activate(f.ctx, tx, p, digest, "UDID", actual); err == nil {
		t.Fatal("unattached same-challenge signer accepted through in-flight initial recheck")
	}
}

func TestCoreActivationRechecksInitialClassification(t *testing.T) {
	t.Parallel()
	f := authenticatedPrecondition(t)
	for _, name := range []string{"active-tail", "renew-entry", "maintenance-tail"} {
		t.Run(name, func(t *testing.T) {
			p, err := f.preparation.Prepare(f.ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer p.Close()
			// The real prefix and native INSERT/UPDATE RETURNING producer are
			// unchanged. This is a public-core transaction, not an HTTP grant.
			tx, err := f.lifecycleTx()
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(f.ctx) }()
			id := tokenPrecondition(t, f, tx, false)
			if err = f.core.Activate(f.ctx, tx, p, f.certificate, "UDID", uuid.New()); err == nil {
				t.Fatal("candidate/foreign UUID substituted for actual returned UUID")
			}
			if err = f.core.Activate(f.ctx, tx, p, f.certificate, "UDID", id); err != nil {
				t.Fatal(err)
			}
			// SQL now says active, but its original initial operation is sticky.
			p.Close()
			switch name {
			case "active-tail":
				if err = f.core.RecheckActive(f.ctx, tx, f.certificate, "UDID"); err == nil {
					t.Fatal("own active write evaded original initial prepared authority")
				}
			case "renew-entry":
				der := successorDER(t, time.Hour)
				digest := sha256.Sum256(der)
				m, renewErr := f.core.Renew(f.ctx, tx, f.der, der)
				if renewErr == nil {
					if m == nil {
						t.Fatal("renewal succeeded without provisional operation")
					}
					// Observe the complete original counterexample before failing,
					// rather than infer it merely from the successful entry call.
					tailErr := f.core.RecheckMaintenance(f.ctx, tx, m)
					t.Fatalf("Renew admitted remembered initial with closed preparation; maintenance tail=%v", tailErr)
				}
				if m != nil {
					t.Fatal("refused renewal returned a maintenance object")
				}
				var revision, effects int
				var state string
				var actual uuid.UUID
				if err = tx.QueryRow(f.ctx, `SELECT revision,state,actual_enrolment_id,
				 (SELECT count(*) FROM mdm_scep_identities WHERE certificate_sha256=$2)
				 +(SELECT count(*) FROM mdm_issued_profile_identities WHERE certificate_sha256=$2)
				 +(SELECT count(*) FROM mdm_ade_bridge_renewals WHERE successor_certificate_sha256=$2)
				 FROM mdm_ade_enrolment_bridges WHERE challenge_sha256=$1`, f.challenge[:], digest[:]).Scan(&revision, &state, &actual, &effects); err != nil {
					t.Fatal(err)
				}
				if revision != 4 || state != "active" || actual != id || effects != 0 {
					t.Fatalf("renewal refusal changed initial postimage or wrote successor rows: %d %s %s effects=%d", revision, state, actual, effects)
				}
			case "maintenance-tail":
				// A second PUBLIC path obtains a genuine Maintenance object after
				// the initial write. The tail must refuse it independently of the
				// Renew entry guard; no forged handle or learned postimage.
				m, checkoutErr := f.core.CheckOut(f.ctx, tx, f.der, "UDID")
				if checkoutErr != nil || m == nil {
					t.Fatalf("maintenance-tail precondition: %v", checkoutErr)
				}
				if err = f.core.RecheckMaintenance(f.ctx, tx, m); err == nil {
					t.Fatal("maintenance tail accepted remembered initial with closed preparation")
				}
			}
			if err = tx.Rollback(f.ctx); err != nil {
				t.Fatal(err)
			}
			var revision, enrolments, renewals int
			var state string
			var actual *uuid.UUID
			if err = f.pool.QueryRow(f.ctx, `SELECT revision,state,actual_enrolment_id,
			 (SELECT count(*) FROM mdm_enrolments),(SELECT count(*) FROM mdm_ade_bridge_renewals)
			 FROM mdm_ade_enrolment_bridges WHERE challenge_sha256=$1`, f.challenge[:]).Scan(&revision, &state, &actual, &enrolments, &renewals); err != nil {
				t.Fatal(err)
			}
			if revision != 3 || state != "authenticated" || actual != nil || enrolments != 0 || renewals != 0 {
				t.Fatalf("refusal/rollback escaped original committed precondition: %d %s %v enrolments=%d renewals=%d", revision, state, actual, enrolments, renewals)
			}
		})
	}
}

func TestCoreMaintenanceIsNotAnOuterCommitGrant(t *testing.T) {
	t.Parallel()
	f, _ := activePrecondition(t)
	der := successorDER(t, time.Hour)
	digest := sha256.Sum256(der)
	tx, err := f.lifecycleTx()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(f.ctx) }()
	m, err := f.core.Renew(f.ctx, tx, f.der, der)
	if err != nil {
		t.Fatal(err)
	}
	copied := &Maintenance{owner: m, core: m.core, ctx: m.ctx, tx: m.tx, kind: m.kind, origin: m.origin, before: m.before, expected: m.expected}
	if err = f.core.RecheckMaintenance(f.ctx, tx, copied); err == nil {
		t.Fatal("copied private operation accepted")
	}
	if err = f.core.RecheckMaintenance(f.ctx, tx, m); err != nil {
		t.Fatal(err)
	}
	if err = tx.Rollback(f.ctx); err != nil {
		t.Fatal(err)
	}
	var exists bool
	if err = f.pool.QueryRow(f.ctx, `SELECT EXISTS(SELECT 1 FROM mdm_scep_identities WHERE certificate_sha256=$1) OR EXISTS(SELECT 1 FROM mdm_ade_bridge_renewals WHERE successor_certificate_sha256=$1)`, digest[:]).Scan(&exists); err != nil || exists {
		t.Fatalf("provisional result escaped rollback: %v %v", exists, err)
	}
	other, err := f.lifecycleTx()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = other.Rollback(f.ctx) }()
	if err = f.core.RecheckMaintenance(f.ctx, other, m); err == nil {
		t.Fatal("closed foreign-transaction handle became a grant")
	}
}

func TestCoreMaintenanceFinalExpiry(t *testing.T) {
	t.Parallel()
	f, _ := activePrecondition(t)
	der := successorDER(t, 3*time.Second)
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := f.lifecycleTx()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(f.ctx) }()
	m, err := f.core.Renew(f.ctx, tx, f.der, der)
	if err != nil {
		t.Fatal(err)
	}
	// Deferred shape succeeds; actual final time must still veto a certificate
	// that expired AFTER successful provisional renewal DML.
	if _, err = tx.Exec(f.ctx, `SET CONSTRAINTS ALL IMMEDIATE`); err != nil {
		t.Fatal(err)
	}
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	expired := false
	for !expired {
		select {
		case <-ticker.C:
			var now time.Time
			if err = tx.QueryRow(f.ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
				t.Fatal(err)
			}
			expired = !now.Before(certificate.NotAfter)
		case <-f.ctx.Done():
			t.Fatal("final expiry wait timed out")
		}
	}
	if err = f.core.RecheckMaintenance(f.ctx, tx, m); err == nil {
		t.Fatal("expired successor passed the post-flush maintenance tail")
	}
}

func TestCoreLifecycleAuthorityChangesAcrossChannelWait(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"generation", "certificate-expiry"} {
		t.Run(name, func(t *testing.T) {
			f := newIssuedFixture(t)
			if name == "certificate-expiry" {
				f.der = successorDER(t, 15*time.Second)
				f.certificate = sha256.Sum256(f.der)
			}
			f = authenticatedFromIssued(t, f)
			// Promote only a persisted active precondition; this test is not Authenticate
			// or an activation owner/output proof. Use the actual core Activate separately.
			p, err := f.preparation.Prepare(f.ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer p.Close()
			seed, err := f.lifecycleTx()
			if err != nil {
				t.Fatal(err)
			}
			id := tokenPrecondition(t, f, seed, false)
			if err = f.core.Activate(f.ctx, seed, p, f.certificate, "UDID", id); err != nil {
				t.Fatal(err)
			}
			if err = f.core.RecheckInitial(f.ctx, seed, p, f.challenge); err != nil {
				t.Fatal(err)
			}
			if err = seed.Commit(f.ctx); err != nil {
				t.Fatal(err)
			}
			blocker, err := f.h.ApplicationPool().BeginTx(f.ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = blocker.Rollback(f.ctx) }()
			if err = mdmboundary.LockDeviceChannel(f.ctx, blocker, "UDID"); err != nil {
				t.Fatal(err)
			}
			tx, err := f.pool.BeginTx(f.ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(f.ctx) }()
			var pid int32
			if err = tx.QueryRow(f.ctx, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
				t.Fatal(err)
			}
			der := successorDER(t, time.Hour)
			done := make(chan struct{})
			var result *Maintenance
			var operationError error
			waitCtx, cancel := context.WithCancel(f.ctx)
			defer cancel()
			go func() {
				defer close(done)
				if operationError = mdmboundary.LockDeviceChannel(waitCtx, tx, "UDID"); operationError == nil {
					operationError = mdmboundary.LockProfileLineage(waitCtx, tx, f.challenge[:])
				}
				if operationError == nil {
					result, operationError = f.core.Renew(waitCtx, tx, f.der, der)
				}
			}()
			defer func() { cancel(); _ = blocker.Rollback(f.ctx); <-done }()
			ticker := time.NewTicker(10 * time.Millisecond)
			defer ticker.Stop()
			waiting := false
			for !waiting {
				select {
				case <-done:
					t.Fatalf("no actual channel wait: %v", operationError)
				case <-f.ctx.Done():
					t.Fatal("channel wait timeout")
				case <-ticker.C:
					if err = f.h.AdminPool().QueryRow(f.ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE pid=$1 AND wait_event_type='Lock' AND wait_event='advisory')`, pid).Scan(&waiting); err != nil {
						t.Fatal(err)
					}
				}
			}
			if name == "generation" {
				if _, err = blocker.Exec(f.ctx, `UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id='UDID'`); err != nil {
					t.Fatal(err)
				}
			} else {
				cert, e := x509.ParseCertificate(f.der)
				if e != nil {
					t.Fatal(e)
				}
				var now time.Time
				if err = blocker.QueryRow(f.ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil || !now.Before(cert.NotAfter) {
					t.Fatal("certificate expired before observed channel wait")
				}
				expired := false
				for !expired {
					select {
					case <-ticker.C:
						if err = blocker.QueryRow(f.ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
							t.Fatal(err)
						}
						expired = !now.Before(cert.NotAfter)
					case <-f.ctx.Done():
						t.Fatal("real expiry wait timeout")
					}
				}
			}
			if err = blocker.Commit(f.ctx); err != nil {
				t.Fatal(err)
			}
			select {
			case <-done:
			case <-f.ctx.Done():
				t.Fatal("renewal did not finish after lock release")
			}
			if operationError == nil || result != nil {
				t.Fatal("changed generation/actual certificate expiry admitted after lock wait")
			}
		})
	}
}

// Clone a same-origin unissued reservation as a STORAGE PRECONDITION. There is
// no VerifiedClaims construction, profile issuance or delivery in this helper.
func clonePendingPrecondition(t *testing.T, f *issuedFixture, tx pgx.Tx, udid string) [32]byte {
	t.Helper()
	digest := sha256.Sum256([]byte("additional unissued pending fixture"))
	for index, query := range []string{
		`INSERT INTO mdm_scep_challenges(digest,expires_at) SELECT $1,expires_at FROM mdm_scep_challenges WHERE digest=$2`,
		`INSERT INTO mdm_issued_profile_rights(challenge_sha256,rights_mask,issued_at) SELECT $1,rights_mask,issued_at FROM mdm_issued_profile_rights WHERE challenge_sha256=$2`,
		`INSERT INTO mdm_ade_profile_provenance(challenge_sha256,server_id,credential_reference,credential_version,intended_profile_uuid,serial_number,claimed_udid,signer_policy_id,machineinfo_sha256,machineinfo_signer_sha256,machineinfo_anchor_sha256,machineinfo_metadata,rights_mask,reserved_at,pending_deadline) SELECT $1,server_id,credential_reference,credential_version,intended_profile_uuid,serial_number,$3,signer_policy_id,machineinfo_sha256,machineinfo_signer_sha256,machineinfo_anchor_sha256,machineinfo_metadata,rights_mask,reserved_at,pending_deadline FROM mdm_ade_profile_provenance WHERE challenge_sha256=$2`,
	} {
		args := []any{digest[:], f.challenge[:]}
		if index == 2 {
			args = append(args, udid)
		}
		_, err := tx.Exec(f.ctx, query, args...)
		if err != nil {
			t.Fatal(err)
		}
	}
	var at time.Time
	if err := tx.QueryRow(f.ctx, `SELECT reserved_at FROM mdm_ade_profile_provenance WHERE challenge_sha256=$1`, digest[:]).Scan(&at); err != nil {
		t.Fatal(err)
	}
	post := projection{challenge: digest, revision: 1, state: "reserved", updated: at}
	if err := insertEvent(f.ctx, tx, post, "reserved"); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(f.ctx, `INSERT INTO mdm_ade_bridge_admissions SELECT $1,1,envelope_revision,credential_expires_at,receipt_id,baseline_receipt_id,readback_receipt_id,assignment_intent_id,assignment_receipt_id,sync_started_at,sync_completed_at,checked_at FROM mdm_ade_bridge_admissions WHERE challenge_sha256=$2 AND revision=1`, digest[:], f.challenge[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(f.ctx, `INSERT INTO mdm_ade_enrolment_bridges(challenge_sha256,server_id,serial_number,claimed_udid,revision,state,updated_at) SELECT $1,server_id,serial_number,claimed_udid,1,'reserved',reserved_at FROM mdm_ade_profile_provenance WHERE challenge_sha256=$1`, digest[:]); err != nil {
		t.Fatal(err)
	}
	return digest
}

func TestCoreRetireCompleteSetPrecondition(t *testing.T) {
	t.Parallel()
	f, id := activePrecondition(t)
	seed, err := f.lifecycleTx()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = seed.Rollback(f.ctx) }()
	_ = clonePendingPrecondition(t, f, seed, "UDID")
	if err = seed.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	tx, err := f.pool.BeginTx(f.ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(f.ctx) }()
	if err = mdmboundary.LockDeviceChannel(f.ctx, tx, "UDID"); err != nil {
		t.Fatal(err)
	}
	set, err := f.core.RetirementLineages(f.ctx, tx, "UDID")
	if err != nil || len(set) != 2 {
		t.Fatalf("missing unissued pending lineage: %v %v", set, err)
	}
	// Lock the COMPLETE published discovery in byte order before suffix work.
	for _, d := range set {
		if err = mdmboundary.LockProfileLineage(f.ctx, tx, d[:]); err != nil {
			t.Fatal(err)
		}
	}
	// Receipt/barriers are PRECONDITIONS of this SQL-only core, not a fabricated
	// native Owner grant. Actor/session freshness, audit and pool-owned atomic
	// integration are deliberately NOT qualified by this fixture.
	owner, retirement := uuid.New(), uuid.New()
	fingerprint := sha256.Sum256([]byte("retirement storage precondition"))
	if _, err = rolefixture.Create(f.ctx, tx, rolefixture.RoleSpec{UserID: owner, Role: "owner"}); err != nil {
		t.Fatal(err)
	}
	var now time.Time
	if err = tx.QueryRow(f.ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(f.ctx, `INSERT INTO mdm_enrolment_retirement_receipts(id,idempotency_digest,actor_user_id,request_fingerprint,target_enrolment_id,device_channel_id,retired_at,enrolment_count,identity_count,lineage_count,parked_command_count) VALUES($1,$2,$3,$2,$4,'UDID',$5,1,1,2,0)`, retirement, fingerprint[:], owner, id, now); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(f.ctx, `INSERT INTO mdm_retired_device_channels(device_channel_id,retirement_id,retired_at) VALUES('UDID',$1,$2)`, retirement, now); err != nil {
		t.Fatal(err)
	}
	for _, d := range set {
		if _, err = tx.Exec(f.ctx, `INSERT INTO mdm_retired_profile_lineages(challenge_sha256,retirement_id,retired_at) VALUES($1,$2,$3)`, d[:], retirement, now); err != nil {
			t.Fatal(err)
		}
	}
	if _, err = f.core.Retire(f.ctx, tx, retirement, "UDID", set[:1]); err == nil {
		t.Fatal("incomplete already-locked lineage set admitted")
	}
	m, err := f.core.Retire(f.ctx, tx, retirement, "UDID", set)
	if err != nil {
		t.Fatalf("exact receipt/set precondition refused: %v", err)
	}
	if err = f.core.RecheckMaintenance(f.ctx, tx, m); err != nil {
		t.Fatal(err)
	}
	var live int
	if err = tx.QueryRow(f.ctx, `SELECT count(*) FROM mdm_ade_enrolment_bridges WHERE state IN ('reserved','authenticated','active')`).Scan(&live); err != nil || live != 0 {
		t.Fatalf("live bridge escaped retirement %d %v", live, err)
	}
	// Raw successful core work is still provisional. Rollback must erase ALL
	// receipt/barrier/bridge mutations rather than manufacture an actor grant.
	if err = tx.Rollback(f.ctx); err != nil {
		t.Fatal(err)
	}
}

func TestCorePendingCleanupPrecondition(t *testing.T) {
	t.Parallel()
	f := newIssuedFixtureWithAge(t, 15*time.Minute-15*time.Second)
	p, err := f.preparation.Prepare(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	tx, err := f.pool.BeginTx(f.ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(f.ctx) }()
	if _, err = f.core.beginPendingReservation(f.ctx, tx, p, "SERIAL", "UDID", "profile"); err == nil {
		t.Fatal("live pending attempt cancelled by a new request")
	}
	var state string
	if err = tx.QueryRow(f.ctx, `SELECT state FROM mdm_ade_enrolment_bridges WHERE challenge_sha256=$1`, f.challenge[:]).Scan(&state); err != nil || state != "reserved" {
		t.Fatalf("live-pending refusal changed state or aborted for a SQL error: %s %v", state, err)
	}
	_ = tx.Rollback(f.ctx)
	if err = f.pool.QueryRow(f.ctx, `SELECT state FROM mdm_ade_enrolment_bridges WHERE challenge_sha256=$1`, f.challenge[:]).Scan(&state); err != nil || state != "reserved" {
		t.Fatalf("live pending changed after rollback: %s %v", state, err)
	}
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	expired := false
	for !expired {
		select {
		case <-ticker.C:
			if err = f.pool.QueryRow(f.ctx, `SELECT clock_timestamp()>=pending_deadline FROM mdm_ade_profile_provenance WHERE challenge_sha256=$1`, f.challenge[:]).Scan(&expired); err != nil {
				t.Fatal(err)
			}
		case <-f.ctx.Done():
			t.Fatal("pending expiry wait timeout")
		}
	}
	tx, err = f.pool.BeginTx(f.ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(f.ctx) }()
	other, err := f.core.beginPendingReservation(f.ctx, tx, p, "SERIAL", "UDID", "profile")
	if err != nil {
		t.Fatalf("provably expired pending precondition refused: %v", err)
	}
	if len(other) != 1 || other[0].state != "expired" {
		t.Fatal("pending cleanup absent or history lost")
	}
	if _, err = tx.Exec(f.ctx, `SET CONSTRAINTS ALL IMMEDIATE`); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
}

func TestCoreRetainedForeignOriginRefusesAdmission(t *testing.T) {
	t.Parallel()
	f, _ := activePrecondition(t)
	tx, err := f.lifecycleTx()
	if err != nil {
		t.Fatal(err)
	}
	d := clonePendingPrecondition(t, f, tx, "FOREIGN-UDID")
	l, err := readOrigin(f.ctx, tx, d, true)
	if err != nil {
		t.Fatal(err)
	}
	var now time.Time
	if err = tx.QueryRow(f.ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		t.Fatal(err)
	}
	post := l.projection
	post.revision++
	post.state = "expired"
	post.updated = now
	reason := "eligibility-lost"
	if err = advanceEvent(f.ctx, tx, l.projection, post, "expired", eventDetail{reason: &reason}); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	p, err := f.preparation.Prepare(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	tx, err = f.pool.BeginTx(f.ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(f.ctx) }()
	if _, err = f.core.beginPendingReservation(f.ctx, tx, p, "SERIAL", "UDID", "profile"); err == nil {
		t.Fatal("terminal foreign-origin history was weakened to an active-only filter")
	}
}
