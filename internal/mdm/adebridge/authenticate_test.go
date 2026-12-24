package adebridge

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"sort"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/authenticatemessage"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
	"github.com/micromdm/plist"
)

// A persisted issued reservation is a STORAGE PRECONDITION, not real CMS or
// owned SCEP/HTTP proof. This uses the actual core AcceptIssued and recorder SQL.
func issuedPrecondition(t *testing.T) *issuedFixture {
	t.Helper()
	return issueFromFixture(t, newIssuedFixture(t))
}
func issueFromFixture(t *testing.T, f *issuedFixture) *issuedFixture {
	t.Helper()
	p, err := f.preparation.Prepare(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	tx, err := f.begin(t, pgx.ReadCommitted)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(f.ctx) }()
	if err = f.core.AcceptIssued(f.ctx, tx, p, f.challenge, f.certificate); err != nil {
		t.Fatal(err)
	}
	f.record(t, tx)
	if err = f.core.RecheckInitial(f.ctx, tx, p, f.challenge); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	return f
}
func authRaw(t *testing.T, serial *string, format string) []byte {
	t.Helper()
	fields := map[string]any{"MessageType": "Authenticate", "UDID": "UDID"}
	if serial != nil {
		fields["SerialNumber"] = *serial
	}
	if format == "binary" {
		// Flat wire-fixture encoder only, mirroring the accepted leaf's fixture
		// grammar. No new parser, DTO authority or module dependency.
		str := func(s string) []byte {
			n := len(s)
			if n >= 15 {
				panic("flat fixture requires short ASCII strings")
			}
			return append([]byte{0x50 | byte(n)}, s...)
		}
		objects := [][]byte{{0xd2, 1, 3, 2, 4}, str("MessageType"), str("Authenticate"), str("UDID"), str("UDID")}
		if serial != nil {
			objects[0] = []byte{0xd3, 1, 3, 5, 2, 4, 6}
			objects = append(objects, str("SerialNumber"), str(*serial))
		}
		body := []byte("bplist00")
		offsets := make([]uint64, len(objects))
		for i, obj := range objects {
			offsets[i] = uint64(len(body))
			body = append(body, obj...)
		}
		table := uint64(len(body))
		for _, off := range offsets {
			body = binary.BigEndian.AppendUint64(body, off)
		}
		trailer := make([]byte, 32)
		trailer[6], trailer[7] = 8, 1
		binary.BigEndian.PutUint64(trailer[8:16], uint64(len(objects)))
		binary.BigEndian.PutUint64(trailer[24:], table)
		return append(body, trailer...)
	}
	raw, err := plist.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
func authTx(t *testing.T, f *issuedFixture, digests ...[32]byte) pgx.Tx {
	t.Helper()
	tx, err := f.pool.BeginTx(f.ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		t.Fatal(err)
	}
	if err = mdmboundary.LockDeviceChannel(f.ctx, tx, "UDID"); err != nil {
		_ = tx.Rollback(f.ctx)
		t.Fatal(err)
	}
	sort.Slice(digests, func(i, j int) bool { return bytes.Compare(digests[i][:], digests[j][:]) < 0 })
	for _, digest := range digests {
		if err = mdmboundary.LockProfileLineage(f.ctx, tx, digest[:]); err != nil {
			_ = tx.Rollback(f.ctx)
			t.Fatal(err)
		}
	}
	return tx
}

// Test-only native producer stage, not a new production adapter or authority
// callback. Core must consume RAW itself first. H receives the actual local
// Rotate UPDATE RETURNING value in this SAME transaction, never post-commit
// readback. No HTTP signature/CMS/native Owner/outer-output proof is inferred.
func nativeAuthenticateProducer(t *testing.T, f *issuedFixture, tx pgx.Tx, raw []byte) uuid.UUID {
	t.Helper()
	identity, err := authenticatemessage.Decode(raw, "UDID")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(f.ctx, `INSERT INTO mdm_devices(device_channel_id) VALUES('UDID') ON CONFLICT(device_channel_id) DO NOTHING`); err != nil {
		t.Fatal(err)
	}
	var generation uuid.UUID
	if err = tx.QueryRow(f.ctx, `UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id='UDID' RETURNING authentication_generation`).Scan(&generation); err != nil {
		t.Fatal(err)
	}
	var now time.Time
	if err = tx.QueryRow(f.ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		t.Fatal(err)
	}
	if err = mdmboundary.ArchiveIssuedRights(f.ctx, tx, "UDID", now); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(f.ctx, `UPDATE mdm_scep_identities i SET revoked_at=$2 WHERE i.certificate_sha256<>$1 AND i.revoked_at IS NULL AND EXISTS(SELECT 1 FROM mdm_issued_profile_identities p WHERE p.certificate_sha256=i.certificate_sha256 AND p.challenge_sha256 IN(SELECT old.challenge_sha256 FROM mdm_certificate_auth_associations a JOIN mdm_issued_profile_identities old USING(certificate_sha256) WHERE a.device_channel_id='UDID'))`, f.certificate[:], now); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(f.ctx, `UPDATE mdm_enrolments SET enabled=false,checked_out=false,token_update_tally=0,topic=NULL,push_magic=NULL,token_hex=NULL,updated_at=$1 WHERE device_channel_id='UDID'`, now); err != nil {
		t.Fatal(err)
	}
	queries := mdmdb.New(tx)
	if _, err = queries.ClearMDMQueueForAuthenticate(f.ctx, "UDID"); err != nil {
		t.Fatal(err)
	}
	if _, err = queries.DeleteMDMBootstrapEscrowForAuthenticate(f.ctx, "UDID"); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(f.ctx, `DELETE FROM mdm_certificate_auth_associations WHERE device_channel_id='UDID'`); err != nil {
		t.Fatal(err)
	}
	changed, err := tx.Exec(f.ctx, `UPDATE mdm_scep_identities SET device_channel_id='UDID' WHERE certificate_sha256=$1 AND device_channel_id IS NULL AND revoked_at IS NULL`, f.certificate[:])
	if err != nil || changed.RowsAffected() != 1 {
		t.Fatalf("fresh binding %d %v", changed.RowsAffected(), err)
	}
	if _, err = tx.Exec(f.ctx, `INSERT INTO mdm_certificate_auth_associations(device_channel_id,certificate_sha256,created_at) VALUES('UDID',$1,$2)`, f.certificate[:], now); err != nil {
		t.Fatal(err)
	}
	// Never manufacture an MDM-observed serial from provenance when RAW omitted it.
	if identity.SerialNumber != nil {
		if _, err = tx.Exec(f.ctx, `UPDATE mdm_devices SET serial_number=$1 WHERE device_channel_id='UDID'`, *identity.SerialNumber); err != nil {
			t.Fatal(err)
		}
	}
	if _, err = tx.Exec(f.ctx, `INSERT INTO mdm_ade_bridge_authentications(challenge_sha256,certificate_sha256,device_channel_id,authentication_generation,authenticated_at) VALUES($1,$2,'UDID',$3,$4)`, f.challenge[:], f.certificate[:], generation, now); err != nil {
		t.Fatal(err)
	}
	return generation
}

func TestCoreAuthenticateRawFirstAndRetry(t *testing.T) {
	t.Parallel()
	f := issuedPrecondition(t)
	for _, format := range []string{"xml", "binary"} {
		t.Run(format, func(t *testing.T) {
			raw := authRaw(t, nil, format)
			p, err := f.preparation.Prepare(f.ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer p.Close()
			tx := authTx(t, f, f.challenge)
			defer func() { _ = tx.Rollback(f.ctx) }()
			disposition, err := f.core.Authenticate(f.ctx, tx, p, f.certificate, "UDID", raw)
			if err != nil || disposition != AuthNew {
				t.Fatalf("eligible raw first Authenticate refused: %s %v", disposition, err)
			}
			generation := nativeAuthenticateProducer(t, f, tx, raw)
			if err = f.core.RecheckInitial(f.ctx, tx, p, f.challenge); err != nil {
				t.Fatal(err)
			}
			var observed *string
			var recorded uuid.UUID
			if err = tx.QueryRow(f.ctx, `SELECT d.serial_number,h.authentication_generation FROM mdm_devices d JOIN mdm_ade_bridge_authentications h USING(device_channel_id) WHERE h.challenge_sha256=$1`, f.challenge[:]).Scan(&observed, &recorded); err != nil {
				t.Fatal(err)
			}
			if observed != nil || recorded != generation {
				t.Fatal("absent serial fabricated or generation witness not actual producer return")
			}
			// This iteration remains provisional; rollback restores original issued state.
			if err = tx.Rollback(f.ctx); err != nil {
				t.Fatal(err)
			}
		})
	}
	raw := authRaw(t, nil, "xml")
	p, err := f.preparation.Prepare(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	tx := authTx(t, f, f.challenge)
	defer func() { _ = tx.Rollback(f.ctx) }()
	if d, e := f.core.Authenticate(f.ctx, tx, p, f.certificate, "UDID", raw); e != nil || d != AuthNew {
		t.Fatal(d, e)
	}
	generation := nativeAuthenticateProducer(t, f, tx, raw)
	if err = f.core.RecheckInitial(f.ctx, tx, p, f.challenge); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	retryP, err := f.preparation.Prepare(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer retryP.Close()
	retry := authTx(t, f, f.challenge)
	defer func() { _ = retry.Rollback(f.ctx) }()
	if d, e := f.core.Authenticate(f.ctx, retry, retryP, f.certificate, "UDID", raw); e != nil || d != AuthRetryNoop {
		t.Fatalf("authenticated retry: %s %v", d, e)
	}
	if err = f.core.RecheckInitial(f.ctx, retry, retryP, f.challenge); err != nil {
		t.Fatal(err)
	}
	var sameGeneration uuid.UUID
	var revision int
	if err = retry.QueryRow(f.ctx, `SELECT d.authentication_generation,b.revision FROM mdm_devices d JOIN mdm_ade_enrolment_bridges b ON b.device_channel_id=d.device_channel_id WHERE b.challenge_sha256=$1`, f.challenge[:]).Scan(&sameGeneration, &revision); err != nil {
		t.Fatal(err)
	}
	if sameGeneration != generation || revision != 3 {
		t.Fatal("retry rotated generation or appended lifecycle event")
	}
}

func TestCoreAuthenticateRawRefusesBeforeMutation(t *testing.T) {
	t.Parallel()
	f := issuedPrecondition(t)
	serial := "OTHER"
	mismatched := authRaw(t, &serial, "xml")
	cases := [][]byte{
		[]byte(`<plist><dict><key>MessageType</key><string>Authenticate</string><key>UDID</key><string>UDID</string><key>SerialNumber</key><string></string></dict></plist>`),
		[]byte(`<plist><dict><key>MessageType</key><string>Authenticate</string><key>UDID</key><string>UDID</string><key>SerialNumber</key><string>OTHER</string><key>SerialNumber</key><string>SERIAL</string></dict></plist>`),
		[]byte(`<plist><dict><key>MessageType</key><string>Authenticate</string><key>UDID</key><string>UDID</string><key>UserID</key><string></string></dict></plist>`), mismatched,
	}
	for i, raw := range cases {
		p, err := f.preparation.Prepare(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		tx := authTx(t, f, f.challenge)
		defer func() { _ = tx.Rollback(f.ctx); p.Close() }()
		disposition, err := f.core.Authenticate(f.ctx, tx, p, f.certificate, "UDID", raw)
		if err == nil || disposition != "" {
			_ = tx.Rollback(f.ctx)
			p.Close()
			t.Fatalf("case%d raw ambiguity admitted %s %v", i, disposition, err)
		}
		var revision, count int
		if e := tx.QueryRow(f.ctx, `SELECT revision,(SELECT count(*) FROM mdm_ade_bridge_authentications) FROM mdm_ade_enrolment_bridges WHERE challenge_sha256=$1`, f.challenge[:]).Scan(&revision, &count); e != nil || revision != 2 || count != 0 {
			t.Fatalf("raw refusal mutated authority: %d %d %v", revision, count, e)
		}
		_ = tx.Rollback(f.ctx)
		p.Close()
	}
}

func replacementPrecondition(t *testing.T) (*issuedFixture, *issuedFixture, uuid.UUID) {
	t.Helper()
	old, id := activePrecondition(t)
	seed := authTx(t, old, old.challenge)
	defer func() { _ = seed.Rollback(old.ctx) }()
	digest := clonePendingPrecondition(t, old, seed, "UDID")
	if err := seed.Commit(old.ctx); err != nil {
		t.Fatal(err)
	}
	next := *old
	next.challenge = digest
	next.der = successorDER(t, time.Hour)
	next.certificate = sha256.Sum256(next.der)
	p, err := next.preparation.Prepare(next.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	tx := authTx(t, &next, old.challenge, next.challenge)
	defer func() { _ = tx.Rollback(next.ctx) }()
	if err = next.core.AcceptIssued(next.ctx, tx, p, next.challenge, next.certificate); err != nil {
		t.Fatal(err)
	}
	next.record(t, tx)
	if err = next.core.RecheckInitial(next.ctx, tx, p, next.challenge); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(next.ctx); err != nil {
		t.Fatal(err)
	}
	return old, &next, id
}

func TestCoreAuthenticateReplacementAtomicity(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"raw-refusal", "rollback", "commit-reused-UUID", "invalid-native-postimage"} {
		t.Run(name, func(t *testing.T) {
			old, next, id := replacementPrecondition(t)
			p, err := next.preparation.Prepare(next.ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer p.Close()
			tx := authTx(t, next, old.challenge, next.challenge)
			defer func() { _ = tx.Rollback(next.ctx) }()
			// Profile/SCEP issuance alone has NOT superseded or disabled the old epoch.
			var oldStateBefore string
			var oldEnabled bool
			if err = tx.QueryRow(old.ctx, `SELECT b.state,n.enabled FROM mdm_ade_enrolment_bridges b JOIN mdm_enrolments n ON n.id=b.actual_enrolment_id WHERE b.challenge_sha256=$1`, old.challenge[:]).Scan(&oldStateBefore, &oldEnabled); err != nil || oldStateBefore != "active" || !oldEnabled {
				t.Fatal("profile/SCEP request mutated old active epoch", err)
			}
			// Do not call a LAST tail here: it leaves constraints immediate and
			// permits only Commit, not the subsequent new Authenticate producer.
			serial := "SERIAL"
			if name == "raw-refusal" {
				serial = "OTHER"
			}
			raw := authRaw(t, &serial, "xml")
			disposition, err := next.core.Authenticate(next.ctx, tx, p, next.certificate, "UDID", raw)
			if name == "raw-refusal" {
				if err == nil || disposition != "" {
					t.Fatal("wrong raw serial admitted replacement")
				}
				if err = old.core.RecheckActive(old.ctx, tx, old.certificate, "UDID"); err != nil {
					t.Fatal("refusal damaged old authority", err)
				}
				return
			}
			if err != nil || disposition != AuthNew {
				t.Fatalf("same-origin replacement refused: %s %v", disposition, err)
			}
			actualGeneration := nativeAuthenticateProducer(t, next, tx, raw)
			if name == "invalid-native-postimage" {
				// An allowed INSERT reintroduces stale live rights after native archive.
				// The final authority tail, not only deferred shape, must catch it.
				if _, err = tx.Exec(next.ctx, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask,issued_at) VALUES($1,8191,clock_timestamp())`, id); err != nil {
					t.Fatal(err)
				}
				if _, err = tx.Exec(next.ctx, `SET CONSTRAINTS ALL IMMEDIATE`); err != nil {
					t.Fatal(err)
				}
				if err = next.core.RecheckInitial(next.ctx, tx, p, next.challenge); err == nil {
					t.Fatal("replacement accepted inconsistent native postimages")
				}
				return
			}
			if err = next.core.RecheckInitial(next.ctx, tx, p, next.challenge); err != nil {
				t.Fatal(err)
			}
			if name == "rollback" {
				if err = tx.Rollback(next.ctx); err != nil {
					t.Fatal(err)
				}
				check := authTx(t, old, old.challenge, next.challenge)
				defer func() { _ = check.Rollback(old.ctx) }()
				if err = old.core.RecheckActive(old.ctx, check, old.certificate, "UDID"); err != nil {
					t.Fatal("outer rollback lost old active authority", err)
				}
				return
			}
			if err = tx.Commit(next.ctx); err != nil {
				t.Fatal(err)
			}
			var oldState, newState string
			var actual *uuid.UUID
			var generation uuid.UUID
			if err = next.pool.QueryRow(next.ctx, `SELECT old.state,new.state,new.actual_enrolment_id,h.authentication_generation FROM mdm_ade_enrolment_bridges old CROSS JOIN mdm_ade_enrolment_bridges new JOIN mdm_ade_bridge_authentications h ON h.challenge_sha256=new.challenge_sha256 WHERE old.challenge_sha256=$1 AND new.challenge_sha256=$2`, old.challenge[:], next.challenge[:]).Scan(&oldState, &newState, &actual, &generation); err != nil || oldState != "superseded" || newState != "authenticated" || actual != nil || generation != actualGeneration {
				t.Fatalf("wrong committed replacement tuple: %s %s %v %v", oldState, newState, actual, err)
			}
			activateP, err := next.preparation.Prepare(next.ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer activateP.Close()
			activate := authTx(t, next, old.challenge, next.challenge)
			defer func() { _ = activate.Rollback(next.ctx) }()
			returned := tokenPrecondition(t, next, activate, false)
			if returned != id {
				t.Fatal("fixture did not reuse actual existing UUID")
			}
			if err = next.core.Activate(next.ctx, activate, activateP, next.certificate, "UDID", returned); err != nil {
				t.Fatal(err)
			}
			if err = next.core.RecheckInitial(next.ctx, activate, activateP, next.challenge); err != nil {
				t.Fatal(err)
			}
			if err = activate.Commit(next.ctx); err != nil {
				t.Fatal(err)
			}
			stale := authTx(t, old, old.challenge, next.challenge)
			defer func() { _ = stale.Rollback(old.ctx) }()
			if result, e := old.core.CheckOut(old.ctx, stale, old.der, "UDID"); e == nil || result != nil {
				t.Fatal("old signer could check out successor")
			}
			if err = next.core.RecheckActive(next.ctx, stale, next.certificate, "UDID"); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestCoreAuthenticateObservedSerialAcrossWait(t *testing.T) {
	t.Parallel()
	f := issuedPrecondition(t)
	raw := authRaw(t, nil, "xml")
	waitCtx, cancel := context.WithCancel(f.ctx)
	defer cancel()
	p, err := f.preparation.Prepare(waitCtx)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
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
	done := make(chan struct{})
	var disposition AuthDisposition
	var operationError error
	go func() {
		defer close(done)
		if operationError = mdmboundary.LockDeviceChannel(waitCtx, tx, "UDID"); operationError == nil {
			operationError = mdmboundary.LockProfileLineage(waitCtx, tx, f.challenge[:])
		}
		if operationError == nil {
			disposition, operationError = f.core.Authenticate(waitCtx, tx, p, f.certificate, "UDID", raw)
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
			t.Fatal("wait timed out")
		case <-ticker.C:
			if err = f.h.AdminPool().QueryRow(f.ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE pid=$1 AND wait_event_type='Lock' AND wait_event='advisory')`, pid).Scan(&waiting); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, err = blocker.Exec(f.ctx, `INSERT INTO mdm_devices(device_channel_id,serial_number) VALUES('UDID','CONFLICTING-OBSERVED-SERIAL')`); err != nil {
		t.Fatal(err)
	}
	if err = blocker.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-f.ctx.Done():
		t.Fatal("Authenticate did not finish after channel release")
	}
	if operationError == nil || disposition != "" {
		t.Fatal("absent raw serial bypassed conflicting committed observed serial")
	}
	var state string
	if err = tx.QueryRow(f.ctx, `SELECT state FROM mdm_ade_enrolment_bridges WHERE challenge_sha256=$1`, f.challenge[:]).Scan(&state); err != nil || state != "reserved" {
		t.Fatal("refusal mutated bridge", err)
	}
}

func TestCoreAuthenticateRetryKeepsOriginalDeadline(t *testing.T) {
	t.Parallel()
	f := issueFromFixture(t, newIssuedFixtureWithAge(t, 15*time.Minute-15*time.Second))
	raw := authRaw(t, nil, "xml")
	p, err := f.preparation.Prepare(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	tx := authTx(t, f, f.challenge)
	defer func() { _ = tx.Rollback(f.ctx) }()
	if d, e := f.core.Authenticate(f.ctx, tx, p, f.certificate, "UDID", raw); e != nil || d != AuthNew {
		t.Fatal(d, e)
	}
	generation := nativeAuthenticateProducer(t, f, tx, raw)
	if err = f.core.RecheckInitial(f.ctx, tx, p, f.challenge); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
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
			t.Fatal("original pending deadline wait timed out")
		}
	}
	retryP, err := f.preparation.Prepare(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer retryP.Close()
	retry := authTx(t, f, f.challenge)
	defer func() { _ = retry.Rollback(f.ctx) }()
	if d, e := f.core.Authenticate(f.ctx, retry, retryP, f.certificate, "UDID", raw); e == nil || d != "" {
		t.Fatal("authenticated retry slid/evaded original deadline")
	}
	var current uuid.UUID
	var revision int
	if err = retry.QueryRow(f.ctx, `SELECT d.authentication_generation,b.revision FROM mdm_devices d JOIN mdm_ade_enrolment_bridges b ON b.device_channel_id=d.device_channel_id WHERE b.challenge_sha256=$1`, f.challenge[:]).Scan(&current, &revision); err != nil || current != generation || revision != 3 {
		t.Fatal("late retry mutated generation/history", err)
	}
}

func TestCoreAuthenticateActiveRetryAndRenewalRaw(t *testing.T) {
	t.Parallel()
	f, id := activePrecondition(t)
	serial := "SERIAL"
	raw := authRaw(t, &serial, "binary")
	der := successorDER(t, time.Hour)
	successor := sha256.Sum256(der)
	tx := authTx(t, f, f.challenge)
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
	if _, err = f.h.MigrationPool().Exec(f.ctx, `DELETE FROM mdm_instance_credentials WHERE credential_kind='ade-token'`); err != nil {
		t.Fatal(err)
	}
	attached := authTx(t, f, f.challenge)
	defer func() { _ = attached.Rollback(f.ctx) }()
	if d, e := f.core.Authenticate(f.ctx, attached, nil, successor, "UDID", raw); e != nil || d != AuthRenewalAttached {
		t.Fatalf("raw renewed attachment: %s %v", d, e)
	}
	if err = f.core.RecheckActive(f.ctx, attached, successor, "UDID"); err != nil {
		t.Fatal(err)
	}
	if err = attached.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	retry := authTx(t, f, f.challenge)
	defer func() { _ = retry.Rollback(f.ctx) }()
	if d, e := f.core.Authenticate(f.ctx, retry, nil, successor, "UDID", raw); e != nil || d != AuthRetryNoop {
		t.Fatal(d, e)
	}
	var actual uuid.UUID
	var count int
	if err = retry.QueryRow(f.ctx, `SELECT actual_enrolment_id,(SELECT count(*) FROM mdm_certificate_auth_associations WHERE device_channel_id='UDID') FROM mdm_ade_enrolment_bridges WHERE challenge_sha256=$1`, f.challenge[:]).Scan(&actual, &count); err != nil || actual != id || count != 1 {
		t.Fatal("renewal/retry reset UUID or exact-one association", err)
	}
}
