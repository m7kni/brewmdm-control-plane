package betaprogramme_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adesync"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/betaprogramme"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestMain(m *testing.M) { testdb.Main(m) }

// The only upstream method this fixture calls. There is no client or transport.
type fixtureAssignment struct {
	ade.API
}

func (fixtureAssignment) AssignProfile(_ context.Context, profile string, serials []string) (ade.AssignmentResponse, error) {
	return ade.AssignmentResponse{ProfileUUID: profile, Devices: map[string]string{serials[0]: "SUCCESS"}}, nil
}

func TestPrivatePublicationCustody(t *testing.T) {
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	h := testdb.StartWithSchema(t, source)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	app, fixture := h.ApplicationPool(), h.MigrationPool()
	write := func(query string, args ...any) {
		t.Helper()
		if _, e := fixture.Exec(ctx, query, args...); e != nil {
			t.Fatalf("seed publication fixture: %v", e)
		}
	}
	const (
		server  = "fixture-server"
		serial  = "SYNTHETICMAC"
		profile = "fixture-profile"
		period  = "fixture-seeding-period"
	)
	var instance string
	if err = app.QueryRow(ctx, `SELECT instance_id FROM brewmdm_instance_identity WHERE singleton`).Scan(&instance); err != nil {
		t.Fatal(err)
	}
	keys, err := brewcrypto.NewStaticKeyCustody(brewcrypto.WrappingKey{Version: 1, Material: bytes.Repeat([]byte{0x47}, brewcrypto.KeyBytes)})
	if err != nil {
		t.Fatal(err)
	}
	manager, err := brewcrypto.NewInstanceDEKManager(instance, brewcrypto.NewEnvelopeStore(app), keys, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err = manager.Prepare(ctx); err != nil {
		t.Fatal(err)
	}

	seedCredential := func(revision uuid.UUID) {
		t.Helper()
		sealed, e := manager.SealMDMADEToken(ctx, revision.String(), []byte("fixture ADE bytes"))
		if e != nil {
			t.Fatal(e)
		}
		write(`INSERT INTO mdm_ade_token_custody(custody_id,dek_generation,aad_version,nonce,ciphertext,tag)
 VALUES($1,$2,$3,$4,$5,$6)`, revision, sealed.DEKGeneration, sealed.AADVersion, sealed.Nonce, sealed.Ciphertext, sealed.Tag)
	}
	seedMaterial := func(id uuid.UUID, revision *uuid.UUID, seeding string, withdrawn bool) {
		t.Helper()
		secret := []byte("fixture-only beta material")
		defer clear(secret)
		sealed, e := mdm.SealEscrow(ctx, manager, id.String(), secret)
		if e != nil {
			t.Fatal(e)
		}
		write(`INSERT INTO mdm_beta_publication_material
 (id,server_id,credential_revision,operating_system,seeding_period,dek_generation,aad_version,nonce,ciphertext,tag,withdrawn_at)
 VALUES($1,$2,$3,'macOS',$4,$5,$6,$7,$8,$9, CASE WHEN $10 THEN clock_timestamp() END)`,
			id, server, revision, seeding, sealed.DEKGeneration, sealed.AADVersion, sealed.Nonce, sealed.Ciphertext, sealed.Tag, withdrawn)
	}

	candidate := betaprogramme.Candidate{ServerID: server, CredentialVersion: uuid.New(), ChoiceID: uuid.New(), MaterialID: uuid.New()}
	seedCredential(candidate.CredentialVersion)
	write(`INSERT INTO mdm_instance_credentials
 (credential_kind,secret_reference,secret_version_locator,server_uuid,server_name,expires_at,account_hint)
 VALUES ('ade-token',$1,$2,$3,'Fixture server',clock_timestamp()+interval '1 hour','fixture-account')`,
		ade.TokenCustodyReference, candidate.CredentialVersion.String(), server)
	write(`INSERT INTO mdm_beta_publication_choices
 (id,server_id,credential_revision,serial_number,profile_uuid,operating_system,seeding_period)
 VALUES($1,$2,$3,$4,$5,'macOS',$6)`, candidate.ChoiceID, server, candidate.CredentialVersion, serial, profile, period)
	seedMaterial(candidate.MaterialID, &candidate.CredentialVersion, period, false)

	binding := adesync.Binding{ServerID: server, CredentialVersion: candidate.CredentialVersion.String()}
	post, err := adesync.NewPostgresStore(app)
	if err != nil {
		t.Fatal(err)
	}
	if err = post.PutDefinedProfile(ctx, binding, profile, adesync.Target{Platform: "macos", Major: 27}, ade.ProfileDefinition{ProfileName: "Fixture profile"}); err != nil {
		t.Fatal(err)
	}
	macFamily, phoneFamily := "Mac", "iPhone"
	sync := func(reset bool, status ade.ProfileStatus, family *string) {
		t.Helper()
		tx, e := post.BeginSync(ctx, binding)
		if e != nil {
			t.Fatal(e)
		}
		defer tx.Close(ctx)
		if reset {
			if e = tx.Reset(ctx); e != nil {
				t.Fatal(e)
			}
		}
		now := time.Now().UTC()
		profileID := profile
		devices := []ade.Device{
			{SerialNumber: serial, ProfileUUID: &profileID, ProfileStatus: &status, DeviceFamily: family},
			{SerialNumber: "SYNTHETICOTHER", ProfileUUID: &profileID, ProfileStatus: &status, DeviceFamily: &macFamily},
		}
		if e = tx.Apply(ctx, devices, now); e != nil {
			t.Fatal(e)
		}
		if e = tx.Commit(ctx, adesync.Cursor{Value: "fixture-cursor", ObservedAt: now}); e != nil {
			t.Fatal(e)
		}
	}
	countPublications := func(t *testing.T, want int) {
		t.Helper()
		var count int
		if e := fixture.QueryRow(ctx, `SELECT count(*) FROM mdm_beta_private_publications`).Scan(&count); e != nil || count != want {
			t.Fatalf("private publications: got %d, want %d (%v)", count, want, e)
		}
	}
	refuse := func(t *testing.T, c betaprogramme.Candidate, count int) {
		t.Helper()
		if e := betaprogramme.Publish(ctx, app, c); !errors.Is(e, betaprogramme.ErrNotCurrent) {
			t.Fatalf("expected not-current refusal; got %v", e)
		}
		countPublications(t, count)
	}
	sync(true, "assigned", &macFamily)
	t.Run("ineligible-before-command-readback", func(t *testing.T) { refuse(t, candidate, 0) })
	service, err := adesync.New(fixtureAssignment{}, post, binding, "https://control.example.invalid")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = service.Assign(ctx, profile, []string{serial}); err != nil {
		t.Fatal(err)
	}
	// Neither prior Mac evidence nor a different Mac serial on the same
	// profile qualifies the current assigned serial after its new readback.
	t.Run("assigned-device-family-unknown", func(t *testing.T) {
		sync(false, "pushed", nil)
		refuse(t, candidate, 0)
	})
	t.Run("assigned-device-is-not-a-mac", func(t *testing.T) {
		sync(false, "pushed", &phoneFamily)
		refuse(t, candidate, 0)
	})
	sync(false, "pushed", &macFamily)
	t.Run("current-private-only", func(t *testing.T) {
		for range 2 {
			if e := betaprogramme.Publish(ctx, app, candidate); e != nil {
				t.Fatalf("current private publication refused: %v", e)
			}
		}
		countPublications(t, 1)
		var choice, material uuid.UUID
		if e := fixture.QueryRow(ctx, `SELECT choice_id,material_id FROM mdm_beta_private_publications`).Scan(&choice, &material); e != nil || choice != candidate.ChoiceID || material != candidate.MaterialID {
			t.Fatal("publication did not retain the exact private choice and material reference")
		}
		for _, sql := range []string{`SELECT ciphertext FROM mdm_beta_publication_material`, `SELECT choice_id FROM mdm_beta_private_publications`} {
			var forbidden []byte
			var denied *pgconn.PgError
			if e := app.QueryRow(ctx, sql).Scan(&forbidden); !errors.As(e, &denied) || denied.Code != "42501" {
				t.Fatal("application read of private custody was not denied")
			}
		}
	})
	t.Run("withdrawn-or-unproven", func(t *testing.T) {
		other := candidate
		other.MaterialID = uuid.New()
		seedMaterial(other.MaterialID, &candidate.CredentialVersion, period, true)
		refuse(t, other, 1)
		other.MaterialID = uuid.New()
		seedMaterial(other.MaterialID, nil, period, false)
		refuse(t, other, 1)
		other.MaterialID = uuid.New()
		otherRevision := uuid.New()
		seedMaterial(other.MaterialID, &otherRevision, period, false)
		refuse(t, other, 1)
	})
	t.Run("same-server-revision-rotated", func(t *testing.T) {
		replacement := uuid.New()
		seedCredential(replacement)
		write(`UPDATE mdm_instance_credentials SET secret_version_locator=$1 WHERE credential_kind='ade-token'`, replacement.String())
		refuse(t, candidate, 1)
		write(`UPDATE mdm_instance_credentials SET secret_version_locator=$1 WHERE credential_kind='ade-token'`, candidate.CredentialVersion.String())
	})
	t.Run("material-rotated", func(t *testing.T) {
		const originalReceipt = `SELECT assignment_receipt_id FROM mdm_beta_private_publications WHERE choice_id=$1 AND material_id=$2`
		var before uuid.UUID
		if e := fixture.QueryRow(ctx, originalReceipt, candidate.ChoiceID, candidate.MaterialID).Scan(&before); e != nil {
			t.Fatalf("read original publication receipt: %v", e)
		}
		write(`UPDATE mdm_beta_publication_material SET withdrawn_at=clock_timestamp() WHERE id=$1`, candidate.MaterialID)
		next := candidate
		next.MaterialID = uuid.New()
		seedMaterial(next.MaterialID, &next.CredentialVersion, period, false)
		refuse(t, candidate, 1)
		if e := betaprogramme.Publish(ctx, app, next); e != nil {
			t.Fatalf("replacement material refused: %v", e)
		}
		countPublications(t, 2)
		var after uuid.UUID
		if e := fixture.QueryRow(ctx, originalReceipt, candidate.ChoiceID, candidate.MaterialID).Scan(&after); e != nil {
			t.Fatalf("read original publication receipt after rotation: %v", e)
		}
		if after != before {
			t.Fatal("material rotation changed the original publication receipt")
		}
		candidate = next
	})
	t.Run("stale-assignment-reoffer", func(t *testing.T) {
		const originalReceipt = `SELECT assignment_receipt_id FROM mdm_beta_private_publications WHERE choice_id=$1 AND material_id=$2`
		var before uuid.UUID
		if e := fixture.QueryRow(ctx, originalReceipt, candidate.ChoiceID, candidate.MaterialID).Scan(&before); e != nil {
			t.Fatalf("read original publication receipt: %v", e)
		}
		if _, e := service.Assign(ctx, profile, []string{serial}); e != nil {
			t.Fatalf("assign replacement receipt: %v", e)
		}
		sync(false, "pushed", &macFamily)
		refuse(t, candidate, 2)
		var after uuid.UUID
		if e := fixture.QueryRow(ctx, originalReceipt, candidate.ChoiceID, candidate.MaterialID).Scan(&after); e != nil {
			t.Fatalf("read original publication receipt after reoffer: %v", e)
		}
		if after != before {
			t.Fatal("stale assignment reoffer changed the original publication receipt")
		}
	})
	t.Run("assignment-removed", func(t *testing.T) {
		sync(false, "removed", &macFamily)
		refuse(t, candidate, 2)
	})
	// A retired choice stays retired (migration 253), so this subtest runs last.
	// The publisher takes the choice lock before it reads the assignment, so the
	// removed assignment above does not stop it reaching the wait.
	t.Run("choice-retired-while-publisher-waits", func(t *testing.T) {
		waitCtx, stop := context.WithTimeout(ctx, 10*time.Second)
		defer stop()
		locker, e := fixture.Begin(waitCtx)
		if e != nil {
			t.Fatal(e)
		}
		defer func() { _ = locker.Rollback(ctx) }()
		if _, e = locker.Exec(waitCtx, `UPDATE mdm_beta_publication_choices SET active=false WHERE id=$1`, candidate.ChoiceID); e != nil {
			t.Fatal(e)
		}
		result := make(chan error, 1)
		waitingCandidate := candidate
		go func() { result <- betaprogramme.Publish(waitCtx, app, waitingCandidate) }()
		ticker := time.NewTicker(10 * time.Millisecond)
		defer ticker.Stop()
		for {
			var blocked bool
			const waitQuery = `SELECT EXISTS (SELECT 1 FROM pg_stat_activity
 WHERE datname=current_database() AND $1::integer=ANY(pg_blocking_pids(pid))
   AND query LIKE '%FROM mdm_beta_publication_choices%FOR SHARE%')`
			if e = h.AdminPool().QueryRow(waitCtx, waitQuery, locker.Conn().PgConn().PID()).Scan(&blocked); e != nil {
				t.Fatal(e)
			}
			if blocked {
				break
			}
			select {
			case e = <-result:
				t.Fatalf("publisher returned before waiting on the choice: %v", e)
			case <-waitCtx.Done():
				t.Fatal("publisher never reached the choice row lock")
			case <-ticker.C:
			}
		}
		if e = locker.Commit(waitCtx); e != nil {
			t.Fatal(e)
		}
		select {
		case e = <-result:
			if !errors.Is(e, betaprogramme.ErrNotCurrent) {
				t.Fatalf("publisher did not recheck the retired choice after the wait: %v", e)
			}
		case <-waitCtx.Done():
			t.Fatal("publisher did not return after the choice committed")
		}
		countPublications(t, 2)
	})
}

func TestBetaRevisionOfferCustody(t *testing.T) {
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	h := testdb.StartWithSchema(t, source)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	app, fixture := h.ApplicationPool(), h.MigrationPool()
	write := func(query string, args ...any) {
		t.Helper()
		if _, e := fixture.Exec(ctx, query, args...); e != nil {
			t.Fatalf("seed offer fixture: %v", e)
		}
	}
	const (
		server     = "fixture-offer-server"
		serial     = "SYNTHETICOFFER1"
		profile    = "fixture-offer-profile"
		period     = "fixture-offer-period"
		channel    = "fixture-offer-channel"
		identifier = "com.example.private-beta-offer"
	)
	var instance string
	if err = app.QueryRow(ctx, `SELECT instance_id FROM brewmdm_instance_identity WHERE singleton`).Scan(&instance); err != nil {
		t.Fatal(err)
	}
	keys, err := brewcrypto.NewStaticKeyCustody(brewcrypto.WrappingKey{Version: 1, Material: bytes.Repeat([]byte{0x47}, brewcrypto.KeyBytes)})
	if err != nil {
		t.Fatal(err)
	}
	manager, err := brewcrypto.NewInstanceDEKManager(instance, brewcrypto.NewEnvelopeStore(app), keys, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err = manager.Prepare(ctx); err != nil {
		t.Fatal(err)
	}
	seedCredential := func(revision uuid.UUID) {
		t.Helper()
		sealed, e := manager.SealMDMADEToken(ctx, revision.String(), []byte("fixture ADE bytes"))
		if e != nil {
			t.Fatal(e)
		}
		write(`INSERT INTO mdm_ade_token_custody(custody_id,dek_generation,aad_version,nonce,ciphertext,tag)
 VALUES($1,$2,$3,$4,$5,$6)`, revision, sealed.DEKGeneration, sealed.AADVersion, sealed.Nonce, sealed.Ciphertext, sealed.Tag)
	}
	seedMaterial := func(id, revision uuid.UUID) {
		t.Helper()
		secret := []byte("fixture-only beta offer material")
		defer clear(secret)
		sealed, e := mdm.SealEscrow(ctx, manager, id.String(), secret)
		if e != nil {
			t.Fatal(e)
		}
		write(`INSERT INTO mdm_beta_publication_material
 (id,server_id,credential_revision,operating_system,seeding_period,dek_generation,aad_version,nonce,ciphertext,tag)
 VALUES($1,$2,$3,'macOS',$4,$5,$6,$7,$8,$9)`,
			id, server, revision, period, sealed.DEKGeneration, sealed.AADVersion, sealed.Nonce, sealed.Ciphertext, sealed.Tag)
	}

	credRev := uuid.New()
	choiceID := uuid.New()
	firstMaterial := uuid.New()
	enrolmentID := uuid.New()
	generation := uuid.New()
	seedCredential(credRev)
	write(`INSERT INTO mdm_instance_credentials
 (credential_kind,secret_reference,secret_version_locator,server_uuid,server_name,expires_at,account_hint)
 VALUES ('ade-token',$1,$2,$3,'Fixture offer server',clock_timestamp()+interval '1 hour','fixture-account')`,
		ade.TokenCustodyReference, credRev.String(), server)
	write(`INSERT INTO mdm_beta_publication_choices
 (id,server_id,credential_revision,serial_number,profile_uuid,operating_system,seeding_period)
 VALUES($1,$2,$3,$4,$5,'macOS',$6)`, choiceID, server, credRev, serial, profile, period)
	seedMaterial(firstMaterial, credRev)
	write(`INSERT INTO mdm_devices(device_channel_id,serial_number,operating_system,os_version,authentication_generation)
 VALUES($1,$2,'macOS','27.0',$3)`, channel, serial, generation)
	write(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,token_update_tally,enabled,checked_out,supervised,ade)
 VALUES($1,$2,$2,'device','com.example.mdm.topic','fixture-push-magic','aabbccdd',1,true,false,true,true)`, enrolmentID, channel)

	binding := adesync.Binding{ServerID: server, CredentialVersion: credRev.String()}
	post, err := adesync.NewPostgresStore(app)
	if err != nil {
		t.Fatal(err)
	}
	if err = post.PutDefinedProfile(ctx, binding, profile, adesync.Target{Platform: "macos", Major: 27}, ade.ProfileDefinition{ProfileName: "Fixture offer profile"}); err != nil {
		t.Fatal(err)
	}
	macFamily := "Mac"
	sync := func(reset bool, status ade.ProfileStatus) {
		t.Helper()
		tx, e := post.BeginSync(ctx, binding)
		if e != nil {
			t.Fatal(e)
		}
		defer tx.Close(ctx)
		if reset {
			if e = tx.Reset(ctx); e != nil {
				t.Fatal(e)
			}
		}
		now := time.Now().UTC()
		profileID := profile
		if e = tx.Apply(ctx, []ade.Device{{SerialNumber: serial, ProfileUUID: &profileID, ProfileStatus: &status, DeviceFamily: &macFamily}}, now); e != nil {
			t.Fatal(e)
		}
		if e = tx.Commit(ctx, adesync.Cursor{Value: "fixture-offer-cursor", ObservedAt: now}); e != nil {
			t.Fatal(e)
		}
	}
	sync(true, "assigned")
	service, err := adesync.New(fixtureAssignment{}, post, binding, "https://control.example.invalid")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = service.Assign(ctx, profile, []string{serial}); err != nil {
		t.Fatal(err)
	}
	sync(false, "pushed")

	baseOffer := betaprogramme.RevisionOffer{
		Candidate: betaprogramme.Candidate{
			ServerID:          server,
			CredentialVersion: credRev,
			ChoiceID:          choiceID,
			MaterialID:        firstMaterial,
		},
		EnrolmentID:              enrolmentID,
		AuthenticationGeneration: generation,
		DeclarationIdentifier:    identifier,
	}
	firstBound, err := betaprogramme.OfferRevision(ctx, app, baseOffer)
	if err != nil {
		t.Fatalf("initial OfferRevision failed: %v", err)
	}
	if firstBound.RevisionID == uuid.Nil || len(firstBound.ServerToken) != 64 || firstBound.AssignmentReceiptID == uuid.Nil {
		t.Fatalf("unexpected initial binding: %+v", firstBound)
	}

	// Idempotent reoffer with exact expected revision succeeds and preserves original receipt.
	reoffer := baseOffer
	reoffer.ExpectedRevisionID = firstBound.RevisionID
	reoffer.ExpectedServerToken = firstBound.ServerToken
	again, err := betaprogramme.OfferRevision(ctx, app, reoffer)
	if err != nil || again != firstBound {
		t.Fatalf("idempotent reoffer failed: got=%+v want=%+v err=%v", again, firstBound, err)
	}

	// Stale credential, choice, generation or revision are all refused with ErrNotCurrent.
	t.Run("refuses-stale-inputs", func(t *testing.T) {
		staleCred := reoffer
		staleCred.CredentialVersion = uuid.New()
		if _, e := betaprogramme.OfferRevision(ctx, app, staleCred); !errors.Is(e, betaprogramme.ErrNotCurrent) {
			t.Fatalf("stale credential: want ErrNotCurrent, got %v", e)
		}
		staleChoice := reoffer
		staleChoice.ChoiceID = uuid.New()
		if _, e := betaprogramme.OfferRevision(ctx, app, staleChoice); !errors.Is(e, betaprogramme.ErrNotCurrent) {
			t.Fatalf("stale choice: want ErrNotCurrent, got %v", e)
		}
		staleGen := reoffer
		staleGen.AuthenticationGeneration = uuid.New()
		if _, e := betaprogramme.OfferRevision(ctx, app, staleGen); !errors.Is(e, betaprogramme.ErrNotCurrent) {
			t.Fatalf("stale generation: want ErrNotCurrent, got %v", e)
		}
		staleRev := reoffer
		staleRev.ExpectedRevisionID = uuid.New()
		if _, e := betaprogramme.OfferRevision(ctx, app, staleRev); !errors.Is(e, betaprogramme.ErrNotCurrent) {
			t.Fatalf("stale expected revision: want ErrNotCurrent, got %v", e)
		}
		staleToken := reoffer
		staleToken.ExpectedServerToken = "0000000000000000000000000000000000000000000000000000000000000000"
		if _, e := betaprogramme.OfferRevision(ctx, app, staleToken); !errors.Is(e, betaprogramme.ErrNotCurrent) {
			t.Fatalf("stale expected token: want ErrNotCurrent, got %v", e)
		}
	})

	// Material rotation yields a distinct ServerToken and preserves original receipt and binding.
	t.Run("rotation-preserves-receipt-and-forbids-token-reuse", func(t *testing.T) {
		write(`UPDATE mdm_beta_publication_material SET withdrawn_at=clock_timestamp() WHERE id=$1`, firstMaterial)
		secondMaterial := uuid.New()
		seedMaterial(secondMaterial, credRev)
		// Reoffering withdrawn first material is refused.
		if _, e := betaprogramme.OfferRevision(ctx, app, reoffer); !errors.Is(e, betaprogramme.ErrNotCurrent) {
			t.Fatalf("withdrawn reoffer: want ErrNotCurrent, got %v", e)
		}
		secondOffer := baseOffer
		secondOffer.MaterialID = secondMaterial
		secondBound, e := betaprogramme.OfferRevision(ctx, app, secondOffer)
		if e != nil {
			t.Fatalf("rotated OfferRevision failed: %v", e)
		}
		if secondBound.DeclarationID != firstBound.DeclarationID || secondBound.RevisionID == firstBound.RevisionID || secondBound.ServerToken == firstBound.ServerToken {
			t.Fatalf("rotation must create a new revision and distinct ServerToken: first=%+v second=%+v", firstBound, secondBound)
		}
		// Original receipt in mdm_beta_private_publications is unchanged.
		var receipt uuid.UUID
		if e := fixture.QueryRow(ctx, `SELECT assignment_receipt_id FROM mdm_beta_private_publications WHERE choice_id=$1 AND material_id=$2`, choiceID, firstMaterial).Scan(&receipt); e != nil || receipt != firstBound.AssignmentReceiptID {
			t.Fatalf("original publication receipt changed after rotation: got=%v want=%v err=%v", receipt, firstBound.AssignmentReceiptID, e)
		}
		// Database trigger refuses binding firstBound.ServerToken to secondMaterial.
		_, triggerErr := app.Exec(ctx, `INSERT INTO mdm_beta_revision_bindings
 (revision_id,declaration_id,server_token,enrolment_id,authentication_generation,choice_id,material_id,assignment_receipt_id)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8)`,
			firstBound.RevisionID, firstBound.DeclarationID, firstBound.ServerToken, enrolmentID, uuid.New(), choiceID, secondMaterial, secondBound.AssignmentReceiptID)
		var pgErr *pgconn.PgError
		if !errors.As(triggerErr, &pgErr) || pgErr.Code != "23514" {
			t.Fatalf("expected DB trigger to forbid remapping ServerToken to different material, got %v", triggerErr)
		}
		// Stale-assignment reoffer on rotated material is refused and leaves its receipt unchanged.
		if _, e := service.Assign(ctx, profile, []string{serial}); e != nil {
			t.Fatal(e)
		}
		sync(false, "pushed")
		staleSecond := secondOffer
		staleSecond.ExpectedRevisionID = secondBound.RevisionID
		staleSecond.ExpectedServerToken = secondBound.ServerToken
		if _, e := betaprogramme.OfferRevision(ctx, app, staleSecond); !errors.Is(e, betaprogramme.ErrNotCurrent) {
			t.Fatalf("stale-assignment reoffer on OfferRevision: want ErrNotCurrent, got %v", e)
		}
		var rotatedReceipt uuid.UUID
		if e := fixture.QueryRow(ctx, `SELECT assignment_receipt_id FROM mdm_beta_private_publications WHERE choice_id=$1 AND material_id=$2`, choiceID, secondMaterial).Scan(&rotatedReceipt); e != nil || rotatedReceipt != secondBound.AssignmentReceiptID {
			t.Fatalf("rotated publication receipt changed after stale reoffer: got=%v want=%v err=%v", rotatedReceipt, secondBound.AssignmentReceiptID, e)
		}
		// Withdrawal refuses subsequent offer.
		sync(false, "removed")
		thirdMaterial := uuid.New()
		write(`UPDATE mdm_beta_publication_material SET withdrawn_at=clock_timestamp() WHERE id=$1`, secondMaterial)
		seedMaterial(thirdMaterial, credRev)
		withdrawnOffer := baseOffer
		withdrawnOffer.MaterialID = thirdMaterial
		if _, e := betaprogramme.OfferRevision(ctx, app, withdrawnOffer); !errors.Is(e, betaprogramme.ErrNotCurrent) {
			t.Fatalf("withdrawn assignment offer: want ErrNotCurrent, got %v", e)
		}
	})

	// App role cannot mutate bindings or read sealed custody.
	t.Run("app-role-remains-append-only-and-opaque", func(t *testing.T) {
		for _, sql := range []string{
			`SELECT ciphertext FROM mdm_beta_publication_material`,
			`SELECT choice_id FROM mdm_beta_private_publications`,
			`DELETE FROM mdm_beta_revision_bindings`,
			`DELETE FROM mdm_beta_declaration_issuances`,
		} {
			var denied *pgconn.PgError
			if _, e := app.Exec(ctx, sql); !errors.As(e, &denied) || denied.Code != "42501" {
				t.Fatalf("expected 42501 privilege denial for %q, got %v", sql, e)
			}
		}
	})
}
