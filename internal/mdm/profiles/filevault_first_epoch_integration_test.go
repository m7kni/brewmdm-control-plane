package profiles

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/filevault"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

type firstEpochCustody struct{ key []byte }

func (c firstEpochCustody) CurrentWrappingKey() (brewcrypto.WrappingKey, error) {
	return brewcrypto.WrappingKey{Version: 1, Material: append([]byte(nil), c.key...)}, nil
}
func (c firstEpochCustody) WrappingKey(_ uint32) (brewcrypto.WrappingKey, error) {
	return c.CurrentWrappingKey()
}

type firstEpochFixture struct {
	h       *testdb.Harness
	ctx     context.Context
	service *Service
}

func newFirstEpochFixture(t *testing.T) firstEpochFixture {
	t.Helper()
	h := startProfileSchemaWithLedger(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	t.Cleanup(cancel)
	var instanceID string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT instance_id FROM brewmdm_instance_identity WHERE singleton`).Scan(&instanceID); err != nil {
		t.Fatal(err)
	}
	manager, err := brewcrypto.NewInstanceDEKManager(instanceID, brewcrypto.NewEnvelopeStore(h.ApplicationPool()), firstEpochCustody{bytes.Repeat([]byte{0x24}, 32)}, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := filevault.NewEscrowKeyService(manager)
	if err != nil {
		t.Fatal(err)
	}
	service, err := NewService(NewPostgresStore(h.ApplicationPool(), audit.NewPostgresAppender()), fixtureValidator(t))
	if err != nil {
		t.Fatal(err)
	}
	service.SetFileVaultEscrowKeys(keys)
	return firstEpochFixture{h: h, ctx: ctx, service: service}
}

func (x firstEpochFixture) keyRows(t *testing.T) (total, active, audits int) {
	t.Helper()
	if err := x.h.ApplicationPool().QueryRow(x.ctx, `SELECT (SELECT count(*) FROM mdm_filevault_escrow_keys),(SELECT count(*) FROM mdm_filevault_escrow_keys WHERE state='active'),(SELECT count(*) FROM audit_events WHERE event_type='mdm.filevault.escrow-key-created')`).Scan(&total, &active, &audits); err != nil {
		t.Fatal(err)
	}
	return total, active, audits
}

type refusedGenerationReader struct{ reads int }

func (r *refusedGenerationReader) Read(_ []byte) (int, error) {
	r.reads++
	return 0, errors.New("unexpected randomness request before Owner authorization")
}

func TestFileVaultFirstEpochStaleOwnerRefusedBeforeGeneration(t *testing.T) {
	x := newFirstEpochFixture(t)
	owner := seedProfileOwner(x.ctx, t, x.h)
	enrolment := seedProfileDeliveryTarget(x.ctx, t, x.h)
	if _, err := x.h.AdminPool().Exec(x.ctx, `UPDATE sessions SET fresh_at=clock_timestamp()-interval '6 minutes' WHERE id=$1`, owner.ID); err != nil {
		t.Fatal(err)
	}
	// This sequential test restores the process-edge random source before
	// this package's parallel tests are released.
	original := rand.Reader
	reader := &refusedGenerationReader{}
	rand.Reader = reader
	defer func() { rand.Reader = original }()
	_, err := x.service.SaveFileVaultEditor(x.ctx, owner, firstEpochRequest(enrolment), "filevault-first-epoch-stale-owner")
	if !errors.Is(err, ErrForbidden) || reader.reads != 0 {
		t.Fatalf("stale Owner result=%v randomness reads=%d", err, reader.reads)
	}
	if total, _, audits := x.keyRows(t); total != 0 || audits != 0 {
		t.Fatalf("stale Owner created %d epochs and %d audits", total, audits)
	}
}

func firstEpochRequest(enrolment uuid.UUID) FileVaultEditorSaveRequest {
	return FileVaultEditorSaveRequest{EnrolmentID: enrolment.String(), DisplayName: "FileVault custody", ProfileIdentifier: "com.example.filevault", Payload: []byte(`{"mode":"escrow_only","location":"IT"}`)}
}

// TestFileVaultEditorFirstSaveCreatesTheSealedAuditedEpoch proves atomic
// persistence of sealed epoch 1, its Owner audit and its document binding.
// Generation currently precedes the save transaction.
func TestFileVaultEditorFirstSaveCreatesTheSealedAuditedEpoch(t *testing.T) {
	t.Parallel()
	x := newFirstEpochFixture(t)
	owner := seedProfileOwner(x.ctx, t, x.h)
	enrolment := seedProfileDeliveryTarget(x.ctx, t, x.h)

	// Issue #93 AC1/AC2: FileVault editor requires fresh operations.create, so an
	// Auditor is refused without creating any epoch or audit row.
	auditor := seedProfileOwnerWithRole(x.ctx, t, x.h, "auditor")
	if _, err := x.service.SaveFileVaultEditor(x.ctx, auditor, firstEpochRequest(enrolment), "filevault-first-epoch-auditor"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("auditor first save = %v", err)
	}
	if total, _, audits := x.keyRows(t); total != 0 || audits != 0 {
		t.Fatalf("refused save created %d epoch(s), %d audit(s)", total, audits)
	}

	saved, err := x.service.SaveFileVaultEditor(x.ctx, owner, firstEpochRequest(enrolment), "filevault-first-epoch-create")
	if err != nil {
		t.Fatalf("first FileVault editor save on an instance without an escrow epoch: %v", err)
	}
	if saved.Document.EscrowEpoch != 1 || saved.Document.CertificateUUID == "" {
		t.Fatalf("first document %+v", saved.Document)
	}
	if total, active, audits := x.keyRows(t); total != 1 || active != 1 || audits != 1 {
		t.Fatalf("first save left %d epoch(s), %d active, %d creation audit(s)", total, active, audits)
	}
	var keyID uuid.UUID
	var epoch int64
	var der, digest, nonce, ciphertext, tag []byte
	var dekGeneration, aadVersion int
	if err = x.h.ApplicationPool().QueryRow(x.ctx, `SELECT id,epoch,certificate_der,certificate_digest,dek_generation,aad_version,key_nonce,key_ciphertext,key_tag FROM mdm_filevault_escrow_keys WHERE state='active'`).Scan(&keyID, &epoch, &der, &digest, &dekGeneration, &aadVersion, &nonce, &ciphertext, &tag); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(der)
	if epoch != 1 || !bytes.Equal(sum[:], digest) || dekGeneration != 1 || aadVersion != 1 || len(nonce) != 12 || len(tag) != 16 || len(ciphertext) == 0 {
		t.Fatalf("epoch row is not a sealed epoch 1: epoch=%d dek=%d aad=%d nonce=%d tag=%d", epoch, dekGeneration, aadVersion, len(nonce), len(tag))
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	if certificate.Subject.CommonName != "BrewMDM FileVault Recovery Key Escrow" || len(certificate.Subject.OrganizationalUnit) != 1 || certificate.Subject.OrganizationalUnit[0] != "epoch 1" {
		t.Fatalf("certificate subject %q", certificate.Subject.String())
	}
	// The sealed column is not a plaintext PKCS#8 key.
	if _, err := x509.ParsePKCS8PrivateKey(ciphertext); err == nil {
		t.Fatal("escrow private key stored in clear")
	}
	var actor uuid.UUID
	var subjectNull bool
	var data string
	if err = x.h.ApplicationPool().QueryRow(x.ctx, `SELECT actor_user_id,subject_id IS NULL,data::text FROM audit_events WHERE event_type='mdm.filevault.escrow-key-created'`).Scan(&actor, &subjectNull, &data); err != nil {
		t.Fatal(err)
	}
	if actor.String() != owner.UserID || !subjectNull || data != `{"epoch": 1, "schemaVersion": 1}` {
		t.Fatalf("creation audit actor=%s subjectNull=%v data=%s", actor, subjectNull, data)
	}
	var profileRaw []byte
	if err = x.h.ApplicationPool().QueryRow(x.ctx, `SELECT raw_profile FROM mdm_profiles WHERE id=$1`, saved.Document.ProfileID).Scan(&profileRaw); err != nil {
		t.Fatal(err)
	}
	parsed, err := parseProfilePlist(profileRaw)
	if err != nil {
		t.Fatal(err)
	}
	content, err := base64.StdEncoding.DecodeString(parsed.payloads[0].value.dict["PayloadContent"].text)
	if err != nil || !bytes.Equal(content, der) {
		t.Fatalf("profile certificate is not the created epoch: %v", err)
	}
	var boundKey uuid.UUID
	if err = x.h.ApplicationPool().QueryRow(x.ctx, `SELECT escrow_key_id FROM mdm_profile_document_payloads WHERE document_id=$1 AND payload_role='filevault.escrow-certificate'`, saved.Document.ID).Scan(&boundKey); err != nil || boundKey != keyID {
		t.Fatalf("document role bound to %s, want %s: %v", boundKey, keyID, err)
	}

	// A later save reuses the epoch: no second key and no second audit.
	request := firstEpochRequest(enrolment)
	request.DocumentID = saved.Document.ID
	request.Payload = []byte(`{"mode":"escrow_only","location":"Desk"}`)
	if _, err = x.service.SaveFileVaultEditor(x.ctx, owner, request, "filevault-first-epoch-revise"); err != nil {
		t.Fatal(err)
	}
	if total, active, audits := x.keyRows(t); total != 1 || active != 1 || audits != 1 {
		t.Fatalf("revision left %d epoch(s), %d active, %d creation audit(s)", total, active, audits)
	}
}

// TestFileVaultEditorFirstEpochCommitsOnlyWithItsDocument proves the epoch and
// its audit roll back with a first save that fails inside the save
// transaction, after the epoch was stored: no epoch exists without a document.
func TestFileVaultEditorFirstEpochCommitsOnlyWithItsDocument(t *testing.T) {
	t.Parallel()
	x := newFirstEpochFixture(t)
	owner := seedProfileOwner(x.ctx, t, x.h)
	enrolment := seedProfileDeliveryTarget(x.ctx, t, x.h)
	// Fail the document revision insert, which runs after the epoch insert in
	// the same transaction.
	if _, err := x.h.MigrationPool().Exec(x.ctx, `CREATE FUNCTION first_epoch_test_refusal() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN RAISE EXCEPTION 'first epoch test refusal'; END$$`); err != nil {
		t.Fatal(err)
	}
	if _, err := x.h.MigrationPool().Exec(x.ctx, `CREATE TRIGGER first_epoch_test_refusal BEFORE INSERT ON mdm_profile_document_revisions FOR EACH ROW EXECUTE FUNCTION first_epoch_test_refusal()`); err != nil {
		t.Fatal(err)
	}
	if _, err := x.service.SaveFileVaultEditor(x.ctx, owner, firstEpochRequest(enrolment), "filevault-first-epoch-refused"); err == nil {
		t.Fatal("a first save whose document insert failed succeeded")
	}
	var documents int
	if err := x.h.ApplicationPool().QueryRow(x.ctx, `SELECT count(*) FROM mdm_profile_documents`).Scan(&documents); err != nil || documents != 0 {
		t.Fatalf("refused save left %d document(s): %v", documents, err)
	}
	if total, _, audits := x.keyRows(t); total != 0 || audits != 0 {
		t.Fatalf("a rolled-back first save left %d epoch(s), %d audit(s)", total, audits)
	}
	if _, err := x.h.MigrationPool().Exec(x.ctx, `DROP TRIGGER first_epoch_test_refusal ON mdm_profile_document_revisions`); err != nil {
		t.Fatal(err)
	}
	if _, err := x.service.SaveFileVaultEditor(x.ctx, owner, firstEpochRequest(enrolment), "filevault-first-epoch-after-refusal"); err != nil {
		t.Fatal(err)
	}
	if total, active, audits := x.keyRows(t); total != 1 || active != 1 || audits != 1 {
		t.Fatalf("save after the refusal left %d epoch(s), %d active, %d audit(s)", total, active, audits)
	}
}

// TestFileVaultEditorConcurrentFirstSavesCreateOneEpoch: racing first saves on
// two enrolments commit one epoch; a loser is refused as a conflict and its
// retry binds the committed epoch.
func TestFileVaultEditorConcurrentFirstSavesCreateOneEpoch(t *testing.T) {
	t.Parallel()
	x := newFirstEpochFixture(t)
	owner := seedProfileOwner(x.ctx, t, x.h)
	enrolments := []uuid.UUID{seedProfileDeliveryTarget(x.ctx, t, x.h), seedProfileDeliveryTarget(x.ctx, t, x.h)}
	errs := make([]error, len(enrolments))
	var group sync.WaitGroup
	for i, enrolment := range enrolments {
		group.Add(1)
		go func(i int, enrolment uuid.UUID) {
			defer group.Done()
			_, errs[i] = x.service.SaveFileVaultEditor(x.ctx, owner, firstEpochRequest(enrolment), "filevault-first-epoch-race-"+enrolment.String())
		}(i, enrolment)
	}
	group.Wait()
	succeeded := 0
	for i, err := range errs {
		switch {
		case err == nil:
			succeeded++
		case errors.Is(err, ErrConflict):
			if _, err = x.service.SaveFileVaultEditor(x.ctx, owner, firstEpochRequest(enrolments[i]), "filevault-first-epoch-retry-"+enrolments[i].String()); err != nil {
				t.Fatalf("retry after losing the first-epoch race: %v", err)
			}
		default:
			t.Fatalf("racing first save: %v", err)
		}
	}
	if succeeded == 0 {
		t.Fatal("no racing first save succeeded")
	}
	if total, active, audits := x.keyRows(t); total != 1 || active != 1 || audits != 1 {
		t.Fatalf("racing first saves left %d epoch(s), %d active, %d audit(s)", total, active, audits)
	}
	var epochs int
	if err := x.h.ApplicationPool().QueryRow(x.ctx, `SELECT count(DISTINCT escrow_key_id) FROM mdm_profile_document_payloads WHERE payload_role='filevault.escrow-certificate'`).Scan(&epochs); err != nil || epochs != 1 {
		t.Fatalf("documents bound %d distinct epochs: %v", epochs, err)
	}
}
