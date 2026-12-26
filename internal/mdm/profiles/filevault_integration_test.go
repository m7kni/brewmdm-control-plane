package profiles

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/db/migrations"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestFileVaultEditorBindsActiveCertificateAndRevalidatesEpoch(t *testing.T) {
	t.Parallel()
	for _, migrated := range []bool{false, true} {
		name := "fresh"
		if migrated {
			name = "migrated"
		}
		t.Run(name, func(t *testing.T) { testFileVaultEditorCertificate(t, migrated) })
	}
}

func testFileVaultEditorCertificate(t *testing.T, migrated bool) {
	ctx := context.Background()
	source, sourceErr := dbschema.Source()
	if sourceErr != nil {
		t.Fatal(sourceErr)
	}
	var h *testdb.Harness
	if !migrated {
		h = testdb.StartWithSchema(t, source)
	} else {
		h = testdb.StartEmpty(t)
		prior := source.Steps[len(source.Steps)-1]
		compressed, err := migrations.Files.ReadFile("snapshots/" + prior.FromDigest + ".sql.gz")
		if err != nil {
			t.Fatal(err)
		}
		reader, err := gzip.NewReader(bytes.NewReader(compressed))
		if err != nil {
			t.Fatal(err)
		}
		sql, err := io.ReadAll(reader)
		if err != nil {
			t.Fatal(err)
		}
		if err := reader.Close(); err != nil {
			t.Fatal(err)
		}
		baseline := appschema.Source{SQL: sql, Digest: sha256.Sum256(sql), Steps: source.Steps[:len(source.Steps)-1]}
		if err := appschema.Apply(ctx, h.MigrationPool(), baseline); err != nil {
			t.Fatal(err)
		}
		if err := appschema.Apply(ctx, h.MigrationPool(), source); err != nil {
			t.Fatal(err)
		}
	}
	owner := seedProfileOwner(ctx, t, h)
	enrolment := seedProfileDeliveryTarget(ctx, t, h)
	cert := []byte("synthetic-public-certificate")
	digest := sha256.Sum256(cert)
	key := uuid.New()
	_, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_filevault_escrow_keys(id,epoch,state,certificate_der,certificate_digest,dek_generation,aad_version,key_nonce,key_ciphertext,key_tag) VALUES($1,1,'active',$2,$3,1,1,$4,$5,$6)`, key, cert, digest[:], make([]byte, 12), []byte{1}, make([]byte, 16))
	if err != nil {
		t.Fatal(err)
	}
	service, err := NewService(NewPostgresStore(h.ApplicationPool(), audit.NewPostgresAppender()), fixtureValidator(t))
	if err != nil {
		t.Fatal(err)
	}
	request := FileVaultEditorSaveRequest{EnrolmentID: enrolment.String(), DisplayName: "FileVault custody", ProfileIdentifier: "com.example.filevault", Payload: []byte(`{"mode":"escrow_only","location":"IT"}`)}
	for _, raw := range []string{`{"mode":"enforce","location":"IT","showRecoveryKey":null}`, `{"mode":"enforce","location":"IT","deferForceAtUserLoginMaxBypassAttempts":10000}`, `{"mode":"enforce","location":"IT","deferDontAskAtUserLogout":"false"}`} {
		invalid := request
		invalid.Payload = []byte(raw)
		if _, err := service.SaveFileVaultEditor(ctx, owner, invalid, "filevault-invalid-scalar-key"); !errors.Is(err, ErrInvalidProfile) {
			t.Fatalf("invalid generated scalar was accepted: %v", err)
		}
		var count int
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_profile_documents)+(SELECT count(*) FROM mdm_profiles)`).Scan(&count); err != nil || count != 0 {
			t.Fatalf("refused scalar persisted editor/profile material: %d %v", count, err)
		}
	}
	first, err := service.SaveFileVaultEditor(ctx, owner, request, "filevault-epoch-create-key")
	if err != nil {
		t.Fatal(err)
	}
	if first.Document.CertificateUUID == "" || first.Document.EscrowUUID == "" || first.Document.EscrowEpoch != 1 {
		t.Fatalf("document %+v", first.Document)
	}
	var profileRaw []byte
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT raw_profile FROM mdm_profiles WHERE id=$1`, first.Document.ProfileID).Scan(&profileRaw); err != nil {
		t.Fatal(err)
	}
	parsed, err := parseProfilePlist(profileRaw)
	if err != nil {
		t.Fatal(err)
	}
	if len(parsed.payloads) != 2 {
		t.Fatalf("payload count %d", len(parsed.payloads))
	}
	encoded := parsed.payloads[0].value.dict["PayloadContent"]
	decoded, err := base64.StdEncoding.DecodeString(encoded.text)
	if err != nil || !bytes.Equal(decoded, cert) {
		t.Fatalf("profile certificate did not match active DER: %v", err)
	}
	ref, _ := stringField(parsed.payloads[1].value, "EncryptCertPayloadUUID")
	if ref != first.Document.CertificateUUID {
		t.Fatalf("escrow reference %q != %q", ref, first.Document.CertificateUUID)
	}
	// Issue #93 AC1/AC2: FileVault editor requires fresh operations.create; an
	// Auditor is refused while an Operator with fresh confirmation is allowed.
	auditor := seedProfileOwnerWithRole(ctx, t, h, "auditor")
	if _, err = service.SaveFileVaultEditor(ctx, auditor, request, "filevault-auditor-denied"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("auditor save = %v", err)
	}
	if _, err = h.AdminPool().Exec(ctx, `UPDATE sessions SET fresh_at=clock_timestamp()-interval '6 minutes' WHERE id=$1`, owner.ID); err != nil {
		t.Fatal(err)
	}
	// The aged-proof refusal is the step-up one, so the console prompts in
	// place (#1550).
	signal := auth.WithStepUpSignal(ctx)
	if _, err = service.SaveFileVaultEditor(signal, owner, request, "filevault-stale-denied"); !errors.Is(err, ErrForbidden) || !auth.StepUpRequired(signal) {
		t.Fatalf("stale owner save = %v, step-up marked=%t", err, auth.StepUpRequired(signal))
	}
	if _, err = h.AdminPool().Exec(ctx, `UPDATE sessions SET fresh_at=clock_timestamp() WHERE id=$1`, owner.ID); err != nil {
		t.Fatal(err)
	}
	request.DocumentID = first.Document.ID
	request.Payload = []byte(`{"mode":"escrow_only","location":"Desk"}`)
	second, err := service.SaveFileVaultEditor(ctx, owner, request, "filevault-epoch-revise-key")
	if err != nil {
		t.Fatalf("revision with same stable escrow UUID failed: %v", err)
	}
	if second.Document.ProfileUUID != first.Document.ProfileUUID || second.Document.EscrowUUID != first.Document.EscrowUUID || second.Assignment.ProfileUUID == first.Assignment.ProfileUUID || second.Document.ProfileID == first.Document.ProfileID {
		t.Fatal("second full save confused document and materialized identity")
	}
	_, err = h.ApplicationPool().Exec(ctx, `UPDATE mdm_filevault_escrow_keys SET state='decrypt_only' WHERE id=$1`, key)
	if err != nil {
		t.Fatal(err)
	}
	_, err = service.SaveFileVaultEditor(ctx, owner, request, "filevault-epoch-stale-key")
	if !errors.Is(err, ErrConflict) {
		t.Fatalf("retired cert accepted: %v", err)
	}
	newKey := uuid.New()
	newCert := []byte("synthetic-replacement-public-certificate")
	newDigest := sha256.Sum256(newCert)
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_filevault_escrow_keys(id,epoch,state,certificate_der,certificate_digest,dek_generation,aad_version,key_nonce,key_ciphertext,key_tag) VALUES($1,2,'active',$2,$3,1,1,$4,$5,$6)`, newKey, newCert, newDigest[:], make([]byte, 12), []byte{1}, make([]byte, 16)); err != nil {
		t.Fatal(err)
	}
	rotated, err := service.SaveFileVaultEditor(ctx, owner, request, "filevault-new-certificate-save")
	if err != nil {
		t.Fatal(err)
	}
	if rotated.Document.ID != first.Document.ID || rotated.Document.ProfileUUID != first.Document.ProfileUUID || rotated.Document.EscrowUUID != first.Document.EscrowUUID || rotated.Document.CertificateUUID == first.Document.CertificateUUID || rotated.Document.EscrowEpoch != 2 || rotated.Assignment.ProfileUUID == second.Assignment.ProfileUUID {
		t.Fatalf("certificate rotation identity %+v", rotated)
	}
	var material []byte
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT raw_profile FROM mdm_profiles WHERE id=$1`, rotated.Document.ProfileID).Scan(&material); err != nil {
		t.Fatal(err)
	}
	tx, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	reused, err := MaterializeFileVaultTx(ctx, tx, material)
	_ = tx.Rollback(ctx)
	if err != nil || reused.String() != rotated.Document.ProfileID {
		t.Fatalf("exact material reuse %s %v", reused, err)
	}
	collision := append(append([]byte(nil), material...), '\n')
	collisionDigest := sha256.Sum256(collision)
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,display_name,raw_profile,raw_sha256,payload_types,source) SELECT $2,profile_identifier,profile_uuid,display_name,$3,$4,payload_types,'layer_compiled' FROM mdm_profiles WHERE id=$1`, rotated.Document.ProfileID, uuid.New(), collision, collisionDigest[:]); err != nil {
		t.Fatal(err)
	}
	tx, err = h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_, err = MaterializeFileVaultTx(ctx, tx, material)
	_ = tx.Rollback(ctx)
	if !errors.Is(err, ErrInvalidProfile) {
		t.Fatalf("UUID collision with different actual bytes not refused: %v", err)
	}
	var roles int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_profile_document_payloads WHERE document_id=$1`, first.Document.ID).Scan(&roles); err != nil || roles != 6 {
		t.Fatalf("revision role retention = %d %v", roles, err)
	}
	// The schema must reject cross-document UUID/profile reuse even for a
	// syntactically valid FileVault document, and keep PPPC present-only.
	foreign := uuid.New()
	foreignAssignment := uuid.New()
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_profile_assignments(id,enrolment_id,profile_identifier,desired_present,desired_route,route_reason,route_input_digest,generation,transition_state) VALUES($1,$2,'com.example.foreign-filevault',false,'imperative','imperative_below_product_floor',$3,1,'absent')`, foreignAssignment, enrolment, make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	// A second FileVault document on one enrolment is already forbidden by the
	// singleton index; use PPPC to challenge ownership independently of it.
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_profile_documents(id,enrolment_id,assignment_id,profile_identifier,profile_uuid,payload_uuid) VALUES($1,$2,$3,'com.example.foreign-filevault',$4,$5)`, foreign, enrolment, foreignAssignment, uuid.New(), uuid.New()); err != nil {
		t.Fatal(err)
	}
	constraint := func(err error, code string) {
		t.Helper()
		var pgerr *pgconn.PgError
		if !errors.As(err, &pgerr) || pgerr.Code != code {
			t.Fatalf("expected schema constraint %s, got %v", code, err)
		}
	}
	_, err = h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_profile_document_revisions(id,document_id,profile_id,canonical_payload) VALUES($1,$2,$3,'{}')`, uuid.New(), foreign, rotated.Document.ProfileID)
	constraint(err, "23503")
	_, err = h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_profile_document_revisions(id,document_id,profile_id,canonical_payload) VALUES($1,$2,NULL,'{"mode":"exclude"}')`, uuid.New(), foreign)
	constraint(err, "23514")
	foreignProfile, foreignRevision := uuid.New(), uuid.New()
	foreignRaw := []byte("constructed foreign profile")
	foreignDigest := sha256.Sum256(foreignRaw)
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,display_name,raw_profile,raw_sha256,payload_types,source) VALUES($1,'com.example.foreign-filevault',$2,'Foreign',$3,$4,ARRAY['com.apple.TCC.configuration-profile-policy'],'editor_pppc')`, foreignProfile, uuid.New(), foreignRaw, foreignDigest[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_profile_document_revisions(id,document_id,profile_id,canonical_payload) VALUES($1,$2,$3,'{}')`, foreignRevision, foreign, foreignProfile); err != nil {
		t.Fatal(err)
	}
	_, err = h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_profile_document_payloads(document_id,revision_id,payload_role,payload_uuid) VALUES($1,$2,'filevault.escrow',$3)`, foreign, foreignRevision, first.Document.EscrowUUID)
	constraint(err, "23503")
}
