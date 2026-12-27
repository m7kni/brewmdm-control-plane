package profiles

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/micromdm/plist"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/filevault"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
)

type FileVaultEditorSaveRequest struct {
	DocumentID        string          `json:"documentId,omitempty"`
	EnrolmentID       string          `json:"enrolmentId"`
	DisplayName       string          `json:"displayName"`
	ProfileIdentifier string          `json:"profileIdentifier"`
	Payload           json.RawMessage `json:"payload"`
}
type FileVaultEditorDocument struct {
	ID                string          `json:"id"`
	RevisionID        string          `json:"revisionId"`
	ProfileID         string          `json:"profileId"`
	EnrolmentID       string          `json:"enrolmentId"`
	DisplayName       string          `json:"displayName"`
	ProfileIdentifier string          `json:"profileIdentifier"`
	ProfileUUID       string          `json:"profileUuid"`
	EscrowUUID        string          `json:"escrowUuid"`
	CertificateUUID   string          `json:"certificateUuid"`
	EnableUUID        string          `json:"enableUuid,omitempty"`
	EscrowEpoch       int64           `json:"escrowEpoch"`
	Payload           json.RawMessage `json:"payload"`
	// RotationIntervalMonths is the document's scheduled key rotation
	// interval; nil is no schedule (BMC-0385).
	RotationIntervalMonths *int `json:"rotationIntervalMonths"`
}

// Nulls denote an absent source, not an invented profile/certificate identity.
func (document FileVaultEditorDocument) MarshalJSON() ([]byte, error) {
	type projection FileVaultEditorDocument
	if document.ProfileID == "" {
		return json.Marshal(struct {
			projection
			ProfileID       *string `json:"profileId"`
			CertificateUUID *string `json:"certificateUuid"`
			EscrowEpoch     *int64  `json:"escrowEpoch"`
		}{projection: projection(document)})
	}
	return json.Marshal(projection(document))
}

type FileVaultEditorSaveResponse struct {
	Document   FileVaultEditorDocument `json:"document"`
	Assignment Delivery                `json:"assignment"`
}
type fileVaultInput struct {
	Mode            string `json:"mode"`
	Location        string `json:"location"`
	BypassAttempts  *int64 `json:"deferForceAtUserLoginMaxBypassAttempts,omitempty"`
	DontAskAtLogout bool   `json:"deferDontAskAtUserLogout,omitempty"`
	ShowRecoveryKey bool   `json:"showRecoveryKey,omitempty"`
}

func validateFileVaultInput(raw []byte) error {
	_, err := parseFileVaultInput(raw)
	return err
}
func parseFileVaultInput(raw []byte) (fileVaultInput, error) {
	var value fileVaultInput
	if len(raw) == 0 || len(raw) > 4096 || !utf8.Valid(raw) {
		return value, ErrInvalidProfile
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	opening, err := decoder.Token()
	if err != nil || opening != json.Delim('{') {
		return value, ErrInvalidProfile
	}
	fields := map[string]json.RawMessage{}
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return value, ErrInvalidProfile
		}
		key, ok := token.(string)
		if !ok {
			return value, ErrInvalidProfile
		}
		if _, duplicate := fields[key]; duplicate {
			return value, ErrInvalidProfile
		}
		var field json.RawMessage
		if err = decoder.Decode(&field); err != nil {
			return value, ErrInvalidProfile
		}
		fields[key] = field
	}
	closing, err := decoder.Token()
	if err != nil || closing != json.Delim('}') {
		return value, ErrInvalidProfile
	}
	if _, err = decoder.Token(); err != io.EOF {
		return value, ErrInvalidProfile
	}
	// Unknown keys are refused before unmarshalling; no UUID, DER or credentials
	// can be smuggled into canonical_payload or a generated plist.
	allowed := map[string]bool{"mode": true, "location": true, "deferForceAtUserLoginMaxBypassAttempts": true, "deferDontAskAtUserLogout": true, "showRecoveryKey": true}
	// Name the smallest forbidden field, not whichever the map yields first, so
	// the same request is refused with the same field every time.
	forbidden := make([]string, 0, len(fields))
	for key := range fields {
		if !allowed[key] {
			forbidden = append(forbidden, key)
		}
	}
	if len(forbidden) > 0 {
		sort.Strings(forbidden)
		return value, &ErrFileVaultParameter{Key: forbidden[0]}
	}
	if err := json.Unmarshal(raw, &value); err != nil {
		return value, ErrInvalidProfile
	}
	if err := validateFileVaultEditorScalars(fields, value.Mode); err != nil {
		return value, err
	}
	if value.Mode != "enforce" && value.Mode != "escrow_only" && value.Mode != "exclude" {
		return value, ErrInvalidProfile
	}
	if strings.TrimSpace(value.Location) == "" || len(value.Location) > 256 || strings.ContainsRune(value.Location, 0) {
		return value, ErrInvalidProfile
	}
	if value.BypassAttempts != nil && (*value.BypassAttempts < -1 || *value.BypassAttempts > 9999) {
		return value, ErrInvalidProfile
	}
	if value.Mode != "enforce" && (value.BypassAttempts != nil || value.DontAskAtLogout || value.ShowRecoveryKey) {
		return value, ErrInvalidProfile
	}
	return value, nil
}

type ErrFileVaultParameter struct{ Key string }

func (e *ErrFileVaultParameter) Error() string        { return "forbidden FileVault editor field: " + e.Key }
func (e *ErrFileVaultParameter) Is(target error) bool { return target == ErrInvalidProfile }

func fileVaultTarget(target schema.Target, mode string) error {
	if target.OS != "macOS" || target.Channel != "device" || target.Scope != "system" || target.Enrollment == "user" {
		return ErrForbidden
	}
	for _, name := range []string{"com.apple.security.pkcs1", "com.apple.security.FDERecoveryKeyEscrow"} {
		if err := schema.Validate(schema.FamilyProfile, name, target); err != nil {
			return ErrForbidden
		}
	}
	if mode == "enforce" {
		if err := schema.Validate(schema.FamilyProfile, "com.apple.MCX.FileVault2", target); err != nil {
			return ErrForbidden
		}
	}
	return nil
}

func (service *Service) SaveFileVaultEditor(ctx context.Context, session auth.Session, request FileVaultEditorSaveRequest, key string) (FileVaultEditorSaveResponse, error) {
	store, ok := service.store.(*PostgresStore)
	if !ok || !canonicalid.Valid(request.EnrolmentID) || !validPayloadIdentifier(request.ProfileIdentifier) || request.DisplayName == "" || len(request.DisplayName) > EditorDisplayNameMaxBytes || !adminapi.MDMIdempotencyKeyLongEnough(len(key)) {
		return FileVaultEditorSaveResponse{}, ErrInvalidDelivery
	}
	input, err := parseFileVaultInput(request.Payload)
	if err != nil {
		return FileVaultEditorSaveResponse{}, err
	}
	readSession, err := editorDocumentReader(session)
	if err != nil {
		return FileVaultEditorSaveResponse{}, err
	}
	identityKey := session.UserID + "\x00" + key
	if session.AgentGrant != nil {
		identityKey = session.AgentGrant.TokenID.String() + "\x00" + identityKey
	}
	target, err := store.editorTarget(ctx, readSession, request.EnrolmentID)
	if err != nil {
		return FileVaultEditorSaveResponse{}, err
	}
	if err = fileVaultTarget(target, input.Mode); err != nil {
		return FileVaultEditorSaveResponse{}, err
	}
	identity := profileDeliveryDigest("brewmdm.filevault-editor-create.v1", []byte(identityKey))
	documentID := uuid.NewSHA1(uuid.NameSpaceOID, identity[:])
	profileUUID := uuid.NewSHA1(documentID, []byte("profile"))
	escrowUUID := uuid.NewSHA1(documentID, []byte("filevault.escrow"))
	if request.DocumentID != "" {
		existing, err := service.GetFileVaultEditor(ctx, readSession, request.DocumentID)
		if err != nil {
			return FileVaultEditorSaveResponse{}, err
		}
		if existing.EnrolmentID != request.EnrolmentID || existing.ProfileIdentifier != request.ProfileIdentifier {
			return FileVaultEditorSaveResponse{}, ErrConflict
		}
		documentID = mustUUID(existing.ID)
		profileUUID = mustUUID(existing.ProfileUUID)
		escrowUUID = mustUUID(existing.EscrowUUID)
	}
	if input.Mode == "exclude" {
		if service.layer == nil {
			return FileVaultEditorSaveResponse{}, ErrInvalidDelivery
		}
		canonical, err := json.Marshal(input)
		if err != nil {
			return FileVaultEditorSaveResponse{}, ErrInvalidProfile
		}
		var document FileVaultEditorDocument
		delivery, err := service.layer.ExcludeFileVault(ctx, session, request.EnrolmentID, request.ProfileIdentifier, request.DisplayName, key, request.DocumentID+"\x00"+string(canonical), func(tx pgx.Tx, delivery Delivery, replay bool) error {
			if err := requireFileVaultEditorOwnerTx(ctx, tx, session); err != nil {
				return err
			}
			var err error
			document, err = store.persistFileVaultDocumentTx(ctx, tx, session, documentID, request, profileUUID, escrowUUID, uuid.Nil, uuid.Nil, uuid.Nil, 0, canonical, delivery, replay, input.Mode)
			if err != nil || session.AgentGrant == nil {
				return err
			}
			return requireFileVaultEditorOwnerTx(ctx, tx, session)
		})
		if err != nil {
			return FileVaultEditorSaveResponse{}, err
		}
		delivery.DocumentID = document.ID
		return FileVaultEditorSaveResponse{Document: document, Assignment: delivery}, nil
	}
	var certID uuid.UUID
	var epoch int64
	var certDER, digest []byte
	// The first save of an instance creates escrow epoch 1 (r2.1 section 2.1).
	// The certificate is rendered into the profile before the save transaction
	// opens, so the key is generated and sealed here and stored by finish, in
	// that transaction, atomically with the first document or not at all.
	var prepared *filevault.PreparedEscrowKey
	err = store.pool.QueryRow(ctx, `SELECT id,epoch,certificate_der,certificate_digest FROM mdm_filevault_escrow_keys WHERE state='active'`).Scan(&certID, &epoch, &certDER, &digest)
	if errors.Is(err, pgx.ErrNoRows) {
		if service.escrowKeys == nil {
			return FileVaultEditorSaveResponse{}, ErrConflict
		}
		// Prove the Owner before preparing the first epoch. The existing escrow
		// writer and the save callback recheck authority inside the transaction.
		if err = storepkg.WithTx(ctx, store.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
			return requireFileVaultEditorOwnerTx(ctx, tx, session)
		}); err != nil {
			return FileVaultEditorSaveResponse{}, err
		}
		prepared, err = service.escrowKeys.PrepareFirst(ctx)
		if err != nil {
			return FileVaultEditorSaveResponse{}, err
		}
		first := prepared.Certificate()
		certID, epoch, certDER, digest = first.ID, first.Epoch, first.DER, first.Digest[:]
	} else if err != nil {
		return FileVaultEditorSaveResponse{}, err
	}
	certDigest := sha256.Sum256(certDER)
	if !equalDigest(certDigest[:], digest) {
		return FileVaultEditorSaveResponse{}, ErrInvalidDelivery
	}
	certificateUUID := uuid.NewSHA1(documentID, []byte("filevault.escrow-certificate:"+certID.String()))
	enableUUID := uuid.NewSHA1(documentID, []byte("filevault.enable"))
	payloads := []any{
		map[string]any{"PayloadType": "com.apple.security.pkcs1", "PayloadVersion": 1, "PayloadIdentifier": request.ProfileIdentifier + ".certificate", "PayloadUUID": certificateUUID.String(), "PayloadCertificateFileName": fmt.Sprintf("brewmdm-filevault-escrow-epoch-%d.cer", epoch), "PayloadContent": certDER},
		map[string]any{"PayloadType": "com.apple.security.FDERecoveryKeyEscrow", "PayloadVersion": 1, "PayloadIdentifier": request.ProfileIdentifier + ".escrow", "PayloadUUID": escrowUUID.String(), "EncryptCertPayloadUUID": certificateUUID.String(), "Location": input.Location},
	}
	if input.Mode == "enforce" {
		enable := map[string]any{"PayloadType": "com.apple.MCX.FileVault2", "PayloadVersion": 1, "PayloadIdentifier": request.ProfileIdentifier + ".enable", "PayloadUUID": enableUUID.String(), "Enable": "On", "Defer": true, "UseRecoveryKey": true, "ShowRecoveryKey": input.ShowRecoveryKey, "DeferDontAskAtUserLogout": input.DontAskAtLogout}
		if input.BypassAttempts != nil {
			enable["DeferForceAtUserLoginMaxBypassAttempts"] = *input.BypassAttempts
		}
		payloads = append(payloads, enable)
	}
	raw, err := plist.Marshal(map[string]any{"PayloadType": "Configuration", "PayloadVersion": 1, "PayloadIdentifier": request.ProfileIdentifier, "PayloadUUID": profileUUID.String(), "PayloadDisplayName": request.DisplayName, "PayloadContent": payloads})
	if err != nil {
		return FileVaultEditorSaveResponse{}, ErrInvalidProfile
	}
	canonical, err := json.Marshal(input)
	if err != nil {
		return FileVaultEditorSaveResponse{}, ErrInvalidProfile
	}
	var document FileVaultEditorDocument
	finish := func(tx pgx.Tx, delivery Delivery, replay bool) error {
		if err := requireFileVaultEditorOwnerTx(ctx, tx, session); err != nil {
			return err
		}
		if prepared != nil {
			if _, err := service.escrowKeys.InstallFirstForEditor(ctx, tx, prepared, session); err != nil {
				if errors.Is(err, auth.ErrSessionUnavailable) {
					return ErrForbidden
				}
				return err
			}
		}
		if err := validateFileVaultEpochTx(ctx, tx, certID, certDigest[:]); err != nil {
			return err
		}
		if err := checkFileVaultConflictTx(ctx, tx, request.EnrolmentID, documentID, mustUUID(delivery.ProfileID)); err != nil {
			return err
		}
		// Epoch validation can wait on a row lock after installation. Preserve
		// the native Owner refusal before the document/audit writes as well.
		if err := requireFileVaultEditorOwnerTx(ctx, tx, session); err != nil {
			return err
		}
		var err error
		document, err = store.persistFileVaultDocumentTx(ctx, tx, session, documentID, request, profileUUID, escrowUUID, certificateUUID, enableUUID, certID, epoch, canonical, delivery, replay, input.Mode)
		if err != nil {
			return err
		}
		// Both adapters commit immediately after this callback. Reprove time
		// after all document/FK/audit waits so refusal rolls back the entire
		// save, including any first epoch and its creation audit.
		return requireFileVaultEditorOwnerTx(ctx, tx, session)
	}
	var delivery Delivery
	if service.layer != nil {
		delivery, err = service.layer.UpsertProfile(ctx, session, request.EnrolmentID, raw, "editor_filevault", key, request.DocumentID, finish)
	} else {
		raw, _, err = CompileFileVault(mustUUID(request.EnrolmentID), documentID, certID, raw)
		if err != nil {
			return FileVaultEditorSaveResponse{}, err
		}
		commandUUID := uuid.NewString()
		command, commandErr := installProfileCommand(commandUUID, raw)
		if commandErr != nil {
			return FileVaultEditorSaveResponse{}, commandErr
		}
		operation := "create"
		if request.DocumentID != "" {
			operation = "revise:" + request.DocumentID
		}
		delivery, err = store.storeAndEnqueue(ctx, session, service.validator, raw, request.EnrolmentID, commandUUID, command, key, "editor_filevault", operation, finish)
	}
	if err != nil {
		return FileVaultEditorSaveResponse{}, err
	}
	delivery.DocumentID = document.ID
	return FileVaultEditorSaveResponse{Document: document, Assignment: delivery}, nil
}

func requireFileVaultEditorOwnerTx(ctx context.Context, tx pgx.Tx, session auth.Session) error {
	err := filevault.RequireEditorOwner(ctx, tx, session)
	if err != nil && (session.AgentGrant == nil || errors.Is(err, auth.ErrSessionUnavailable)) {
		return ErrForbidden
	}
	return err
}

func equalDigest(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var x byte
	for i := range a {
		x |= a[i] ^ b[i]
	}
	return x == 0
}
func validateFileVaultEpochTx(ctx context.Context, tx pgx.Tx, id uuid.UUID, digest []byte) error {
	var active uuid.UUID
	var stored []byte
	if err := tx.QueryRow(ctx, `SELECT id,certificate_digest FROM mdm_filevault_escrow_keys WHERE state='active' FOR SHARE`).Scan(&active, &stored); err != nil {
		return ErrConflict
	}
	if id != active || !equalDigest(digest, stored) {
		return ErrConflict
	}
	return nil
}

func checkFileVaultConflictTx(ctx context.Context, tx pgx.Tx, enrolment string, documentID, incomingProfile uuid.UUID) error {
	// This is the same assigned/effective/in-flight union as profileAuthorityUnion.
	// An earlier revision of this exact document is the only exception.
	var conflicting string
	err := tx.QueryRow(ctx, `SELECT profile.profile_identifier FROM mdm_profiles profile WHERE profile.id IN (
 SELECT desired_profile_id FROM mdm_profile_assignments WHERE enrolment_id=$1::uuid
 UNION SELECT effective_profile_id FROM mdm_profile_assignments WHERE enrolment_id=$1::uuid
 UNION SELECT ownership.profile_id FROM mdm_profile_assignments assignment JOIN mdm_profile_command_ownership ownership ON ownership.queue_id=assignment.blocking_predecessor_queue_id WHERE assignment.enrolment_id=$1::uuid
 UNION SELECT ownership.profile_id FROM mdm_profile_command_ownership ownership JOIN mdm_profile_assignments assignment ON assignment.id=ownership.assignment_id JOIN mdm_enrolment_queue queue ON queue.id=ownership.queue_id WHERE assignment.enrolment_id=$1::uuid AND queue.state IN ('queued','in_flight')
 UNION SELECT revision.profile_id FROM mdm_layer_assignments layer JOIN mdm_layer_assignment_revisions revision ON revision.assignment_id=layer.id AND revision.revision=layer.current_revision WHERE layer.enrolment_id=$1::uuid AND revision.state='claim'
 UNION SELECT revision.profile_id FROM mdm_layer_generation_entries entry JOIN mdm_layer_assignment_revisions revision ON revision.assignment_id=entry.source_assignment_id AND revision.revision=entry.source_revision WHERE entry.enrolment_id=$1::uuid AND entry.desired='present'
 ) AND profile.id<>$3 AND profile.payload_types && ARRAY['com.apple.security.FDERecoveryKeyEscrow','com.apple.security.FDERecoveryRedirect','com.apple.MCX.FileVault2']::text[]
 AND NOT EXISTS (SELECT 1 FROM mdm_profile_document_revisions revision WHERE revision.document_id=$2 AND revision.profile_id=profile.id)
 AND NOT EXISTS (SELECT 1 FROM mdm_profile_documents own JOIN mdm_layer_units unit ON unit.enrolment_id=own.enrolment_id AND unit.compile_unit='opaque:'||own.profile_identifier JOIN mdm_profile_assignments assignment ON assignment.id=unit.profile_assignment_id AND assignment.owner='layer' WHERE own.id=$2 AND own.layer_assignment_id IS NOT NULL AND profile.profile_identifier=own.profile_identifier)
 ORDER BY profile.profile_identifier LIMIT 1`, enrolment, documentID, incomingProfile).Scan(&conflicting)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	return &ErrCompetingFileVaultProfile{Identifier: conflicting}
}

type ErrCompetingFileVaultProfile struct{ Identifier string }

func (e *ErrCompetingFileVaultProfile) Error() string {
	return "competing FileVault profile: " + e.Identifier
}
func (e *ErrCompetingFileVaultProfile) Is(target error) bool { return target == ErrConflict }

func (store *PostgresStore) persistFileVaultDocumentTx(ctx context.Context, tx pgx.Tx, session auth.Session, id uuid.UUID, request FileVaultEditorSaveRequest, profileUUID, escrowUUID, certUUID, enableUUID, certID uuid.UUID, epoch int64, canonical []byte, delivery Delivery, replay bool, mode string) (FileVaultEditorDocument, error) {
	enrolment := mustUUID(request.EnrolmentID)
	profileID := uuid.Nil
	if delivery.ProfileID != "" {
		profileID = mustUUID(delivery.ProfileID)
	}
	assignment := mustUUID(delivery.AssignmentID)
	layerAssignment := uuid.Nil
	if delivery.LayerAssignmentID != "" {
		layerAssignment = mustUUID(delivery.LayerAssignmentID)
	}
	revision := uuid.New()
	if layerAssignment != uuid.Nil {
		revision = uuid.NewSHA1(layerAssignment, []byte(fmt.Sprintf("filevault.document-revision:%d", delivery.LayerRevision)))
	}
	if replay {
		err := tx.QueryRow(ctx, `SELECT id FROM mdm_profile_document_revisions WHERE document_id=$1 AND (($2::uuid IS NOT NULL AND id=$2) OR ($2::uuid IS NULL AND profile_id=$3 AND canonical_payload=$4::jsonb)) ORDER BY created_at DESC LIMIT 1`, id, nullableUUID(func() uuid.UUID {
			if layerAssignment != uuid.Nil {
				return revision
			}
			return uuid.Nil
		}()), nullableUUID(profileID), canonical).Scan(&revision)
		if err != nil {
			return FileVaultEditorDocument{}, err
		}
	} else {
		var oldEnrolment, oldAssignment, oldLayer pgtype.UUID
		var oldIdentifier, kind string
		err := tx.QueryRow(ctx, `SELECT enrolment_id,assignment_id,layer_assignment_id,profile_identifier,editor_kind FROM mdm_profile_documents WHERE id=$1 FOR UPDATE`, id).Scan(&oldEnrolment, &oldAssignment, &oldLayer, &oldIdentifier, &kind)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			_, err = tx.Exec(ctx, `INSERT INTO mdm_profile_documents(id,enrolment_id,assignment_id,layer_assignment_id,profile_identifier,profile_uuid,payload_uuid,editor_kind) VALUES($1,$2,$3,$4,$5,$6,$7,'filevault')`, id, enrolment, nullableUUID(assignment), nullableUUID(layerAssignment), request.ProfileIdentifier, profileUUID, escrowUUID)
		case err == nil && (fromPGUUID(oldEnrolment) != enrolment || fromPGUUID(oldAssignment) != assignment || fromPGUUID(oldLayer) != layerAssignment || oldIdentifier != request.ProfileIdentifier || kind != "filevault"):
			err = ErrConflict
		}
		if err != nil {
			return FileVaultEditorDocument{}, err
		}
		_, err = tx.Exec(ctx, `INSERT INTO mdm_profile_document_revisions(id,document_id,profile_id,canonical_payload,editor_kind,filevault_display_name) VALUES($1,$2,$3,$4,'filevault',$5)`, revision, id, nullableUUID(profileID), canonical, request.DisplayName)
		if err != nil {
			return FileVaultEditorDocument{}, classifyProfileError(err)
		}
		roles := []struct {
			name string
			id   uuid.UUID
			key  any
		}{}
		if mode != "exclude" {
			roles = append(roles, struct {
				name string
				id   uuid.UUID
				key  any
			}{"filevault.escrow-certificate", certUUID, certID}, struct {
				name string
				id   uuid.UUID
				key  any
			}{"filevault.escrow", escrowUUID, nil})
		}
		if mode == "enforce" {
			roles = append(roles, struct {
				name string
				id   uuid.UUID
				key  any
			}{"filevault.enable", enableUUID, nil})
		}
		for _, role := range roles {
			_, err = tx.Exec(ctx, `INSERT INTO mdm_profile_document_payloads(document_id,revision_id,payload_role,payload_uuid,escrow_key_id) VALUES($1,$2,$3,$4,$5)`, id, revision, role.name, role.id, role.key)
			if err != nil {
				return FileVaultEditorDocument{}, classifyProfileError(err)
			}
		}
		if layerAssignment == uuid.Nil {
			if err = recordProfileRouteAuditTx(ctx, tx, "mdm.profile.filevault-saved", mustUUID(session.UserID), assignment, delivery.Generation, Route(delivery.SelectedRoute)); err != nil {
				return FileVaultEditorDocument{}, err
			}
			if err = auth.RecordAgentResource(ctx, tx, id.String()); err != nil {
				return FileVaultEditorDocument{}, err
			}
		}
		_, err = tx.Exec(ctx, `UPDATE mdm_profile_documents SET current_revision_id=$2 WHERE id=$1`, id, revision)
		if err != nil {
			return FileVaultEditorDocument{}, err
		}
	}
	if mode == "exclude" && !replay {
		// An exclusion carries no rotation schedule: saving one clears it,
		// with the same value-free fact an Owner clearing it writes.
		if err := clearFileVaultRotationScheduleTx(ctx, tx, id, session); err != nil {
			return FileVaultEditorDocument{}, err
		}
	}
	interval, err := fileVaultRotationIntervalTx(ctx, tx, id)
	if err != nil {
		return FileVaultEditorDocument{}, err
	}
	doc := FileVaultEditorDocument{ID: id.String(), RevisionID: revision.String(), EnrolmentID: request.EnrolmentID, DisplayName: request.DisplayName, ProfileIdentifier: request.ProfileIdentifier, ProfileUUID: profileUUID.String(), EscrowUUID: escrowUUID.String(), CertificateUUID: certUUID.String(), EscrowEpoch: epoch, Payload: canonical, RotationIntervalMonths: interval}
	if mode != "exclude" {
		doc.ProfileID = profileID.String()
	} else {
		doc.CertificateUUID = ""
	}
	if mode == "enforce" {
		doc.EnableUUID = enableUUID.String()
	}
	return doc, nil
}

func (service *Service) GetFileVaultEditor(ctx context.Context, session auth.Session, documentID string) (FileVaultEditorDocument, error) {
	id, err := canonicalid.Read(documentID)
	if err != nil {
		return FileVaultEditorDocument{}, ErrInvalidDelivery
	}
	store, ok := service.store.(*PostgresStore)
	if !ok {
		return FileVaultEditorDocument{}, ErrInvalidDelivery
	}
	var document FileVaultEditorDocument
	err = storepkg.WithTx(ctx, store.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		actor, qualified, restricted, err := requireEditorSchemaReadTx(ctx, tx, session)
		if err != nil {
			return err
		}
		var enrolmentID uuid.UUID
		err = tx.QueryRow(ctx, `SELECT d.enrolment_id,d.profile_identifier,d.profile_uuid,d.payload_uuid,d.current_revision_id,COALESCE(r.profile_id::text,''),r.canonical_payload,COALESCE(r.filevault_display_name,p.display_name,layer.display_name),COALESCE(cert.payload_uuid::text,''),COALESCE(k.epoch,0),COALESCE(enable.payload_uuid::text,''),schedule.interval_months FROM mdm_profile_documents d JOIN mdm_profile_document_revisions r ON r.id=d.current_revision_id LEFT JOIN mdm_layer_assignments layer ON layer.id=d.layer_assignment_id LEFT JOIN mdm_profiles p ON p.id=r.profile_id LEFT JOIN mdm_profile_document_payloads cert ON cert.revision_id=r.id AND cert.payload_role='filevault.escrow-certificate' LEFT JOIN mdm_filevault_escrow_keys k ON k.id=cert.escrow_key_id LEFT JOIN mdm_profile_document_payloads enable ON enable.revision_id=r.id AND enable.payload_role='filevault.enable' LEFT JOIN mdm_filevault_rotation_schedules schedule ON schedule.document_id=d.id WHERE d.id=$1 AND d.editor_kind='filevault'`, id).Scan(&enrolmentID, &document.ProfileIdentifier, &document.ProfileUUID, &document.EscrowUUID, &document.RevisionID, &document.ProfileID, &document.Payload, &document.DisplayName, &document.CertificateUUID, &document.EscrowEpoch, &document.EnableUUID, &document.RotationIntervalMonths)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if restricted {
			visible, err := DocumentVisibleTx(ctx, tx, actor.Principal.UserID, qualified, id)
			if err != nil {
				return err
			}
			if !visible {
				return ErrNotFound
			}
		}
		document.ID = id.String()
		document.EnrolmentID = enrolmentID.String()
		if _, err := editorTargetTx(ctx, tx, pgconv.UUID(enrolmentID)); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		return FileVaultEditorDocument{}, err
	}
	return document, nil
}

func (service *Service) FileVaultEditorSchema(ctx context.Context, session auth.Session, enrolmentID string) (map[string]any, error) {
	store, ok := service.store.(*PostgresStore)
	if !ok {
		return nil, ErrInvalidDelivery
	}
	if enrolmentID == "" {
		if err := storepkg.WithTx(ctx, store.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
			_, _, _, err := requireEditorSchemaReadTx(ctx, tx, session)
			return err
		}); err != nil {
			return nil, err
		}
		return fileVaultStaticEditorSchema()
	}
	if !canonicalid.Valid(enrolmentID) {
		return nil, ErrInvalidDelivery
	}
	target, err := store.editorTarget(ctx, session, enrolmentID)
	if err != nil {
		return nil, err
	}
	if err = fileVaultTarget(target, "enforce"); err != nil {
		return nil, err
	}
	return fileVaultEditorSchema(target)
}
