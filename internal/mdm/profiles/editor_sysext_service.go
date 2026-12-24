package profiles

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/micromdm/plist"
)

// The named editor uses the established document wire envelope, but maintains
// its own immutable kind and truthful source at both storage boundaries.
type SystemExtensionsEditorSaveRequest PPPCEditorSaveRequest
type SystemExtensionsEditorDocument PPPCEditorDocument
type SystemExtensionsEditorSaveResponse struct {
	Document   SystemExtensionsEditorDocument `json:"document"`
	Assignment Delivery                       `json:"assignment"`
}

func (service *Service) SaveSystemExtensionsEditor(ctx context.Context, session auth.Session, request SystemExtensionsEditorSaveRequest, idempotencyKey string) (SystemExtensionsEditorSaveResponse, error) {
	store, ok := service.store.(*PostgresStore)
	if !ok || !canonicalUUID(request.EnrolmentID) || !validPayloadIdentifier(request.ProfileIdentifier) || request.DisplayName == "" || len(request.DisplayName) > 1024 || !adminapi.MDMIdempotencyKeyLongEnough(len(idempotencyKey)) {
		return SystemExtensionsEditorSaveResponse{}, ErrInvalidDelivery
	}
	payload, err := validateSystemExtensionsPayload(request.Payload)
	if err != nil {
		return SystemExtensionsEditorSaveResponse{}, err
	}
	canonical, err := json.Marshal(payload)
	if err != nil {
		return SystemExtensionsEditorSaveResponse{}, ErrInvalidProfile
	}
	identityDigest := profileDeliveryDigest("brewmdm.sysext-editor-create.v1", []byte(session.UserID+"\x00"+idempotencyKey))
	documentID := uuid.NewSHA1(uuid.NameSpaceOID, identityDigest[:])
	profileUUID, payloadUUID := uuid.NewSHA1(documentID, []byte("profile")), uuid.NewSHA1(documentID, []byte("sysext"))
	if request.DocumentID != "" {
		if !canonicalUUID(request.DocumentID) {
			return SystemExtensionsEditorSaveResponse{}, ErrInvalidDelivery
		}
		reader, err := editorDocumentReader(session)
		if err != nil {
			return SystemExtensionsEditorSaveResponse{}, err
		}
		existing, err := store.loadSystemExtensionsEditorDocument(ctx, reader, mustUUID(request.DocumentID))
		if err != nil {
			return SystemExtensionsEditorSaveResponse{}, err
		}
		if existing.EnrolmentID != request.EnrolmentID || existing.ProfileIdentifier != request.ProfileIdentifier {
			return SystemExtensionsEditorSaveResponse{}, ErrConflict
		}
		documentID, profileUUID, payloadUUID = mustUUID(existing.ID), mustUUID(existing.ProfileUUID), mustUUID(existing.PayloadUUID)
	}
	payload["PayloadType"] = schema.GeneratedSystemExtensionsEditorDescriptor.PayloadType
	payload["PayloadVersion"] = 1
	payload["PayloadIdentifier"] = request.ProfileIdentifier + ".sysext"
	payload["PayloadUUID"] = payloadUUID.String()
	raw, err := plist.Marshal(map[string]any{"PayloadType": "Configuration", "PayloadVersion": 1, "PayloadIdentifier": request.ProfileIdentifier, "PayloadUUID": profileUUID.String(), "PayloadDisplayName": request.DisplayName, "PayloadContent": []any{payload}})
	if err != nil {
		return SystemExtensionsEditorSaveResponse{}, ErrInvalidProfile
	}
	var document SystemExtensionsEditorDocument
	finish := func(tx pgx.Tx, delivery Delivery, replay bool) error {
		var err error
		document, err = store.persistSystemExtensionsEditorDocumentTx(ctx, tx, session, documentID, request, profileUUID, payloadUUID, canonical, delivery, replay)
		return err
	}
	var delivery Delivery
	if service.layer != nil {
		delivery, err = service.layer.UpsertProfile(ctx, session, request.EnrolmentID, raw, "editor_sysext", idempotencyKey, request.DocumentID, finish)
	} else {
		commandUUID := uuid.NewString()
		command, commandErr := installProfileCommand(commandUUID, raw)
		if commandErr != nil {
			return SystemExtensionsEditorSaveResponse{}, commandErr
		}
		operation := "create"
		if request.DocumentID != "" {
			operation = "revise:" + request.DocumentID
		}
		delivery, err = store.storeAndEnqueue(ctx, session, service.validator, raw, request.EnrolmentID, commandUUID, command, idempotencyKey, "editor_sysext", operation, finish)
	}
	if err != nil {
		return SystemExtensionsEditorSaveResponse{}, err
	}
	delivery.DocumentID = document.ID
	return SystemExtensionsEditorSaveResponse{Document: document, Assignment: delivery}, nil
}

func (service *Service) GetSystemExtensionsEditor(ctx context.Context, session auth.Session, documentID string) (SystemExtensionsEditorDocument, error) {
	store, ok := service.store.(*PostgresStore)
	if !ok || !canonicalUUID(documentID) {
		return SystemExtensionsEditorDocument{}, ErrInvalidDelivery
	}
	return store.loadSystemExtensionsEditorDocument(ctx, session, mustUUID(documentID))
}

func (store *PostgresStore) loadSystemExtensionsEditorDocument(ctx context.Context, session auth.Session, id uuid.UUID) (SystemExtensionsEditorDocument, error) {
	// editor_kind is immutable to the application role. Scope the common read to
	// this kind before returning its established revision/history representation.
	err := storepkg.WithTx(ctx, store.pool, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if err := requireCapability(ctx, tx, session, authz.OperationsRead, false); err != nil {
			return err
		}
		var found bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_profile_documents WHERE id=$1 AND editor_kind='sysext')`, id).Scan(&found); err != nil {
			return err
		}
		if !found {
			return ErrNotFound
		}
		return nil
	})
	if err != nil {
		return SystemExtensionsEditorDocument{}, err
	}
	document, err := store.loadEditorDocument(ctx, session, id)
	return SystemExtensionsEditorDocument(document), err
}

func (store *PostgresStore) persistSystemExtensionsEditorDocumentTx(ctx context.Context, tx pgx.Tx, _ auth.Session, id uuid.UUID, request SystemExtensionsEditorSaveRequest, profileUUID, payloadUUID uuid.UUID, canonical []byte, delivery Delivery, replay bool) (SystemExtensionsEditorDocument, error) {
	enrolment, profile := mustUUID(request.EnrolmentID), mustUUID(delivery.ProfileID)
	assignment, layerAssignment := uuid.Nil, uuid.Nil
	if delivery.AssignmentID != "" {
		assignment = mustUUID(delivery.AssignmentID)
	}
	if delivery.LayerAssignmentID != "" {
		layerAssignment = mustUUID(delivery.LayerAssignmentID)
	}
	if !replay {
		if _, err := tx.Exec(ctx, `INSERT INTO mdm_profile_documents(id,enrolment_id,assignment_id,layer_assignment_id,profile_identifier,profile_uuid,payload_uuid,editor_kind) VALUES($1,$2,$3,$4,$5,$6,$7,'sysext') ON CONFLICT(id) DO NOTHING`, id, enrolment, nullableUUID(assignment), nullableUUID(layerAssignment), request.ProfileIdentifier, profileUUID, payloadUUID); err != nil {
			return SystemExtensionsEditorDocument{}, classifyProfileError(err)
		}
	}
	var matches bool
	if err := tx.QueryRow(ctx, `SELECT enrolment_id=$2 AND assignment_id IS NOT DISTINCT FROM $3::uuid AND layer_assignment_id IS NOT DISTINCT FROM $4::uuid AND profile_identifier=$5 AND profile_uuid=$6 AND payload_uuid=$7 AND editor_kind='sysext' FROM mdm_profile_documents WHERE id=$1 FOR UPDATE`, id, enrolment, nullableUUID(assignment), nullableUUID(layerAssignment), request.ProfileIdentifier, profileUUID, payloadUUID).Scan(&matches); err != nil {
		return SystemExtensionsEditorDocument{}, err
	}
	if !matches {
		return SystemExtensionsEditorDocument{}, ErrConflict
	}
	var revision uuid.UUID
	err := tx.QueryRow(ctx, `SELECT id FROM mdm_profile_document_revisions WHERE document_id=$1 AND profile_id=$2`, id, profile).Scan(&revision)
	if errors.Is(err, pgx.ErrNoRows) && !replay {
		revision = uuid.New()
		_, err = tx.Exec(ctx, `INSERT INTO mdm_profile_document_revisions(id,document_id,profile_id,canonical_payload,editor_kind) VALUES($1,$2,$3,$4,'sysext')`, revision, id, profile, canonical)
	}
	if err != nil {
		return SystemExtensionsEditorDocument{}, err
	}
	if !replay {
		// A revision can reuse earlier byte-identical profile evidence. Advance
		// the current pointer even then, but never rewind it on receipt replay.
		if _, err := tx.Exec(ctx, `UPDATE mdm_profile_documents SET current_revision_id=$2 WHERE id=$1`, id, revision); err != nil {
			return SystemExtensionsEditorDocument{}, err
		}
	}
	// Common intent/route audit is already appended by the owning transaction;
	// do not misreport a system-extensions save as a PPPC-specific audit event.
	return SystemExtensionsEditorDocument{ID: id.String(), RevisionID: revision.String(), ProfileID: profile.String(), EnrolmentID: request.EnrolmentID, ProfileIdentifier: request.ProfileIdentifier, ProfileUUID: profileUUID.String(), PayloadUUID: payloadUUID.String(), DisplayName: request.DisplayName, Payload: append(json.RawMessage(nil), canonical...)}, nil
}
