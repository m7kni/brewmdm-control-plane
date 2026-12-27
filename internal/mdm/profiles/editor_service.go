package profiles

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/micromdm/plist"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/devicescope"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/validationtarget"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

// cloneEditorSupport detaches all mutable metadata while preserving absent
// booleans, explicit false, and the distinction between nil and empty scopes.
func cloneEditorSupport(source []schema.Support) []schema.Support {
	result := slices.Clone(source)
	cloneBool := func(source *bool) *bool {
		if source == nil {
			return nil
		}
		value := *source
		return &value
	}
	for index := range result {
		rule := &result[index]
		rule.AllowedEnrollments = slices.Clone(rule.AllowedEnrollments)
		rule.AllowedScopes = slices.Clone(rule.AllowedScopes)
		rule.SharedIPadAllowedScopes = slices.Clone(rule.SharedIPadAllowedScopes)
		rule.DeviceChannel = cloneBool(rule.DeviceChannel)
		rule.UserChannel = cloneBool(rule.UserChannel)
		rule.Supervised = cloneBool(rule.Supervised)
		rule.RequiresADE = cloneBool(rule.RequiresADE)
		rule.SharedIPadDeviceChannel = cloneBool(rule.SharedIPadDeviceChannel)
		rule.SharedIPadUserChannel = cloneBool(rule.SharedIPadUserChannel)
	}
	return result
}

type PPPCEditorSaveRequest struct {
	DocumentID        string          `json:"documentId,omitempty"`
	EnrolmentID       string          `json:"enrolmentId"`
	DisplayName       string          `json:"displayName"`
	ProfileIdentifier string          `json:"profileIdentifier"`
	Payload           json.RawMessage `json:"payload"`
	// RestoreBackup is set only by the fleet backup adapter. It never
	// changes the ordinary editor's create/revise contract.
	RestoreBackup bool `json:"-"`
}

type PPPCEditorDocument struct {
	ID                string               `json:"id"`
	RevisionID        string               `json:"revisionId"`
	ProfileID         string               `json:"profileId"`
	EnrolmentID       string               `json:"enrolmentId"`
	ProfileIdentifier string               `json:"profileIdentifier"`
	ProfileUUID       string               `json:"profileUuid"`
	PayloadUUID       string               `json:"payloadUuid"`
	DisplayName       string               `json:"displayName"`
	Payload           json.RawMessage      `json:"payload"`
	Revisions         []PPPCEditorRevision `json:"revisions,omitempty"`
}

type PPPCEditorRevision struct {
	ID          string    `json:"id"`
	ProfileID   string    `json:"profileId"`
	DisplayName string    `json:"displayName"`
	CreatedAt   time.Time `json:"createdAt"`
}

type PPPCEditorSaveResponse struct {
	Document   PPPCEditorDocument `json:"document"`
	Assignment Delivery           `json:"assignment"`
}

type PPPCEditorSchemaField struct {
	PPPCEditorField
	Available bool   `json:"available"`
	Reason    string `json:"reason,omitempty"`
}

type PPPCEditorSchemaResponse struct {
	AppleRevision string                  `json:"appleRevision"`
	PayloadType   string                  `json:"payloadType"`
	Target        *schema.Target          `json:"target,omitempty"`
	Fields        []PPPCEditorSchemaField `json:"fields"`
}

// requireEditorSchemaReadTx authorises static form-definition reads through
// QualifyForList with operations.read so a qualifying assignment succeeds even
// when it covers zero devices, while a caller lacking operations.read is
// refused.
func requireEditorSchemaReadTx(ctx context.Context, tx pgx.Tx, session auth.Session) (auth.Actor, []uuid.UUID, bool, error) {
	now, err := storepkg.DatabaseNow(ctx, tx)
	if err != nil {
		return auth.Actor{}, nil, false, err
	}
	actor, err := auth.ResolveActorForSession(ctx, tx, session, now, authz.OperationsRead, auth.LockNone)
	if errors.Is(err, auth.ErrSessionUnavailable) {
		return auth.Actor{}, nil, false, ErrForbidden
	}
	if err != nil {
		return auth.Actor{}, nil, false, err
	}
	qualified, err := auth.QualifyForList(ctx, tx, actor, auth.OperationFor("mdm.profile-editors.read", authz.OperationsRead))
	if errors.Is(err, auth.ErrSessionUnavailable) {
		return auth.Actor{}, nil, false, ErrForbidden
	}
	if err != nil {
		return auth.Actor{}, nil, false, err
	}
	restricted, err := auth.AccessRestricted(ctx, tx, actor, qualified)
	if err != nil {
		return auth.Actor{}, nil, false, err
	}
	return actor, qualified, restricted, nil
}

func (service *Service) PPPCEditorSchema(ctx context.Context, session auth.Session, enrolmentID string) (PPPCEditorSchemaResponse, error) {
	store, ok := service.store.(*PostgresStore)
	if !ok {
		return PPPCEditorSchemaResponse{}, ErrInvalidDelivery
	}
	if enrolmentID == "" {
		if err := storepkg.WithTx(ctx, store.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
			_, _, _, err := requireEditorSchemaReadTx(ctx, tx, session)
			return err
		}); err != nil {
			return PPPCEditorSchemaResponse{}, err
		}
		response := PPPCEditorSchemaResponse{AppleRevision: schema.GeneratedPPPCEditorDescriptor.AppleRevision, PayloadType: schema.GeneratedPPPCEditorDescriptor.PayloadType}
		for _, field := range PPPCEditorSchema() {
			response.Fields = append(response.Fields, PPPCEditorSchemaField{PPPCEditorField: field, Available: true})
		}
		return response, nil
	}
	if !canonicalid.Valid(enrolmentID) {
		return PPPCEditorSchemaResponse{}, ErrInvalidDelivery
	}
	target, err := store.editorTarget(ctx, session, enrolmentID)
	if err != nil {
		return PPPCEditorSchemaResponse{}, err
	}
	response := PPPCEditorSchemaResponse{AppleRevision: schema.GeneratedPPPCEditorDescriptor.AppleRevision, PayloadType: schema.GeneratedPPPCEditorDescriptor.PayloadType, Target: &target}
	for _, field := range PPPCEditorSchema() {
		entry := PPPCEditorSchemaField{PPPCEditorField: field, Available: true}
		if err := schema.ValidateKey(schema.FamilyProfile, schema.GeneratedPPPCEditorDescriptor.PayloadType, field.Path, target); err != nil {
			entry.Available, entry.Reason = false, err.Error()
		}
		response.Fields = append(response.Fields, entry)
	}
	return response, nil
}

// EditorDisplayNameMaxBytes is the serving limit for PPPC and FileVault display names.
const EditorDisplayNameMaxBytes = 1024

// editorDocumentReader is the session that reads a stored document while the
// same request revises it. An agent's use names operations.create, and the read
// checks operations.read against that use's live Owner.
func editorDocumentReader(session auth.Session) (auth.Session, error) {
	if session.AgentGrant == nil {
		return session, nil
	}
	if session.AgentGrant.Capability != authz.OperationsCreate {
		return auth.Session{}, ErrForbidden
	}
	read := *session.AgentGrant
	read.Capability = authz.OperationsRead
	session.AgentGrant = &read
	return session, nil
}

func (service *Service) SavePPPCEditor(ctx context.Context, session auth.Session, request PPPCEditorSaveRequest, idempotencyKey string) (PPPCEditorSaveResponse, error) {
	store, ok := service.store.(*PostgresStore)
	if !ok || !canonicalid.Valid(request.EnrolmentID) || !validPayloadIdentifier(request.ProfileIdentifier) || request.DisplayName == "" || len(request.DisplayName) > EditorDisplayNameMaxBytes || !adminapi.MDMIdempotencyKeyLongEnough(len(idempotencyKey)) {
		return PPPCEditorSaveResponse{}, ErrInvalidDelivery
	}
	if request.RestoreBackup && (request.DocumentID != "" || service.layer == nil) {
		return PPPCEditorSaveResponse{}, ErrInvalidDelivery
	}
	var payload map[string]any
	if err := json.Unmarshal(request.Payload, &payload); err != nil || payload == nil || len(payload) != 1 || payload["Services"] == nil {
		return PPPCEditorSaveResponse{}, ErrInvalidProfile
	}
	canonical, err := json.Marshal(payload)
	if err != nil {
		return PPPCEditorSaveResponse{}, ErrInvalidProfile
	}
	readSession, err := editorDocumentReader(session)
	if err != nil {
		return PPPCEditorSaveResponse{}, err
	}
	// Receipts are token-scoped in the writer. Keep document identity stable
	// for the issuing Owner so a byte-identical retry can survive rotation.
	identityDigest := profileDeliveryDigest("brewmdm.pppc-editor-create.v1", []byte(session.UserID+"\x00"+idempotencyKey))
	documentID := uuid.NewSHA1(uuid.NameSpaceOID, identityDigest[:])
	profileUUID, payloadUUID := uuid.NewSHA1(documentID, []byte("profile")), uuid.NewSHA1(documentID, []byte("pppc"))
	if request.DocumentID != "" {
		parsed, err := canonicalid.Read(request.DocumentID)
		if err != nil {
			return PPPCEditorSaveResponse{}, ErrInvalidDelivery
		}
		existing, err := store.loadEditorDocumentByKind(ctx, readSession, parsed, "pppc", true)
		if err != nil {
			return PPPCEditorSaveResponse{}, err
		}
		if existing.EnrolmentID != request.EnrolmentID || existing.ProfileIdentifier != request.ProfileIdentifier {
			return PPPCEditorSaveResponse{}, ErrConflict
		}
		documentID, profileUUID, payloadUUID = parsed, mustUUID(existing.ProfileUUID), mustUUID(existing.PayloadUUID)
	}
	payload["PayloadType"] = schema.GeneratedPPPCEditorDescriptor.PayloadType
	payload["PayloadVersion"] = 1
	payload["PayloadIdentifier"] = request.ProfileIdentifier + ".pppc"
	payload["PayloadUUID"] = payloadUUID.String()
	raw, err := plist.Marshal(map[string]any{
		"PayloadType": "Configuration", "PayloadVersion": 1,
		"PayloadIdentifier": request.ProfileIdentifier, "PayloadUUID": profileUUID.String(),
		"PayloadDisplayName": request.DisplayName, "PayloadContent": []any{payload},
	})
	if err != nil {
		return PPPCEditorSaveResponse{}, ErrInvalidProfile
	}
	if service.layer != nil {
		var document PPPCEditorDocument
		operation := request.DocumentID
		if request.RestoreBackup {
			operation = "restore-backup"
		}
		delivery, err := service.layer.UpsertProfile(ctx, session, request.EnrolmentID, raw, "editor_pppc", idempotencyKey, operation, func(tx pgx.Tx, delivery Delivery, replay bool) error {
			// The writer holds the device channel and assignment locks here.
			// A restore must not revise or resurrect an existing assignment.
			if request.RestoreBackup && !replay && delivery.LayerRevision != 1 {
				return ErrConflict
			}
			var persistErr error
			document, persistErr = store.persistEditorDocumentTx(ctx, tx, session, documentID, request, profileUUID, payloadUUID, canonical, delivery, replay)
			return persistErr
		})
		if err != nil {
			return PPPCEditorSaveResponse{}, err
		}
		delivery.DocumentID = document.ID
		return PPPCEditorSaveResponse{Document: document, Assignment: delivery}, nil
	}
	commandUUID := uuid.NewString()
	command, err := installProfileCommand(commandUUID, raw)
	if err != nil {
		return PPPCEditorSaveResponse{}, err
	}
	var document PPPCEditorDocument
	operation := "create"
	if request.DocumentID != "" {
		operation = "revise:" + request.DocumentID
	}
	delivery, err := store.storeAndEnqueue(ctx, session, service.validator, raw, request.EnrolmentID, commandUUID, command, idempotencyKey, "editor_pppc", operation, func(tx pgx.Tx, delivery Delivery, replay bool) error {
		var err error
		document, err = store.persistEditorDocumentTx(ctx, tx, session, documentID, request, profileUUID, payloadUUID, canonical, delivery, replay)
		return err
	})
	if err != nil {
		return PPPCEditorSaveResponse{}, err
	}
	// The immutable document binding is also returned on receipt replay, even
	// though the shared intent receipt predates document creation in the same tx.
	delivery.DocumentID = document.ID
	return PPPCEditorSaveResponse{Document: document, Assignment: delivery}, nil
}

func (service *Service) GetPPPCEditor(ctx context.Context, session auth.Session, documentID string) (PPPCEditorDocument, error) {
	parsed, err := canonicalid.Read(documentID)
	if err != nil {
		return PPPCEditorDocument{}, ErrInvalidDelivery
	}
	store, ok := service.store.(*PostgresStore)
	if !ok {
		return PPPCEditorDocument{}, ErrInvalidDelivery
	}
	return store.loadEditorDocumentByKind(ctx, session, parsed, "pppc", false)
}

func (store *PostgresStore) editorTarget(ctx context.Context, session auth.Session, enrolmentID string) (schema.Target, error) {
	parsed, _ := canonicalid.Read(enrolmentID)
	var target schema.Target
	err := storepkg.WithTx(ctx, store.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		actor, _, restricted, err := requireEditorSchemaReadTx(ctx, tx, session)
		if err != nil {
			return err
		}
		if restricted {
			decision, err := auth.Decide(ctx, tx, actor, auth.OperationFor("mdm.profile-editors.target.read", authz.OperationsRead),
				devicescope.Target{Kind: devicescope.TargetEnrolment, ID: parsed})
			if err != nil {
				return err
			}
			if decision.Result != auth.Permit {
				return ErrNotFound
			}
		}
		target, err = editorTargetTx(ctx, tx, pgconv.UUID(parsed))
		return err
	})
	return target, err
}

func editorTargetTx(ctx context.Context, tx pgx.Tx, enrolment pgtype.UUID) (schema.Target, error) {
	queries := mdmdb.New(tx)
	if _, err := queries.GetMDMProfileDeliveryTarget(ctx, enrolment); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return schema.Target{}, ErrNotFound
		}
		return schema.Target{}, err
	}
	return validationtarget.Read(ctx, queries, fromPGUUID(enrolment))
}

func (store *PostgresStore) persistEditorDocumentTx(ctx context.Context, tx pgx.Tx, session auth.Session, documentID uuid.UUID, request PPPCEditorSaveRequest, profileUUID, payloadUUID uuid.UUID, canonical []byte, delivery Delivery, replay bool) (PPPCEditorDocument, error) {
	enrolmentID, _ := canonicalid.Read(request.EnrolmentID)
	assignmentID, _ := canonicalid.Read(delivery.AssignmentID)
	layerAssignmentID, _ := canonicalid.Read(delivery.LayerAssignmentID)
	profileID, _ := canonicalid.Read(delivery.ProfileID)
	revisionID := uuid.New()
	err := func() error {
		if replay {
			return tx.QueryRow(ctx, `SELECT id FROM mdm_profile_document_revisions WHERE document_id=$1 AND profile_id=$2`, documentID, profileID).Scan(&revisionID)
		}
		var persistedEnrolment, persistedAssignment, persistedLayerAssignment, persistedProfileUUID, persistedPayloadUUID, persistedRevision, persistedProfile pgtype.UUID
		var identifier string
		err := tx.QueryRow(ctx, `SELECT document.enrolment_id,document.assignment_id,document.layer_assignment_id,document.profile_identifier,document.profile_uuid,document.payload_uuid,document.current_revision_id,revision.profile_id
FROM mdm_profile_documents document
LEFT JOIN mdm_profile_document_revisions revision ON revision.id=document.current_revision_id
WHERE document.id=$1 FOR UPDATE OF document`, documentID).Scan(&persistedEnrolment, &persistedAssignment, &persistedLayerAssignment, &identifier, &persistedProfileUUID, &persistedPayloadUUID, &persistedRevision, &persistedProfile)
		if errors.Is(err, pgx.ErrNoRows) {
			if _, err := tx.Exec(ctx, `INSERT INTO mdm_profile_documents(id,enrolment_id,assignment_id,layer_assignment_id,profile_identifier,profile_uuid,payload_uuid) VALUES($1,$2,$3,$4,$5,$6,$7)`, documentID, enrolmentID, nullableUUID(assignmentID), nullableUUID(layerAssignmentID), request.ProfileIdentifier, profileUUID, payloadUUID); err != nil {
				return classifyProfileError(err)
			}
		} else if err != nil {
			return err
		} else if fromPGUUID(persistedEnrolment) != enrolmentID || fromPGUUID(persistedAssignment) != assignmentID || fromPGUUID(persistedLayerAssignment) != layerAssignmentID || identifier != request.ProfileIdentifier || fromPGUUID(persistedProfileUUID) != profileUUID || fromPGUUID(persistedPayloadUUID) != payloadUUID {
			return ErrConflict
		} else if persistedProfile.Valid && fromPGUUID(persistedProfile) == profileID {
			revisionID = fromPGUUID(persistedRevision)
			return nil
		}
		if _, err := tx.Exec(ctx, `INSERT INTO mdm_profile_document_revisions(id,document_id,profile_id,canonical_payload) VALUES($1,$2,$3,$4)`, revisionID, documentID, profileID, canonical); err != nil {
			return classifyProfileError(err)
		}
		if layerAssignmentID == uuid.Nil {
			if err := recordProfileRouteAuditTx(ctx, tx, "mdm.profile.pppc-saved", mustUUID(session.UserID), assignmentID, delivery.Generation, Route(delivery.SelectedRoute)); err != nil {
				return err
			}
		}
		_, err = tx.Exec(ctx, `UPDATE mdm_profile_documents SET current_revision_id=$2 WHERE id=$1`, documentID, revisionID)
		return err
	}()
	if err != nil {
		return PPPCEditorDocument{}, err
	}
	return PPPCEditorDocument{ID: documentID.String(), RevisionID: revisionID.String(), ProfileID: profileID.String(), EnrolmentID: request.EnrolmentID, ProfileIdentifier: request.ProfileIdentifier, ProfileUUID: profileUUID.String(), PayloadUUID: payloadUUID.String(), DisplayName: request.DisplayName, Payload: append(json.RawMessage(nil), canonical...)}, nil
}

func (store *PostgresStore) loadEditorDocumentByKind(ctx context.Context, session auth.Session, documentID uuid.UUID, editorKind string, forEdit bool) (PPPCEditorDocument, error) {
	var result PPPCEditorDocument
	err := storepkg.WithTx(ctx, store.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		actor, qualified, restricted, err := requireEditorSchemaReadTx(ctx, tx, session)
		if err != nil {
			return err
		}
		var id, revisionID, profileID, enrolmentID, profileUUID, payloadUUID pgtype.UUID
		var payload []byte
		var kind string
		err = tx.QueryRow(ctx, `SELECT document.id,revision.id,revision.profile_id,document.enrolment_id,document.profile_identifier,document.profile_uuid,document.payload_uuid,profile.display_name,revision.canonical_payload,document.editor_kind FROM mdm_profile_documents document JOIN mdm_profile_document_revisions revision ON revision.id=document.current_revision_id JOIN mdm_profiles profile ON profile.id=revision.profile_id WHERE document.id=$1`, documentID).Scan(&id, &revisionID, &profileID, &enrolmentID, &result.ProfileIdentifier, &profileUUID, &payloadUUID, &result.DisplayName, &payload, &kind)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if restricted {
			visible, err := DocumentVisibleTx(ctx, tx, actor.Principal.UserID, qualified, documentID)
			if err != nil {
				return err
			}
			if !visible {
				return ErrNotFound
			}
		}
		// Only a visible document can conflict with a different editor's
		// save. A GET must never return another editor's document.
		if kind != editorKind {
			if forEdit {
				return ErrConflict
			}
			return ErrNotFound
		}
		result.ID = fromPGUUID(id).String()
		result.RevisionID = fromPGUUID(revisionID).String()
		result.ProfileID = fromPGUUID(profileID).String()
		result.EnrolmentID = fromPGUUID(enrolmentID).String()
		result.ProfileUUID = fromPGUUID(profileUUID).String()
		result.PayloadUUID = fromPGUUID(payloadUUID).String()
		result.Payload = append(json.RawMessage(nil), payload...)
		query := `SELECT revision.id,revision.profile_id,profile.display_name,revision.created_at FROM mdm_profile_document_revisions revision JOIN mdm_profiles profile ON profile.id=revision.profile_id WHERE revision.document_id=$1`
		args := []any{documentID}
		if restricted {
			query += ` AND revision.id=$2`
			args = append(args, fromPGUUID(revisionID))
		}
		query += ` ORDER BY revision.created_at DESC,revision.id DESC`
		rows, err := tx.Query(ctx, query, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var revision PPPCEditorRevision
			if err := rows.Scan(&revision.ID, &revision.ProfileID, &revision.DisplayName, &revision.CreatedAt); err != nil {
				return err
			}
			revision.CreatedAt = revision.CreatedAt.UTC()
			result.Revisions = append(result.Revisions, revision)
		}
		return rows.Err()
	})
	if err != nil {
		return PPPCEditorDocument{}, err
	}
	return result, nil
}
