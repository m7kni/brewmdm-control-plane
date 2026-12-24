package declarative

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/assetstorage"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	mdmschema "github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/updateenforcement"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/validationtarget"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

var (
	ErrOperatorInvalidRequest = errors.New("declarative operator request is invalid")
	ErrOperatorForbidden      = errors.New("declarative operator request is forbidden")
	ErrOperatorConflict       = errors.New("declarative operator request conflicts with current state")
	ErrOperatorUnavailable    = errors.New("declarative operator is unavailable")

	// ErrDisplayNameNeedsRepair marks a write refused because the declaration
	// still holds a stored display name that the NOT VALID invisible-character
	// constraint refuses. It is always joined with ErrOperatorConflict. Renaming
	// or clearing the name repairs the declaration.
	ErrDisplayNameNeedsRepair = errors.New("declaration display name needs repair")
)

type OperatorResult struct {
	Status int
	Body   json.RawMessage
}

type OperatorSaveRequest struct {
	DeclarationID    string
	DeclarationClass string
	DeclarationType  string
	Identifier       string
	Payload          []byte
	EnrolmentIDs     []string
	Asset            *OperatorAssetInput
	// ProtectedValues carry relay header credentials, and the decisions about
	// those the stored revision holds, beside the payload. Values are sealed,
	// never stored in the payload, and never reach a read, a log or the audit
	// trail.
	ProtectedValues          []ProtectedValueInput
	DeadlineAcknowledgements []updateenforcement.Acknowledgement
	// DisplayName is the optional declaration display name (1..limit bytes,
	// bound in api/admin-api-limits.v1.json). Empty leaves a stored name as it
	// is, and a save never clears it; Rename changes or clears a name without
	// a revision.
	DisplayName string
}

type OperatorAssetInput struct {
	ContentType string
	Content     []byte
}

type OperatorService struct {
	pool                       *pgxpool.Pool
	appender                   audit.Appender
	customPredicatesEnabled    bool
	statusSubscriptionsEnabled bool
	assetOrigin                string
	hostedAssetCipher          *brewcrypto.HostedAssetCipher
	protectedCustody           ProtectedValueCustody
}

// WithProtectedValueCustody is initialization-only wiring; without it a save
// that carries protected values is refused as unavailable.
func (service *OperatorService) WithProtectedValueCustody(custody ProtectedValueCustody) *OperatorService {
	service.protectedCustody = custody
	return service
}

// WithHostedAssetCipher wires custody for new hosted credential saves.
func (service *OperatorService) WithHostedAssetCipher(cipher *brewcrypto.HostedAssetCipher) *OperatorService {
	service.hostedAssetCipher = cipher
	return service
}

func NewOperatorService(pool *pgxpool.Pool, appender audit.Appender, customPredicatesEnabled bool, assetOrigins ...string) *OperatorService {
	if pool == nil || appender == nil {
		return nil
	}
	assetOrigin := ""
	if len(assetOrigins) == 1 {
		assetOrigin = assetOrigins[0]
	}
	return &OperatorService{pool: pool, appender: appender, customPredicatesEnabled: customPredicatesEnabled, assetOrigin: assetOrigin}
}

// WithStatusSubscriptionsEnabled configures the process-owned author at composition.
func (service *OperatorService) WithStatusSubscriptionsEnabled(enabled bool) *OperatorService {
	service.statusSubscriptionsEnabled = enabled
	return service
}

func (service *OperatorService) AuthorizeMutation(ctx context.Context, session auth.Session) error {
	if service == nil || service.pool == nil {
		return ErrOperatorUnavailable
	}
	who, err := operatorActorOf(session)
	if err != nil {
		return ErrOperatorForbidden
	}
	err = storepkg.WithTx(ctx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		return service.requireActor(ctx, tx, who)
	})
	return classifyOperatorAuthority(err)
}

// ProtectedRelayWriteEligible reports the current session's eligibility to
// supply or keep a protected relay value. It uses the writer's two authority
// checks without touching declarations or custody. The writer still checks
// both inside its own mutation transaction.
func (service *OperatorService) ProtectedRelayWriteEligible(ctx context.Context, session auth.Session) bool {
	if service == nil || service.pool == nil || service.appender == nil || service.protectedCustody == nil || session.AgentGrant != nil {
		return false
	}
	if _, admitted := auth.AdmittedAgent(ctx); admitted {
		return false
	}
	who, err := operatorActorOf(session)
	if err != nil {
		return false
	}
	return storepkg.WithTx(ctx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := service.requireActor(ctx, tx, who); err != nil {
			return err
		}
		return requireProtectedAssignment(ctx, tx, &who)
	}) == nil
}

// AuthorizeSync checks routine MDM remote-operations authority for browser
// sessions. The existing Owner-issued agent path keeps its own grant.
func (service *OperatorService) AuthorizeSync(ctx context.Context, session auth.Session) error {
	if service == nil || service.pool == nil {
		return ErrOperatorUnavailable
	}
	userID, sessionID, err := auth.OperationIdentity(session)
	if err != nil {
		return ErrOperatorForbidden
	}
	err = storepkg.WithTx(ctx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		return service.requireSyncAuthority(ctx, tx, userID, sessionID)
	})
	return classifyOperatorAuthority(err)
}

func (service *OperatorService) Save(ctx context.Context, session auth.Session, request OperatorSaveRequest, key string) (OperatorResult, error) {
	if service == nil || service.pool == nil || service.appender == nil {
		return OperatorResult{}, ErrOperatorUnavailable
	}
	who, err := operatorActorOf(session)
	if err != nil {
		return OperatorResult{}, ErrOperatorForbidden
	}
	if err := updateenforcement.ValidateAcknowledgementInput(request.DeadlineAcknowledgements); err != nil {
		return OperatorResult{}, ErrOperatorInvalidRequest
	}
	declarationID, enrolmentIDs, err := parseSaveRequest(request)
	if err != nil {
		return OperatorResult{}, err
	}
	if strings.HasPrefix(request.Identifier, CohortUpdateSourcePrefix) {
		return OperatorResult{}, errors.Join(ErrOperatorInvalidRequest, ErrCohortUpdateSourceReserved)
	}
	if request.DisplayName != "" && !ValidOperatorDisplayName(request.DisplayName) {
		return OperatorResult{}, ErrOperatorInvalidRequest
	}
	fingerprint, err := operatorSaveFingerprint(request, enrolmentIDs, key)
	if err != nil {
		return OperatorResult{}, ErrOperatorInvalidRequest
	}
	receipt := operatorReceipt{fingerprint: fingerprint, decisions: request.ProtectedValues}
	who.software = carriesSoftware(request.DeclarationType, request.Payload)
	return service.run(ctx, who, "save", key, receipt, SaveRequest{DeclarationID: declarationID, EnrolmentIDs: enrolmentIDs, deadlineAcknowledgementsPresent: len(request.DeadlineAcknowledgements) > 0}, func(ctx context.Context, tx pgx.Tx, scope *mdmboundary.TargetMutationScope, actor uuid.UUID, now time.Time) (OperatorResult, error) {
		queries := mdmdb.New(service.pool).WithTx(tx)
		var affected []uuid.UUID
		var protected protectedPlan
		payloadToStore := withAgentBinaries(request.DeclarationType, request.Payload)
		declarationClass := request.DeclarationClass
		if declarationID != uuid.Nil {
			if err := queries.LockMDMDeclarationManifest(ctx, pgUUID(declarationID)); err != nil {
				return OperatorResult{}, classifyOperatorMutation(err)
			}
			origin, err := queries.GetMDMDeclarationOrigin(ctx, pgUUID(declarationID))
			if err != nil {
				return OperatorResult{}, classifyOperatorMutation(err)
			}
			if origin == "status_subscription" {
				return OperatorResult{}, ErrOperatorInvalidRequest
			}
			if err := refuseCohortUpdateSource(ctx, tx, declarationID); err != nil {
				return OperatorResult{}, err
			}
			declaration, err := queries.GetMDMDeclarationOperatorRevision(ctx, pgUUID(declarationID))
			if errors.Is(err, pgx.ErrNoRows) {
				return OperatorResult{}, ErrOperatorConflict
			}
			if err != nil {
				return OperatorResult{}, ErrOperatorUnavailable
			}
			if declaration.DeclarationClass != request.DeclarationClass || declaration.DeclarationType != request.DeclarationType || declaration.Identifier != request.Identifier {
				return OperatorResult{}, ErrOperatorConflict
			}
			declarationClass = declaration.DeclarationClass
			current, err := queries.GetMDMDeclarationByID(ctx, pgUUID(declarationID))
			if err != nil {
				return OperatorResult{}, ErrOperatorUnavailable
			}
			if protected, err = planProtected(request.DeclarationType, payloadToStore, current.Payload, request.ProtectedValues); err != nil {
				return OperatorResult{}, classifyOperatorMutation(err)
			}
			// Compared as it would be stored: the same header-free payload with a
			// new value is another revision.
			comparisonPayload := protected.payload
			publicAsset := RequestsPublicDataAsset(declarationClass, request.DeclarationType, comparisonPayload)
			if declarationClass == "asset" && RequestsPublicDataAsset(declarationClass, request.DeclarationType, current.Payload) != publicAsset {
				return OperatorResult{}, ErrOperatorInvalidRequest
			}
			if declarationClass == "asset" && !InlineAssetType(request.DeclarationType) && !publicAsset {
				var assetErr error
				comparisonPayload, assetErr = retainAssetReference(ctx, tx, declarationID, request.DeclarationType, protected.payload, current.Payload)
				if assetErr != nil {
					return OperatorResult{}, classifyOperatorMutation(assetErr)
				}
			}
			// A replacement file always makes a new revision, even under the
			// same metadata, because its Reference names the new bytes.
			if request.Asset == nil {
				if _, err := queries.GetMDMDeclarationOperatorRevisionByPayload(ctx, mdmdb.GetMDMDeclarationOperatorRevisionByPayloadParams{DeclarationID: pgUUID(declarationID), Payload: comparisonPayload}); err == nil {
					if !protected.removes {
						return OperatorResult{}, ErrOperatorConflict
					}
				} else if !errors.Is(err, pgx.ErrNoRows) {
					return OperatorResult{}, ErrOperatorUnavailable
				}
			}
			stored, err := queries.ListMDMDeclarationAssignmentEnrolments(ctx, pgUUID(declarationID))
			if err != nil {
				return OperatorResult{}, ErrOperatorUnavailable
			}
			for _, value := range stored {
				affected = appendUUIDOnceValue(affected, fromPGUUIDValue(value))
			}
		} else {
			if _, err := queries.GetMDMDeclarationOperatorByIdentifier(ctx, request.Identifier); err == nil {
				return OperatorResult{}, ErrOperatorConflict
			} else if !errors.Is(err, pgx.ErrNoRows) {
				return OperatorResult{}, ErrOperatorUnavailable
			}
			var err error
			if protected, err = planProtected(request.DeclarationType, payloadToStore, nil, request.ProtectedValues); err != nil {
				return OperatorResult{}, classifyOperatorMutation(err)
			}
		}
		for _, value := range enrolmentIDs {
			affected = appendUUIDOnceValue(affected, value)
		}
		if len(affected) == 0 || len(affected) > 64 {
			return OperatorResult{}, ErrOperatorInvalidRequest
		}
		if err := scope.Require(tx, affected); err != nil {
			return OperatorResult{}, classifyOperatorMutation(err)
		}
		if err := lockOperatorManifests(ctx, queries, affected); err != nil {
			return OperatorResult{}, err
		}
		if _, err := lockOperatorTargets(ctx, queries, affected); err != nil {
			return OperatorResult{}, err
		}
		if err := service.requireActor(ctx, tx, who); err != nil {
			return OperatorResult{}, err
		}
		engine := NewPostgresEngine(service.pool, service.customPredicatesEnabled, service.assetOrigin).WithStatusSubscriptionsEnabled(service.statusSubscriptionsEnabled).WithProtectedValueCustody(service.protectedCustody).WithHostedAssetCipher(service.hostedAssetCipher)
		var asset *AssetInput
		if request.Asset != nil {
			asset = &AssetInput{ContentType: request.Asset.ContentType, Content: append([]byte(nil), request.Asset.Content...)}
		}
		engine = engine.WithDeadlineAcknowledgements(session, key, request.DeadlineAcknowledgements)
		id, err := engine.saveTx(ctx, tx, SaveRequest{
			DeclarationID: declarationID, DeclarationClass: declarationClass, DeclarationType: request.DeclarationType,
			Identifier: request.Identifier, Payload: append([]byte(nil), request.Payload...), EnrolmentIDs: enrolmentIDs, Asset: asset,
			DisplayName: request.DisplayName, Actor: actor, ProtectedValues: request.ProtectedValues, protected: &protected, protectedOwner: &who,
		}, scope)
		if err != nil {
			return OperatorResult{}, classifyOperatorMutation(err)
		}
		selected, err := queries.GetMDMDeclarationOperatorRevision(ctx, pgUUID(id))
		if err != nil || !selected.RevisionID.Valid || selected.ServerToken == "" {
			return OperatorResult{}, ErrOperatorUnavailable
		}
		for _, enrolment := range affected {
			entry, entryErr := audit.NewMDMDeclarationSaved(actor.String(), enrolment.String(), id.String(), fromPGUUIDValue(selected.RevisionID).String(), selected.ServerToken, now)
			if entryErr != nil {
				return OperatorResult{}, ErrOperatorInvalidRequest
			}
			if err := service.appender.Append(ctx, tx, entry); err != nil {
				return OperatorResult{}, ErrOperatorUnavailable
			}
		}
		body, err := json.Marshal(struct {
			DeclarationID string `json:"declarationId"`
			State         string `json:"state"`
		}{DeclarationID: id.String(), State: "saved"})
		if err != nil {
			return OperatorResult{}, ErrOperatorUnavailable
		}
		return OperatorResult{Status: 200, Body: body}, nil
	})
}

func (service *OperatorService) Assign(ctx context.Context, session auth.Session, declarationID, enrolmentID, key string) (OperatorResult, error) {
	return service.assignmentMutation(ctx, session, "assign", declarationID, enrolmentID, key)
}

func (service *OperatorService) Unassign(ctx context.Context, session auth.Session, declarationID, enrolmentID, key string) (OperatorResult, error) {
	return service.assignmentMutation(ctx, session, "unassign", declarationID, enrolmentID, key)
}

// AssignAcknowledged and UnassignAcknowledged keep the existing no-approval
// entry points fail-closed while exposing an exact, request-scoped path.
func (service *OperatorService) AssignAcknowledged(ctx context.Context, session auth.Session, declarationID, enrolmentID, key string, acks []updateenforcement.Acknowledgement) (OperatorResult, error) {
	return service.assignmentMutation(ctx, session, "assign", declarationID, enrolmentID, key, acks)
}
func (service *OperatorService) UnassignAcknowledged(ctx context.Context, session auth.Session, declarationID, enrolmentID, key string, acks []updateenforcement.Acknowledgement) (OperatorResult, error) {
	return service.assignmentMutation(ctx, session, "unassign", declarationID, enrolmentID, key, acks)
}
func (service *OperatorService) assignmentMutation(ctx context.Context, session auth.Session, operation, declarationID, enrolmentID, key string, approvals ...[]updateenforcement.Acknowledgement) (OperatorResult, error) {
	var acks []updateenforcement.Acknowledgement
	if len(approvals) > 1 {
		return OperatorResult{}, ErrOperatorInvalidRequest
	}
	if len(approvals) == 1 {
		acks = approvals[0]
	}
	if err := updateenforcement.ValidateAcknowledgementInput(acks); err != nil {
		return OperatorResult{}, ErrOperatorInvalidRequest
	}
	if service == nil || service.pool == nil || service.appender == nil {
		return OperatorResult{}, ErrOperatorUnavailable
	}
	who, err := operatorActorOf(session)
	if err != nil {
		return OperatorResult{}, ErrOperatorForbidden
	}
	declaration, err := parseOperatorUUID(declarationID)
	if err != nil {
		return OperatorResult{}, ErrOperatorInvalidRequest
	}
	enrolment, err := parseOperatorUUID(enrolmentID)
	if err != nil {
		return OperatorResult{}, ErrOperatorInvalidRequest
	}
	fingerprint, err := assignmentFingerprint(operation, declarationID, enrolmentID)
	if err != nil {
		return OperatorResult{}, ErrOperatorInvalidRequest
	}
	if len(acks) > 0 {
		fingerprint = operatorDigest("brewmdm.ddm.operator-acknowledged-request/v1", mustDeadlineJSON(struct {
			Fingerprint      [sha256.Size]byte
			Acknowledgements []updateenforcement.Acknowledgement
		}{fingerprint, acks}))
	}
	var assignedClass assignmentReceiptClass
	receipt := operatorReceipt{fingerprint: fingerprint}
	if operation == "assign" {
		receipt.assignedClass = &assignedClass
	}
	return service.run(ctx, who, operation, key, receipt, SaveRequest{EnrolmentIDs: []uuid.UUID{enrolment}, deadlineAcknowledgementsPresent: len(acks) > 0}, func(ctx context.Context, tx pgx.Tx, scope *mdmboundary.TargetMutationScope, actor uuid.UUID, now time.Time) (OperatorResult, error) {
		queries := mdmdb.New(service.pool).WithTx(tx)
		if err := queries.LockMDMDeclarationManifest(ctx, pgUUID(declaration)); err != nil {
			return OperatorResult{}, classifyOperatorMutation(err)
		}
		origin, err := queries.GetMDMDeclarationOrigin(ctx, pgUUID(declaration))
		if err != nil {
			return OperatorResult{}, classifyOperatorMutation(err)
		}
		if origin == "status_subscription" {
			return OperatorResult{}, ErrOperatorInvalidRequest
		}
		if err := refuseCohortUpdateSource(ctx, tx, declaration); err != nil {
			return OperatorResult{}, err
		}
		if _, err := queries.GetMDMDeclarationOperatorRevision(ctx, pgUUID(declaration)); errors.Is(err, pgx.ErrNoRows) {
			return OperatorResult{}, ErrOperatorConflict
		} else if err != nil {
			return OperatorResult{}, ErrOperatorUnavailable
		}
		if err := lockOperatorManifests(ctx, queries, []uuid.UUID{enrolment}); err != nil {
			return OperatorResult{}, err
		}
		if _, err := lockOperatorTargets(ctx, queries, []uuid.UUID{enrolment}); err != nil {
			return OperatorResult{}, err
		}
		if err := service.requireActor(ctx, tx, who); err != nil {
			return OperatorResult{}, err
		}
		if operation == "assign" {
			// A device assignment takes precedence over an all-devices one:
			// it takes the row over, and the fleet claim returns only once
			// the device assignment is removed.
			if err := releaseStandingAssignment(ctx, tx, declaration, enrolment); err != nil {
				return OperatorResult{}, classifyOperatorMutation(err)
			}
		}
		_, assignmentErr := queries.GetMDMDeclarationOperatorAssignment(ctx, mdmdb.GetMDMDeclarationOperatorAssignmentParams{DeclarationID: pgUUID(declaration), EnrolmentID: pgUUID(enrolment)})
		if operation == "assign" {
			if assignmentErr == nil {
				// Re-attaching the same settings identity is idempotent, not a
				// second settings resource. Still run the engine target/guard
				// checks below; this is not an authority or continuity bypass.
				stored, err := queries.GetMDMDeclarationByID(ctx, pgUUID(declaration))
				if err != nil {
					return OperatorResult{}, classifyOperatorMutation(err)
				}
				if hasProtectedHeaders(stored.DeclarationType, stored.Payload) {
					if err := requireProtectedAssignment(ctx, tx, &who); err != nil {
						return OperatorResult{}, err
					}
				}
				if stored.DeclarationType != "com.apple.configuration.softwareupdate.settings" {
					return OperatorResult{}, ErrOperatorConflict
				}
			}
			if assignmentErr != nil && !errors.Is(assignmentErr, pgx.ErrNoRows) {
				return OperatorResult{}, ErrOperatorUnavailable
			}
		} else {
			if errors.Is(assignmentErr, pgx.ErrNoRows) {
				return OperatorResult{}, ErrOperatorConflict
			}
			if assignmentErr != nil {
				return OperatorResult{}, ErrOperatorUnavailable
			}
		}
		engine := NewPostgresEngine(service.pool, service.customPredicatesEnabled, service.assetOrigin).WithStatusSubscriptionsEnabled(service.statusSubscriptionsEnabled)
		engine = engine.WithDeadlineAcknowledgements(session, key, acks)
		if operation == "assign" {
			assignedClass, err = engine.assignOperatorTx(ctx, tx, declaration, enrolment, &who, scope)
		} else {
			err = engine.unassignTx(ctx, tx, declaration, enrolment, false, scope)
		}
		if err != nil {
			return OperatorResult{}, classifyOperatorMutation(err)
		}
		var entry audit.Entry
		if operation == "assign" {
			entry, err = audit.NewMDMDeclarationAssigned(actor.String(), enrolment.String(), declaration.String(), now)
		} else {
			entry, err = audit.NewMDMDeclarationUnassigned(actor.String(), enrolment.String(), declaration.String(), now)
		}
		if err != nil {
			return OperatorResult{}, ErrOperatorInvalidRequest
		}
		if err := service.appender.Append(ctx, tx, entry); err != nil {
			return OperatorResult{}, ErrOperatorUnavailable
		}
		state := "assigned"
		if operation == "unassign" {
			state = "unassigned"
		}
		body, err := json.Marshal(struct {
			DeclarationID string `json:"declarationId"`
			EnrolmentID   string `json:"enrolmentId"`
			State         string `json:"state"`
		}{DeclarationID: declarationID, EnrolmentID: enrolmentID, State: state})
		if err != nil {
			return OperatorResult{}, ErrOperatorUnavailable
		}
		return OperatorResult{Status: 200, Body: body}, nil
	})
}

func (service *OperatorService) Enable(ctx context.Context, session auth.Session, enrolmentID, key string) (OperatorResult, error) {
	if service == nil || service.pool == nil || service.appender == nil {
		return OperatorResult{}, ErrOperatorUnavailable
	}
	who, err := operatorActorOf(session)
	if err != nil {
		return OperatorResult{}, ErrOperatorForbidden
	}
	enrolment, err := parseOperatorUUID(enrolmentID)
	if err != nil {
		return OperatorResult{}, ErrOperatorInvalidRequest
	}
	fingerprint, err := enableFingerprint(enrolmentID)
	if err != nil {
		return OperatorResult{}, ErrOperatorInvalidRequest
	}
	return service.run(ctx, who, "enable", key, operatorReceipt{fingerprint: fingerprint}, SaveRequest{EnrolmentIDs: []uuid.UUID{enrolment}}, func(ctx context.Context, tx pgx.Tx, scope *mdmboundary.TargetMutationScope, actor uuid.UUID, _ time.Time) (OperatorResult, error) {
		queries := mdmdb.New(service.pool).WithTx(tx)
		if err := queries.LockMDMEnrolmentDeclarationManifest(ctx, pgUUID(enrolment)); err != nil {
			return OperatorResult{}, ErrOperatorUnavailable
		}
		targets, err := lockOperatorTargets(ctx, queries, []uuid.UUID{enrolment})
		if err != nil {
			return OperatorResult{}, err
		}
		target := targets[enrolment]
		if err := mdmschema.Validate(mdmschema.FamilyCommand, "DeclarativeManagement", target); err != nil {
			return OperatorResult{}, ErrOperatorInvalidRequest
		}
		if err := mdmschema.ValidateKey(mdmschema.FamilyCommand, "DeclarativeManagement", "Data", target); err != nil {
			return OperatorResult{}, ErrOperatorInvalidRequest
		}
		// The one-way DDM enable is routine on the signed-in session (owner
		// decision P4, #1550); authority is rechecked here, under the target lock.
		if err := service.requireActor(ctx, tx, who); err != nil {
			return OperatorResult{}, err
		}
		state, stateErr := queries.GetMDMEnrolmentDeclarativeState(ctx, pgUUID(enrolment))
		newlyEnabled := errors.Is(stateErr, pgx.ErrNoRows)
		if stateErr != nil && !newlyEnabled {
			return OperatorResult{}, ErrOperatorUnavailable
		}
		engine := NewPostgresEngine(service.pool, service.customPredicatesEnabled, service.assetOrigin).WithStatusSubscriptionsEnabled(service.statusSubscriptionsEnabled)
		if err := engine.storeEnabledManifest(ctx, tx, enrolment, actor.String(), scope); err != nil {
			return OperatorResult{}, classifyOperatorMutation(err)
		}
		// Clear the marker before taking the queue lock, as other settlement callers do.
		missed, err := clearMissedEvaluation(ctx, queries, pgUUID(enrolment))
		if err != nil {
			return OperatorResult{}, classifyOperatorMutation(err)
		}
		manifest, err := queries.GetMDMEnrolmentDeclarationManifest(ctx, pgUUID(enrolment))
		if err != nil || !validOperatorToken(manifest.DeclarationsToken) {
			return OperatorResult{}, ErrOperatorUnavailable
		}
		requestedAt, err := storepkg.DatabaseNow(ctx, tx)
		if err != nil {
			return OperatorResult{}, ErrOperatorUnavailable
		}
		commandUUID := uuid.New()
		rawPayload, err := declarativeManagementCommand(commandUUID.String(), manifest.DeclarationsToken, requestedAt)
		if err != nil {
			return OperatorResult{}, ErrOperatorInvalidRequest
		}
		if _, err := queries.LockMDMEnrolmentQueuePosition(ctx, pgUUID(enrolment)); err != nil {
			return OperatorResult{}, ErrOperatorUnavailable
		}
		position, err := queries.NextMDMQueuePosition(ctx, pgUUID(enrolment))
		if err != nil {
			return OperatorResult{}, ErrOperatorUnavailable
		}
		commandID, queueID := uuid.New(), uuid.New()
		if _, err := tx.Exec(ctx, `INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at,requested_by_user_id,request_authority)
 VALUES($1,$2,'DeclarativeManagement',$3,$4,$5,$6)`, commandID, commandUUID.String(), rawPayload, requestedAt.Add(mdmcommand.DefaultCommandTTL), actor, authz.OperationsCreate); err != nil {
			return OperatorResult{}, classifyOperatorMutation(err)
		}
		if err := queries.EnqueueMDMCommandForEnrolment(ctx, mdmdb.EnqueueMDMCommandForEnrolmentParams{QueueID: pgUUID(queueID), EnrolmentID: pgUUID(enrolment), CommandID: pgUUID(commandID), QueuePosition: int64(position)}); err != nil {
			return OperatorResult{}, classifyOperatorMutation(err)
		}
		if err := recordOperatorSyncCoverage(ctx, queries, pgUUID(enrolment), pgUUID(queueID), manifest.DeclarationsToken); err != nil {
			return OperatorResult{}, classifyOperatorMutation(err)
		}
		// Settle after the explicit command has its original queue position.
		if err := queueManifestSync(ctx, queries, pgUUID(enrolment), missed); err != nil {
			return OperatorResult{}, classifyOperatorMutation(err)
		}
		entry, err := audit.NewMDMDeclarativeEnablementRequested(actor.String(), enrolment.String(), commandUUID.String(), manifest.DeclarationsToken, newlyEnabled, requestedAt)
		if err != nil {
			return OperatorResult{}, ErrOperatorInvalidRequest
		}
		if err := service.appender.Append(ctx, tx, entry); err != nil {
			return OperatorResult{}, ErrOperatorUnavailable
		}
		body, err := json.Marshal(struct {
			EnrolmentID       string `json:"enrolmentId"`
			CommandUUID       string `json:"commandUuid"`
			RequestedAt       string `json:"requestedAt"`
			DeclarationsToken string `json:"declarationsToken"`
			State             string `json:"state"`
			NewlyEnabled      bool   `json:"newlyEnabled"`
			Irreversible      bool   `json:"irreversible"`
			Warning           string `json:"warning"`
		}{EnrolmentID: enrolmentID, CommandUUID: commandUUID.String(), RequestedAt: requestedAt.UTC().Format(time.RFC3339), DeclarationsToken: manifest.DeclarationsToken, State: "queued", NewlyEnabled: newlyEnabled, Irreversible: true, Warning: "Declarative device management cannot be turned off on this channel; it can only be emptied."})
		if err != nil {
			return OperatorResult{}, ErrOperatorUnavailable
		}
		_ = state
		if err := auth.RecordAgentResource(ctx, tx, commandUUID.String()); err != nil {
			return OperatorResult{}, ErrOperatorUnavailable
		}
		return OperatorResult{Status: 202, Body: body}, nil
	})
}

// recordOperatorSyncCoverage runs with the target and queue locked. An
// explicit command can cover debt without becoming eligible for replacement.
func recordOperatorSyncCoverage(ctx context.Context, queries *mdmdb.Queries, enrolmentID, queueID pgtype.UUID, token string) error {
	pending, err := queries.GetMDMAutomaticDeclarativeSync(ctx, enrolmentID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil || !pending.AuthenticationGeneration.Valid {
		return err
	}
	return queries.RecordMDMAutomaticDeclarativeSyncCoverage(ctx, mdmdb.RecordMDMAutomaticDeclarativeSyncCoverageParams{
		EnrolmentID: enrolmentID, AuthenticationGeneration: pending.AuthenticationGeneration, QueueID: queueID, DeclarationsToken: token, IsAutomatic: false,
	})
}

// queueManifestSync services automatic sync debt after the final manifest is
// stored. Coverage does not give settlement ownership of the command.
func queueManifestSync(ctx context.Context, queries *mdmdb.Queries, enrolmentID pgtype.UUID, oweSync bool) error {
	if _, err := queries.LockMDMEnrolmentQueuePosition(ctx, enrolmentID); errors.Is(err, pgx.ErrNoRows) {
		return nil
	} else if err != nil {
		return err
	}
	pending, err := queries.GetMDMAutomaticDeclarativeSync(ctx, enrolmentID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if !oweSync && (!pending.QueueID.Valid || pending.Observed) {
		return nil
	}
	target, err := validationtarget.Read(ctx, queries, fromPGUUIDValue(enrolmentID))
	if err != nil {
		return err
	}
	if mdmschema.Validate(mdmschema.FamilyCommand, "DeclarativeManagement", target) != nil || mdmschema.ValidateKey(mdmschema.FamilyCommand, "DeclarativeManagement", "Data", target) != nil {
		return nil
	}
	manifest, err := queries.GetMDMEnrolmentDeclarationManifest(ctx, enrolmentID)
	if err != nil {
		return err
	}
	// An ACK covers the token we sent, not a later manifest that the same
	// generation has not been told about. Keep the old command as evidence.
	if !oweSync && pending.QueueState == "acknowledged" && pending.DeclarationsToken == manifest.DeclarationsToken {
		// Close this duty now, rather than reviving it when a later, unrelated
		// evaluation changes the token without asking to send a sync.
		return queries.ObserveMDMAutomaticDeclarativeSync(ctx, enrolmentID)
	}
	var coverage pgtype.UUID
	if pending.AuthenticationGeneration.Valid {
		var trackedQueueID pgtype.UUID
		if !oweSync {
			trackedQueueID = pending.QueueID // Follow an already adopted command after delivery.
		}
		coverage, err = queries.FindMDMAutomaticDeclarativeSyncCoverage(ctx, mdmdb.FindMDMAutomaticDeclarativeSyncCoverageParams{
			EnrolmentID: enrolmentID, AuthenticationGeneration: pending.AuthenticationGeneration, DeclarationsToken: manifest.DeclarationsToken, TrackedQueueID: trackedQueueID,
		})
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
	}
	if !coverage.Valid && !oweSync && pending.Unexpired && pending.DeclarationsToken == manifest.DeclarationsToken &&
		(pending.QueueState == "parked" || pending.QueueState == "failed") {
		return nil // Let the current command lifetime bound sweep retries.
	}
	if coverage.Valid && coverage == pending.QueueID && !pending.Observed {
		return nil
	}
	if pending.QueueID.Valid && pending.QueueID != coverage && pending.QueueState == "queued" {
		if err := queries.RemoveUnsentMDMAutomaticDeclarativeSync(ctx, mdmdb.RemoveUnsentMDMAutomaticDeclarativeSyncParams{EnrolmentID: enrolmentID, AuthenticationGeneration: pending.AuthenticationGeneration}); err != nil {
			return err
		}
	}
	if coverage.Valid {
		// This may be an earlier token's still-retryable NotNow command. Move
		// the debt pointer back without rewriting its command or result history.
		return queries.RecordMDMAutomaticDeclarativeSync(ctx, mdmdb.RecordMDMAutomaticDeclarativeSyncParams{EnrolmentID: enrolmentID, AuthenticationGeneration: pending.AuthenticationGeneration, QueueID: coverage, DeclarationsToken: manifest.DeclarationsToken})
	}
	now := time.Now().UTC()
	commandUUID := uuid.New()
	rawPayload, err := declarativeManagementCommand(commandUUID.String(), manifest.DeclarationsToken, now)
	if err != nil {
		return err
	}
	position, err := queries.NextMDMQueuePosition(ctx, enrolmentID)
	if err != nil {
		return err
	}
	commandID := pgUUID(uuid.New())
	if err := queries.EnqueueMDMCommand(ctx, mdmdb.EnqueueMDMCommandParams{CommandID: commandID, CommandUuid: commandUUID.String(), RequestType: "DeclarativeManagement", RawPayload: rawPayload, ExpiresAt: operatorPGTime(now.Add(mdmcommand.DefaultCommandTTL))}); err != nil {
		return err
	}
	queueID := pgUUID(uuid.New())
	if err := queries.EnqueueMDMCommandForEnrolment(ctx, mdmdb.EnqueueMDMCommandForEnrolmentParams{QueueID: queueID, EnrolmentID: enrolmentID, CommandID: commandID, QueuePosition: int64(position)}); err != nil {
		return err
	}
	if !pending.AuthenticationGeneration.Valid {
		return nil
	}
	if err := queries.RecordMDMAutomaticDeclarativeSyncCoverage(ctx, mdmdb.RecordMDMAutomaticDeclarativeSyncCoverageParams{
		EnrolmentID: enrolmentID, AuthenticationGeneration: pending.AuthenticationGeneration, QueueID: queueID, DeclarationsToken: manifest.DeclarationsToken, IsAutomatic: true,
	}); err != nil {
		return err
	}
	return queries.RecordMDMAutomaticDeclarativeSync(ctx, mdmdb.RecordMDMAutomaticDeclarativeSyncParams{EnrolmentID: enrolmentID, AuthenticationGeneration: pending.AuthenticationGeneration, QueueID: queueID, DeclarationsToken: manifest.DeclarationsToken})
}

// QueueOwedSyncTx asks an active enrolment to synchronise when its current
// authentication generation owes a sync that no live command covers, such as
// its first activation after a confirmed CheckOut. Otherwise it does nothing.
// The caller's transaction holds the enrolment's check-in.
func QueueOwedSyncTx(ctx context.Context, tx pgx.Tx, enrolmentID uuid.UUID) error {
	return queueManifestSync(ctx, mdmdb.New(tx), pgUUID(enrolmentID), false)
}

func (service *OperatorService) Sync(ctx context.Context, session auth.Session, enrolmentID, key string) (OperatorResult, error) {
	if service == nil || service.pool == nil || service.appender == nil {
		return OperatorResult{}, ErrOperatorUnavailable
	}
	actor, sessionID, err := auth.OperationIdentity(session)
	if err != nil {
		return OperatorResult{}, ErrOperatorForbidden
	}
	enrolment, err := parseOperatorUUID(enrolmentID)
	if err != nil {
		return OperatorResult{}, ErrOperatorInvalidRequest
	}
	fingerprint, err := syncFingerprint(enrolment.String())
	if err != nil {
		return OperatorResult{}, ErrOperatorInvalidRequest
	}
	if !validOperatorKey(key) {
		return OperatorResult{}, ErrOperatorInvalidRequest
	}
	digest := operatorIdempotencyDigest(actor, key)
	if session.AgentGrant != nil {
		digest = auth.OperationDigest(session, string(digest[:]))
	}
	return service.runSync(ctx, actor, sessionID, enrolment, digest, fingerprint)
}

func (service *OperatorService) runSync(ctx context.Context, actor, sessionID, enrolment uuid.UUID, digest, fingerprint [sha256.Size]byte) (OperatorResult, error) {
	var result OperatorResult
	err := storepkg.WithTx(ctx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if _, err := mdmboundary.LockTargetMutationScope(ctx, tx, mdmboundary.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{enrolment}}); err != nil {
			return err
		}
		if err := service.requireSyncAuthority(ctx, tx, actor, sessionID); err != nil {
			return err
		}
		queries := mdmdb.New(service.pool).WithTx(tx)
		if err := queries.LockMDMDeclarationOperatorReceipt(ctx, digest[:]); err != nil {
			return ErrOperatorUnavailable
		}
		// The session can expire while waiting for the receipt lock. Replays
		// also require current authority even though they perform no new effect.
		if err := service.requireSyncAuthority(ctx, tx, actor, sessionID); err != nil {
			return err
		}
		receipt, err := queries.GetMDMDeclarationOperatorReceipt(ctx, digest[:])
		if err == nil {
			if !receipt.ActorUserID.Valid || fromPGUUIDValue(receipt.ActorUserID) != actor || receipt.Operation != "sync" || receipt.ResponseStatus != 202 || !bytes.Equal(receipt.RequestFingerprint, fingerprint[:]) {
				return ErrOperatorConflict
			}
			result = OperatorResult{Status: int(receipt.ResponseStatus), Body: append(json.RawMessage(nil), receipt.ResponseJson...)}
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return ErrOperatorUnavailable
		}

		// Sync and every declaration mutation serialize on this enrolment lock.
		// Keep the manifest lock before the target row lock to preserve the global order.
		if err := queries.LockMDMEnrolmentDeclarationManifest(ctx, pgUUID(enrolment)); err != nil {
			return ErrOperatorUnavailable
		}
		targets, err := lockOperatorTargets(ctx, queries, []uuid.UUID{enrolment})
		if err != nil {
			return err
		}
		target, ok := targets[enrolment]
		if !ok {
			return ErrOperatorUnavailable
		}
		// Recheck sync authority after the manifest and target lock waits,
		// before reading durable state or creating any effect.
		if err := service.requireSyncAuthority(ctx, tx, actor, sessionID); err != nil {
			return err
		}
		if err := mdmschema.Validate(mdmschema.FamilyCommand, "DeclarativeManagement", target); err != nil {
			return ErrOperatorInvalidRequest
		}
		if err := mdmschema.ValidateKey(mdmschema.FamilyCommand, "DeclarativeManagement", "Data", target); err != nil {
			return ErrOperatorInvalidRequest
		}
		if _, err := queries.GetMDMEnrolmentDeclarativeState(ctx, pgUUID(enrolment)); errors.Is(err, pgx.ErrNoRows) {
			return ErrOperatorConflict
		} else if err != nil {
			return ErrOperatorUnavailable
		}
		manifest, err := queries.GetMDMEnrolmentDeclarationManifest(ctx, pgUUID(enrolment))
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrOperatorUnavailable
		}
		if err != nil || !validOperatorToken(manifest.DeclarationsToken) {
			return ErrOperatorUnavailable
		}
		requestedAt, err := storepkg.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrOperatorUnavailable
		}
		commandUUID := uuid.New()
		rawPayload, err := declarativeManagementCommand(commandUUID.String(), manifest.DeclarationsToken, requestedAt)
		if err != nil {
			return ErrOperatorInvalidRequest
		}
		if _, err := queries.LockMDMEnrolmentQueuePosition(ctx, pgUUID(enrolment)); err != nil {
			return ErrOperatorUnavailable
		}
		position, err := queries.NextMDMQueuePosition(ctx, pgUUID(enrolment))
		if err != nil {
			return ErrOperatorUnavailable
		}
		commandID, queueID := uuid.New(), uuid.New()
		if _, err := tx.Exec(ctx, `INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at,requested_by_user_id,request_authority)
 VALUES($1,$2,'DeclarativeManagement',$3,$4,$5,$6)`, commandID, commandUUID.String(), rawPayload, requestedAt.Add(mdmcommand.DefaultCommandTTL), actor, authz.MDMRemoteOperations); err != nil {
			return classifyOperatorMutation(err)
		}
		if err := queries.EnqueueMDMCommandForEnrolment(ctx, mdmdb.EnqueueMDMCommandForEnrolmentParams{QueueID: pgUUID(queueID), EnrolmentID: pgUUID(enrolment), CommandID: pgUUID(commandID), QueuePosition: int64(position)}); err != nil {
			return classifyOperatorMutation(err)
		}
		if err := recordOperatorSyncCoverage(ctx, queries, pgUUID(enrolment), pgUUID(queueID), manifest.DeclarationsToken); err != nil {
			return classifyOperatorMutation(err)
		}
		entry, err := audit.NewMDMDeclarativeSyncRequested(actor.String(), enrolment.String(), commandUUID.String(), manifest.DeclarationsToken, requestedAt)
		if err != nil {
			return ErrOperatorInvalidRequest
		}
		if err := service.appender.Append(ctx, tx, entry); err != nil {
			return ErrOperatorUnavailable
		}
		body, err := json.Marshal(struct {
			EnrolmentID       string `json:"enrolmentId"`
			CommandUUID       string `json:"commandUuid"`
			RequestedAt       string `json:"requestedAt"`
			DeclarationsToken string `json:"declarationsToken"`
			State             string `json:"state"`
		}{EnrolmentID: enrolment.String(), CommandUUID: commandUUID.String(), RequestedAt: requestedAt.UTC().Format(time.RFC3339), DeclarationsToken: manifest.DeclarationsToken, State: "queued"})
		if err != nil {
			return ErrOperatorUnavailable
		}
		result = OperatorResult{Status: 202, Body: body}
		if err := queries.CreateMDMDeclarationOperatorReceipt(ctx, mdmdb.CreateMDMDeclarationOperatorReceiptParams{
			IdempotencyDigest: digest[:], ActorUserID: pgUUID(actor), Operation: "sync", RequestFingerprint: fingerprint[:],
			ResponseStatus: 202, ResponseJson: append([]byte(nil), body...), CreatedAt: operatorPGTime(requestedAt),
		}); err != nil {
			return ErrOperatorUnavailable
		}
		return service.requireSyncAuthority(ctx, tx, actor, sessionID)
	})
	return result, classifyOperatorMutation(err)
}

type operatorReceipt struct {
	fingerprint [sha256.Size]byte
	decisions   []ProtectedValueInput
	// Set by a successful assign effect, from the locked revision it used.
	assignedClass *assignmentReceiptClass
}

type assignmentReceiptClass uint8

const (
	assignmentReceiptUnknown assignmentReceiptClass = iota
	assignmentReceiptOrdinary
	assignmentReceiptProtected
)

func protectedAssignmentFingerprint(ordinary [sha256.Size]byte) [sha256.Size]byte {
	return operatorDigest("brewmdm.ddm.operator-protected-assignment/v1", ordinary[:])
}

func assignmentReceiptFingerprint(ordinary [sha256.Size]byte, class *assignmentReceiptClass) ([sha256.Size]byte, error) {
	if class != nil {
		switch *class {
		case assignmentReceiptOrdinary:
			return ordinary, nil
		case assignmentReceiptProtected:
			return protectedAssignmentFingerprint(ordinary), nil
		}
	}
	return [sha256.Size]byte{}, ErrOperatorUnavailable
}

func (service *OperatorService) receiptFingerprint(ctx context.Context, tx pgx.Tx, who operatorActor, digest [sha256.Size]byte, request operatorReceipt) ([sha256.Size]byte, error) {
	if len(request.decisions) == 0 {
		return request.fingerprint, nil
	}
	var hasValue, assignsProtected bool
	for _, decision := range request.decisions {
		hasValue = hasValue || decision.Value != ""
		assignsProtected = assignsProtected || decision.Keep || decision.Value != ""
	}
	if assignsProtected {
		if err := requireProtectedAssignment(ctx, tx, &who); err != nil {
			return [sha256.Size]byte{}, err
		}
	}
	encoded, err := encodeProtectedDecisions(request.decisions)
	if err != nil {
		return [sha256.Size]byte{}, ErrOperatorInvalidRequest
	}
	defer clear(encoded)
	if !hasValue {
		return operatorDigest("brewmdm.ddm.operator-relay-value-free/v1", append(request.fingerprint[:], encoded...)), nil
	}
	if service.protectedCustody == nil {
		return [sha256.Size]byte{}, ErrOperatorUnavailable
	}
	fingerprint, err := service.protectedCustody.MDMRelaySaveReceiptInTx(ctx, tx, digest, request.fingerprint, encoded)
	if err != nil {
		return [sha256.Size]byte{}, ErrOperatorUnavailable
	}
	return fingerprint, nil
}

func (service *OperatorService) run(ctx context.Context, who operatorActor, operation, key string, request operatorReceipt, targetPlan SaveRequest, effect func(context.Context, pgx.Tx, *mdmboundary.TargetMutationScope, uuid.UUID, time.Time) (OperatorResult, error)) (OperatorResult, error) {
	actor := who.user
	if service == nil || service.pool == nil || service.appender == nil || !validOperatorKey(key) || actor == uuid.Nil || (who.agent == nil && who.session == uuid.Nil) {
		return OperatorResult{}, ErrOperatorInvalidRequest
	}
	digest := operatorIdempotencyDigest(actor, key)
	var result OperatorResult
	err := storepkg.WithTx(ctx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		scope, err := lockSaveTargetScope(ctx, tx, targetPlan)
		if err != nil {
			return err
		}
		if err := service.requireActor(ctx, tx, who); err != nil {
			return err
		}
		queries := mdmdb.New(service.pool).WithTx(tx)
		if err := queries.LockMDMDeclarationOperatorReceipt(ctx, digest[:]); err != nil {
			return ErrOperatorUnavailable
		}
		// The receipt lock may outlive the freshness proof acquired above.
		// Replays need current authority even though they perform no new effect.
		if err := service.requireActor(ctx, tx, who); err != nil {
			return err
		}
		fingerprint, err := service.receiptFingerprint(ctx, tx, who, digest, request)
		if err != nil {
			return err
		}
		receipt, err := queries.GetMDMDeclarationOperatorReceipt(ctx, digest[:])
		if err == nil {
			if targetPlan.deadlineAcknowledgementsPresent {
				return ErrOperatorConflict
			}
			if !receipt.ActorUserID.Valid || fromPGUUIDValue(receipt.ActorUserID) != actor || receipt.Operation != operation {
				return ErrOperatorConflict
			}
			if operation == "assign" {
				if err := authorizeAssignmentReceiptReplay(ctx, tx, &who, receipt.RequestFingerprint, fingerprint); err != nil {
					return err
				}
			} else if !hmac.Equal(receipt.RequestFingerprint, fingerprint[:]) {
				return ErrOperatorConflict
			}
			result = OperatorResult{Status: int(receipt.ResponseStatus), Body: append(json.RawMessage(nil), receipt.ResponseJson...)}
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return ErrOperatorUnavailable
		}
		now, err := storepkg.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrOperatorUnavailable
		}
		result, err = effect(ctx, tx, scope, actor, now)
		if err != nil {
			return err
		}
		var responseStatus int16
		switch result.Status {
		case 200:
			responseStatus = 200
		case 202:
			responseStatus = 202
		default:
			return ErrOperatorUnavailable
		}
		if len(result.Body) == 0 {
			return ErrOperatorUnavailable
		}
		if operation == "assign" {
			fingerprint, err = assignmentReceiptFingerprint(fingerprint, request.assignedClass)
			if err != nil {
				return err
			}
		}
		if err := queries.CreateMDMDeclarationOperatorReceipt(ctx, mdmdb.CreateMDMDeclarationOperatorReceiptParams{
			IdempotencyDigest: digest[:], ActorUserID: pgUUID(actor), Operation: operation, RequestFingerprint: fingerprint[:],
			ResponseStatus: responseStatus, ResponseJson: append([]byte(nil), result.Body...), CreatedAt: operatorPGTime(now),
		}); err != nil {
			return err
		}
		if targetPlan.deadlineAcknowledgementsPresent {
			// The outer audit appender and receipt INSERT can wait after the
			// engine's approval check. Authority locks prevent state changes,
			// not the passage of the expiry/freshness clock: re-read persisted
			// Owner/Admin authority at the final approval-bearing boundary.
			return deadlineError(updateenforcement.RequireAcknowledgingWriter(ctx, tx, who.asSession()))
		}
		return nil
	})
	if err != nil && (operation == "assign" || len(request.decisions) != 0) {
		return OperatorResult{}, classifyOperatorMutation(err)
	}
	return result, classifyOperatorMutation(err)
}

func authorizeAssignmentReceiptReplay(ctx context.Context, tx pgx.Tx, who *operatorActor, stored []byte, ordinary [sha256.Size]byte) error {
	// The fingerprints identify the recorded effect, not the current revision.
	// The ordinary format predates protected assignments and is unchanged.
	protected := protectedAssignmentFingerprint(ordinary)
	matchesOrdinary := hmac.Equal(stored, ordinary[:])
	matchesProtected := hmac.Equal(stored, protected[:])
	switch {
	case matchesOrdinary && !matchesProtected:
		return nil
	case matchesProtected && !matchesOrdinary:
		return requireProtectedAssignment(ctx, tx, who)
	default:
		return ErrOperatorConflict
	}
}

func requireProtectedAssignment(ctx context.Context, tx pgx.Tx, who *operatorActor) error {
	if who == nil {
		return ErrOperatorForbidden
	}
	if who.agent != nil {
		// A live grant proves its issuer is still an active Owner.
		return classifyOperatorAuthority(auth.RequireAgentGrant(ctx, tx, *who.agent, authz.OperationsCreate, true))
	}
	err := auth.RequireOwnerSession(ctx, tx, who.user.String(), who.session.String())
	if errors.Is(err, auth.ErrOwnerSessionUnavailable) || errors.Is(err, auth.ErrOwnerSessionForbidden) {
		return ErrOperatorForbidden
	}
	return err
}

// operatorActor is the principal of one operator mutation: a browser session,
// or an admitted agent grant issued by the same user.
type operatorActor struct {
	user, session uuid.UUID
	agent         *auth.Session
	// software marks a save that needs software.manage (declaration_software.go).
	software bool
}

// asSession is the principal as the request presented it.
func (who operatorActor) asSession() auth.Session {
	if who.agent != nil {
		return *who.agent
	}
	return auth.Session{UserID: who.user.String(), ID: who.session.String(), Scope: auth.GeneralSession}
}

func operatorActorOf(session auth.Session) (operatorActor, error) {
	if session.AgentGrant != nil {
		user, err := parseOperatorUUID(session.UserID)
		if err != nil || session.ID != "" || session.Scope != "" {
			return operatorActor{}, ErrOperatorForbidden
		}
		return operatorActor{user: user, agent: &session}, nil
	}
	user, sessionID, err := operatorSessionIDs(session)
	return operatorActor{user: user, session: sessionID}, err
}

// requireActor applies the routine browser session check, or rechecks the
// live grant and its issuing Owner with both locked through commit.
func (service *OperatorService) requireActor(ctx context.Context, tx pgx.Tx, who operatorActor) error {
	if who.agent != nil {
		// The grant names the route's capability; the issuer must hold both.
		var issuer []authz.Capability
		if who.software {
			issuer = append(issuer, authz.SoftwareManage)
		}
		if err := auth.RequireAgentGrant(ctx, tx, *who.agent, authz.OperationsCreate, true, issuer...); err != nil {
			return classifyOperatorAuthority(err)
		}
		return nil
	}
	capability := authz.OperationsCreate
	if who.software {
		capability = authz.SoftwareManage
	}
	return service.requireRoutine(ctx, tx, who.user, who.session, capability)
}

// requireRoutine is declaration authoring and assignment authority on the
// normal signed-in session (#1550).
func (service *OperatorService) requireRoutine(ctx context.Context, tx pgx.Tx, actor, sessionID uuid.UUID, capability authz.Capability) error {
	now, err := storepkg.DatabaseNow(ctx, tx)
	if err != nil {
		return ErrOperatorUnavailable
	}
	if err := auth.RequireRoutineSessionCapability(ctx, tx, actor, sessionID, now, capability); err != nil {
		return classifyOperatorAuthority(err)
	}
	return nil
}

// requireSyncAuthority checks the same capability for browsers and agents.
// Sync needs no browser step-up and never enables DDM.
func (service *OperatorService) requireSyncAuthority(ctx context.Context, tx pgx.Tx, actor, sessionID uuid.UUID) error {
	if sessionID == uuid.Nil {
		return classifyOperatorAuthority(auth.RequireAgentOperation(ctx, tx, actor, authz.MDMRemoteOperations, false))
	}
	now, err := storepkg.DatabaseNow(ctx, tx)
	if err != nil {
		return ErrOperatorUnavailable
	}
	if err := auth.RequireRoutineSessionCapability(ctx, tx, actor, sessionID, now, authz.MDMRemoteOperations); err != nil {
		return classifyOperatorAuthority(err)
	}
	return nil
}

func (service *OperatorService) requireFreshNative(ctx context.Context, tx pgx.Tx, actor, sessionID uuid.UUID) error {
	if sessionID == uuid.Nil {
		return classifyOperatorAuthority(auth.RequireAgentOperation(ctx, tx, actor, authz.OperationsCreate, false))
	}
	now, err := storepkg.DatabaseNow(ctx, tx)
	if err != nil {
		return ErrOperatorUnavailable
	}
	if err := auth.RequireFreshNativeOwnerSession(ctx, tx, actor, sessionID, now); err != nil {
		return classifyOperatorAuthority(err)
	}
	return nil
}

func lockOperatorTargets(ctx context.Context, queries *mdmdb.Queries, ids []uuid.UUID) (map[uuid.UUID]mdmschema.Target, error) {
	ordered := append([]uuid.UUID(nil), ids...)
	sort.Slice(ordered, func(left, right int) bool { return bytes.Compare(ordered[left][:], ordered[right][:]) < 0 })
	result := make(map[uuid.UUID]mdmschema.Target, len(ordered))
	for _, id := range ordered {
		_, err := queries.LockMDMEnrolmentTargetForUpdate(ctx, pgUUID(id))
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrOperatorConflict
		}
		if err != nil {
			return nil, ErrOperatorUnavailable
		}
		row, err := queries.GetMDMProfileDeliveryTarget(ctx, pgUUID(id))
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrOperatorConflict
		}
		if err != nil {
			return nil, ErrOperatorUnavailable
		}
		if row.OperatingSystem == "" || row.OsVersion == "" {
			return nil, ErrOperatorInvalidRequest
		}
		target, err := validationtarget.Read(ctx, queries, id)
		if err != nil {
			return nil, ErrOperatorUnavailable
		}
		result[id] = target
	}
	return result, nil
}

func lockOperatorManifests(ctx context.Context, queries *mdmdb.Queries, ids []uuid.UUID) error {
	ordered := append([]uuid.UUID(nil), ids...)
	sort.Slice(ordered, func(left, right int) bool { return bytes.Compare(ordered[left][:], ordered[right][:]) < 0 })
	for index, id := range ordered {
		if index > 0 && id == ordered[index-1] {
			continue
		}
		if err := queries.LockMDMEnrolmentDeclarationManifest(ctx, pgUUID(id)); err != nil {
			return ErrOperatorUnavailable
		}
	}
	return nil
}

func parseSaveRequest(request OperatorSaveRequest) (uuid.UUID, []uuid.UUID, error) {
	if !validDeclarationClass(request.DeclarationClass) || !validOperatorText(request.DeclarationType, 255) || !validOperatorIdentifier(request.Identifier) || len(request.Payload) == 0 || !validOperatorDeclarationPayload(request.DeclarationType, request.Payload) {
		return uuid.Nil, nil, ErrOperatorInvalidRequest
	}
	declarationID := uuid.Nil
	var err error
	if request.DeclarationID != "" {
		declarationID, err = parseOperatorUUID(request.DeclarationID)
		if err != nil {
			return uuid.Nil, nil, ErrOperatorInvalidRequest
		}
	}
	publicAsset := RequestsPublicDataAsset(request.DeclarationClass, request.DeclarationType, request.Payload)
	if request.DeclarationClass == "asset" && declarationID == uuid.Nil && request.Asset == nil && !InlineAssetType(request.DeclarationType) && !publicAsset {
		return uuid.Nil, nil, ErrOperatorInvalidRequest
	}
	if request.Asset != nil && (publicAsset || InlineAssetType(request.DeclarationType) || request.DeclarationClass != "asset" || !validOperatorAsset(request.DeclarationType, request.Asset)) {
		return uuid.Nil, nil, ErrOperatorInvalidRequest
	}
	ids := make([]uuid.UUID, 0, len(request.EnrolmentIDs))
	seen := make(map[uuid.UUID]struct{}, len(request.EnrolmentIDs))
	for _, value := range request.EnrolmentIDs {
		id, err := parseOperatorUUID(value)
		if err != nil {
			return uuid.Nil, nil, ErrOperatorInvalidRequest
		}
		if _, ok := seen[id]; ok {
			return uuid.Nil, nil, ErrOperatorInvalidRequest
		}
		seen[id] = struct{}{}
		ids = append(ids, id)
	}
	sort.Slice(ids, func(left, right int) bool { return bytes.Compare(ids[left][:], ids[right][:]) < 0 })
	return declarationID, ids, nil
}

func validOperatorAsset(declarationType string, asset *OperatorAssetInput) bool {
	return asset != nil && validAssetInput(declarationType, asset.ContentType, asset.Content)
}

func validOperatorDeclarationPayload(declarationType string, payload []byte) bool {
	value, err := decodeDeclarationPayload(payload)
	return err == nil && !nonPublicBetaProgramme(declarationType, value)
}

func validOperatorText(value string, maximum int) bool {
	return utf8.ValidString(value) && len(value) > 0 && len(value) <= maximum
}

func validOperatorIdentifier(value string) bool {
	if !validOperatorText(value, 255) || strings.ContainsRune(value, '/') {
		return false
	}
	for _, character := range value {
		if character <= 0x1f || character == 0x7f {
			return false
		}
	}
	return true
}

func parseOperatorUUID(value string) (uuid.UUID, error) {
	parsed, err := canonicalid.Read(value)
	if err != nil {
		return uuid.Nil, ErrOperatorInvalidRequest
	}
	return parsed, nil
}

func operatorSessionIDs(session auth.Session) (uuid.UUID, uuid.UUID, error) {
	if session.Scope != authz.GeneralSession {
		return uuid.Nil, uuid.Nil, ErrOperatorForbidden
	}
	user, err := parseOperatorUUID(session.UserID)
	if err != nil {
		return uuid.Nil, uuid.Nil, ErrOperatorForbidden
	}
	sessionID, err := parseOperatorUUID(session.ID)
	if err != nil {
		return uuid.Nil, uuid.Nil, ErrOperatorForbidden
	}
	return user, sessionID, nil
}

func validOperatorKey(value string) bool {
	if !adminapi.MDMIdempotencyKeyLengthOK(len(value)) {
		return false
	}
	for _, character := range []byte(value) {
		if character < '!' || character > '~' {
			return false
		}
	}
	return true
}

func operatorDigest(domain string, value []byte) [sha256.Size]byte {
	hash := sha256.New()
	_, _ = hash.Write([]byte(domain))
	_, _ = hash.Write([]byte{0})
	_, _ = hash.Write(value)
	var digest [sha256.Size]byte
	copy(digest[:], hash.Sum(nil))
	return digest
}

func operatorIdempotencyDigest(actor uuid.UUID, key string) [sha256.Size]byte {
	value := append(append([]byte(actor.String()), 0), []byte(key)...)
	return operatorDigest("brewmdm.ddm.operator-idempotency/v1", value)
}

// operatorSaveFingerprint binds an idempotency receipt to the exact request.
// Every input is stored beside the receipt except the idempotency key, so the
// data of a credential asset is bound by an HMAC keyed with that
// key: a plain digest would let a reader of the receipts test password guesses
// offline, while the same key and bytes still replay and other bytes conflict.
//
// Decision (#1511): the client idempotency key is not a secret and receipt
// keying is unchanged. The key is a replay identifier the caller chooses, and
// only its digest is stored. The HMAC therefore resists offline guessing only
// as well as the key does: a caller that sends a predictable key lets a reader
// of the receipts find the key and then test guesses. That is accepted, because
// the receipts are readable only with database access and the console sends a
// random key. The retained receipt verifier is separate from file custody.
func operatorSaveFingerprint(request OperatorSaveRequest, ids []uuid.UUID, key string) ([sha256.Size]byte, error) {
	values := make([]string, len(ids))
	for index, id := range ids {
		values[index] = id.String()
	}
	value, err := json.Marshal(struct {
		Operation                string                              `json:"operation"`
		DeclarationID            string                              `json:"declarationId"`
		Class                    string                              `json:"class"`
		Type                     string                              `json:"type"`
		Identifier               string                              `json:"identifier"`
		Payload                  string                              `json:"payload"`
		EnrolmentIDs             []string                            `json:"enrolmentIds"`
		AssetType                string                              `json:"assetContentType"`
		AssetSHA256              string                              `json:"assetSHA256"`
		DeadlineAcknowledgements []updateenforcement.Acknowledgement `json:"deadlineAcknowledgements,omitempty"`
		DisplayName              string                              `json:"displayName,omitempty"`
	}{"save", request.DeclarationID, request.DeclarationClass, request.DeclarationType, request.Identifier, base64.StdEncoding.EncodeToString(request.Payload), values, operatorAssetContentType(request.Asset), operatorAssetDigest(request.DeclarationType, request.Asset, key), request.DeadlineAcknowledgements, request.DisplayName})
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	return operatorDigest("brewmdm.ddm.operator-request/v1", value), nil
}

func operatorAssetContentType(asset *OperatorAssetInput) string {
	if asset == nil {
		return ""
	}
	return asset.ContentType
}

func operatorAssetDigest(declarationType string, asset *OperatorAssetInput, key string) string {
	if asset == nil {
		return ""
	}
	if assetstorage.IsCredential(declarationType) {
		return keyedOperatorAssetDigest(asset.Content, key)
	}
	digest := sha256.Sum256(asset.Content)
	return base64.RawStdEncoding.EncodeToString(digest[:])
}

func keyedOperatorAssetDigest(content []byte, key string) string {
	mac := hmac.New(sha256.New, append([]byte("brewmdm.ddm.operator-secret-asset/v1\x00"), key...))
	_, _ = mac.Write(content)
	return base64.RawStdEncoding.EncodeToString(mac.Sum(nil))
}

func assignmentFingerprint(operation, declarationID, enrolmentID string) ([sha256.Size]byte, error) {
	value, err := json.Marshal(struct {
		Operation     string `json:"operation"`
		DeclarationID string `json:"declarationId"`
		EnrolmentID   string `json:"enrolmentId"`
	}{operation, declarationID, enrolmentID})
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	return operatorDigest("brewmdm.ddm.operator-request/v1", value), nil
}

func enableFingerprint(enrolmentID string) ([sha256.Size]byte, error) {
	value, err := json.Marshal(struct {
		Operation               string `json:"operation"`
		EnrolmentID             string `json:"enrolmentId"`
		AcknowledgeIrreversible bool   `json:"acknowledgeIrreversible"`
	}{"enable", enrolmentID, true})
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	return operatorDigest("brewmdm.ddm.operator-request/v1", value), nil
}

func syncFingerprint(enrolmentID string) ([sha256.Size]byte, error) {
	value, err := json.Marshal(struct {
		Operation   string `json:"operation"`
		EnrolmentID string `json:"enrolmentId"`
	}{Operation: "sync", EnrolmentID: enrolmentID})
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	return operatorDigest("brewmdm.ddm.operator-request/v1", value), nil
}

func appendUUIDOnceValue(values []uuid.UUID, candidate uuid.UUID) []uuid.UUID {
	for _, value := range values {
		if value == candidate {
			return values
		}
	}
	return append(values, candidate)
}

func fromPGUUIDValue(value pgtype.UUID) uuid.UUID {
	if !value.Valid {
		return uuid.Nil
	}
	return uuid.UUID(value.Bytes)
}

func operatorPGTime(value time.Time) pgtype.Timestamptz {
	return pgtype.Timestamptz{Time: value.UTC(), Valid: true}
}

func classifyOperatorAuthority(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, ErrOperatorForbidden) || errors.Is(err, auth.ErrSessionUnavailable) {
		return ErrOperatorForbidden
	}
	if errors.Is(err, ErrOperatorUnavailable) {
		return ErrOperatorUnavailable
	}
	return ErrOperatorUnavailable
}

// SupervisionRefusalCause is an allowlisted public reason, never validation
// text. Classification retains only these typed schema refusals.
func SupervisionRefusalCause(err error) string {
	if errors.Is(err, ErrOperatorInvalidRequest) {
		if errors.Is(err, mdmschema.ErrKnownSupervisionRequired) {
			return "requires-known-supervision"
		}
		if errors.Is(err, mdmschema.ErrSupervisionRequired) {
			return "requires-supervision"
		}
	}
	return ""
}

// DisplayNameRepairCause is the allowlisted public cause of a refusal caused
// by a stored display name that must be renamed or cleared first.
func DisplayNameRepairCause(err error) string {
	if errors.Is(err, ErrDisplayNameNeedsRepair) {
		return "display-name-needs-repair"
	}
	return ""
}

// displayNameInvisibleConstraint is matched by name, never by message text.
const displayNameInvisibleConstraint = "mdm_declarations_display_name_invisible_check"

func classifyOperatorMutation(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, ErrOperatorInvalidRequest) || errors.Is(err, ErrOperatorForbidden) || errors.Is(err, ErrOperatorConflict) || errors.Is(err, ErrOperatorUnavailable) {
		return err
	}
	if errors.Is(err, ErrCohortOwnedAssignment) {
		return errors.Join(ErrOperatorConflict, ErrCohortOwnedAssignment)
	}
	if errors.Is(err, ErrStandingOwnedAssignment) {
		return errors.Join(ErrOperatorConflict, ErrStandingOwnedAssignment)
	}
	if errors.Is(err, errDeclarationValidation) || errors.Is(err, ErrStatusSubscriptionDeclarationReserved) || errors.Is(err, ErrServerCapabilitiesReserved) {
		if errors.Is(err, mdmschema.ErrKnownSupervisionRequired) {
			return errors.Join(ErrOperatorInvalidRequest, mdmschema.ErrKnownSupervisionRequired)
		}
		if errors.Is(err, mdmschema.ErrSupervisionRequired) {
			return errors.Join(ErrOperatorInvalidRequest, mdmschema.ErrSupervisionRequired)
		}
		var header *ProtectedHeaderError
		if errors.As(err, &header) {
			return errors.Join(ErrOperatorInvalidRequest, header)
		}
		// The typed payload refusal carries fixed reasons and key names only, so
		// it survives classification; every other validation text is dropped.
		var stored *storedPayloadError
		if errors.As(err, &stored) {
			var refused *mdmschema.PayloadError
			errors.As(stored.err, &refused)
			return errors.Join(ErrOperatorInvalidRequest, &storedPayloadError{identifier: stored.identifier, err: refused})
		}
		var refused *mdmschema.PayloadError
		if errors.As(err, &refused) {
			return errors.Join(ErrOperatorInvalidRequest, refused)
		}
		return ErrOperatorInvalidRequest
	}
	if errors.Is(err, pgx.ErrNoRows) || errors.Is(err, mdmboundary.ErrTargetMutationSetChanged) {
		return ErrOperatorConflict
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23514" && pgErr.ConstraintName == displayNameInvisibleConstraint {
		return errors.Join(ErrOperatorConflict, ErrDisplayNameNeedsRepair)
	}
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		switch pgErr.ConstraintName {
		case "mdm_declarations_identifier_key", "mdm_declaration_revisions_declaration_id_payload_digest_key":
			return ErrOperatorConflict
		}
	}
	return ErrOperatorUnavailable
}
