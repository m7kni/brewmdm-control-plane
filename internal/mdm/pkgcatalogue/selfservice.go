package pkgcatalogue

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	catalogueprotocol "github.com/m7kni/brewmdm-protocol/go/catalogue"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/device"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appinstall"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appsbooks"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/observation"
	"github.com/m7kni/brewmdm-control-plane/internal/notification"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	"github.com/m7kni/brewmdm-control-plane/internal/quota"
	"github.com/m7kni/brewmdm-control-plane/internal/secrettarget"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
)

// Self-service for managed signed packages (#1573). An Owner offers an approved
// revision of a catalogue item to a device group, with or without approval. A
// Mac in that group whose MDM enrolment can take a catalogue delivery lists the
// offer; the companion only submits a request through the daemon, and the
// server decides it. A request has at most one fulfilment, one delivery through
// the enterprise application producer, queued when the request is made (no
// approval needed) or when an Owner approves it. Whether it arrived is read
// from the delivery, except a confirmation, which is recorded with the
// inventory answer that showed it (observation.ConfirmSelfServiceTx).
//
// Delivery ownership: while a standing assignment of the item covers the Mac,
// the assignment is its one delivery owner and self-service queues nothing. A
// request also never replaces what the Mac has unless a fresh inventory answer
// shows the target version, an older one or none (see deliverable). Without one
// the Mac is asked and the request waits: asking again once it has answered, or
// an Owner's next approval, decides the delivery.
//
// Privacy: a request belongs to the local user who made it. Another local user
// of the Mac is refused while it is open and never reads it.
//
// Lock order: target scope, item, offer, request.

// Self-service values.
const (
	SelfServiceSourceSignedPackage = "signed-package"

	ApprovalRequired    = "required"
	ApprovalNotRequired = "not-required"

	RequestAwaitingApproval     = "awaiting-approval"     // an Owner has not decided the request yet; Reason says when the Mac has no fresh inventory answer
	RequestAwaitingInventory    = "awaiting-inventory"    // no approval is needed and nothing is queued: the Mac had no fresh inventory answer; see Reason
	RequestQueued               = "queued"                // the pre-install script has not passed yet, or the delivery is queued or sent and the Mac has not acknowledged it
	RequestAwaitingConfirmation = "awaiting-confirmation" // the Mac accepted the install; no inventory answer has shown the version yet, or the post-install script has not passed yet
	RequestConfirmed            = "confirmed"             // an inventory answer after the acknowledgement reported the expected item and version
	RequestFailed               = "failed"                // see Reason
	RequestRejected             = "rejected"              // an Owner refused the request; Reason is the Owner's text

	FailureInstallRefused = "install-refused" // the Mac refused the install command
	FailureDeliveryLost   = "delivery-lost"   // the command was parked or cleared before an answer
	FailureNotVerified    = "not-verified"    // verification ended without the expected version in the item's own field
	FailureReenrolled     = "re-enrolled"     // the Mac authenticated again, so no current evidence can confirm this delivery
	FailureOfferWithdrawn = "offer-withdrawn" // the offer was withdrawn before a delivery was queued

	// Scripts around the package (#2944). These are read from the ask, never settled
	// as a delivery failure: the first two queued no delivery, the last installed one.
	FailurePreinstall  = "preinstall-script-failed"  // the pre-install script did not pass, so nothing was sent
	FailureNotSent     = "not-sent"                  // the Mac, the item or its scripts changed, the Mac never ran the script, or the approving agent credential ended, so nothing was sent
	FailurePostinstall = "postinstall-script-failed" // the version is installed, but its post-install script did not pass

	ReasonAwaitingInventory = "awaiting-inventory" // no fresh inventory answer decides a delivery to the Mac (see inventoryFresh)
	ReasonAskAgain          = "ask-again"          // the Mac has answered since; the same local user's next submission decides the delivery
	ReasonAwaitingScript    = "awaiting-script"    // queued, and the package is not sent until the pre-install script has passed

	RequestStateFilterAwaitingApproval = "awaiting-approval"
	RequestStateFilterOther            = "other"
)

// ErrDeviceRetry means the device session or its correlation changed while the
// request was being decided; the daemon may retry the same submission.
var ErrDeviceRetry = errors.New("self-service device authority changed; retry")

// OfferInput is an Owner's offer of an item to one device group. RevisionID is
// required for a fixed offer and refused for one that follows approved releases.
type OfferInput struct {
	GroupID               string `json:"groupId"`
	VersionPolicy         string `json:"versionPolicy"`
	RevisionID            string `json:"revisionId,omitempty"`
	Approval              string `json:"approval"`
	SystemViewEnrolmentID string `json:"systemViewEnrolmentId,omitempty"`
	RefreshSystemView     bool   `json:"refreshSystemView,omitempty"`
}

// Offer is one recorded self-service offer.
type Offer struct {
	ID                string     `json:"id"`
	Source            string     `json:"source"`
	ItemID            string     `json:"itemId"`
	GroupID           string     `json:"groupId"`
	VersionPolicy     string     `json:"versionPolicy"`
	RevisionID        *string    `json:"revisionId"`
	Approval          string     `json:"approval"`
	CreatedAt         time.Time  `json:"createdAt"`
	CreatedByUserID   string     `json:"createdByUserId"`
	WithdrawnAt       *time.Time `json:"withdrawnAt"`
	WithdrawnByUserID *string    `json:"withdrawnByUserId"`
	// Only the list read projects evidence for the recorded native route.
	SystemView *SystemViewOfferEvidence `json:"systemView,omitempty"`
}

// Management app states (#1720). Apple shows an optional package only inside
// a management app built with its Managed App Distribution framework. The
// Owner names that app in Settings (runtimesettings.ManagementAppBundleID),
// and the readiness check looks for it in the Mac's current managed app
// report (app.managed.list). The iPhone and iPad read uses the same states
// (appsbooks.ManagementApp*), so there is one vocabulary.
const (
	// SystemViewManagementAppNotConfigured: Settings names no management app.
	SystemViewManagementAppNotConfigured = appsbooks.ManagementAppNotConfigured
	// SystemViewManagementAppNotReported: the Mac's current managed app report
	// does not show the named app installed and managed.
	SystemViewManagementAppNotReported = appsbooks.ManagementAppNotReported
	// SystemViewManagementAppInstalled: the Mac's current managed app report
	// shows the named app in the managed state.
	SystemViewManagementAppInstalled = appsbooks.ManagementAppInstalled
)

// SystemViewReadiness is a target preflight, not an install or offer verdict.
type SystemViewReadiness struct {
	TargetEligibility string `json:"targetEligibility"`
	ManagementApp     string `json:"managementApp"`
}

// Offers lists an item's offers, live first and newest first.
type Offers struct {
	Items               []Offer              `json:"items"`
	Truncated           bool                 `json:"truncated"`
	SystemViewReadiness *SystemViewReadiness `json:"systemViewReadiness,omitempty"`
}

// SelfServiceRequest is one request with its state decided at read time.
// StateAt is when the state began: the request, the decision, the queueing,
// the acknowledgement, the confirming answer, or the failure.
type SelfServiceRequest struct {
	ID                string    `json:"id"`
	Source            string    `json:"source"`
	ItemID            string    `json:"itemId"`
	ItemDisplayName   string    `json:"itemDisplayName"`
	OfferID           string    `json:"offerId"`
	RevisionID        string    `json:"revisionId"`
	TargetVersion     string    `json:"targetVersion"`
	DeviceID          string    `json:"deviceId"`
	DeviceDisplayName *string   `json:"deviceDisplayName"`
	EnrolmentID       string    `json:"enrolmentId"`
	LocalUID          uint64    `json:"localUid"`
	Approval          string    `json:"approval"`
	RequestedAt       time.Time `json:"requestedAt"`
	State             string    `json:"state"`
	StateAt           time.Time `json:"stateAt"`
	Reason            *string   `json:"reason"`
	DecidedByUserID   *string   `json:"decidedByUserId"`
	DeliveryID        *string   `json:"deliveryId"`
	// Only populated for a pending request in the browser list read.
	CorrelationAuthor *secrettarget.CorrelationAuthor `json:"correlationAuthor,omitempty"`
}

// SelfServiceRequests is one page of requests. NextCursor continues the list.
type SelfServiceRequests struct {
	Items      []SelfServiceRequest `json:"items"`
	NextCursor *string              `json:"nextCursor"`
}

// SelfServiceAdmission bounds one local user's recorded submissions on one Mac.
// It is the quota the Homebrew catalogue requests use.
type SelfServiceAdmission interface {
	AdmitCatalogueRequest(context.Context, pgx.Tx, string, uint64) error
}

// ErrSelfServiceQuota means the local user's budget or the Mac's is spent.
var ErrSelfServiceQuota = errors.New("self-service request quota is exhausted")

// EnableSelfService lets a Mac submit requests. Without an admission quota every
// submission is refused.
func (s *Service) EnableSelfService(admission SelfServiceAdmission) error {
	if s == nil || admission == nil {
		return ErrInvalid
	}
	s.selfService = admission
	return nil
}

// DeviceLocalUser is the local macOS user the daemon asserts from the
// companion's audit token. It carries no platform-user authority.
type DeviceLocalUser struct {
	UID            uint64
	AuditSessionID int64
}

// DeviceCatalogueQuery names the local user and the optional continuation of
// their literal title search. Only an absent cursor starts a new browse.
type DeviceCatalogueQuery struct {
	// SchemaVersion is the managed catalogue version the page answers, 1 to 4.
	// Versions 3 and 4 list licensed App Store items. Only version 4 says what
	// the Mac has installed.
	// A cursor continues only a query of the same version.
	SchemaVersion uint64
	LocalUser     DeviceLocalUser
	Search        string
	// Category narrows a version 2 or later browse to items the operator filed under
	// exactly that category, compared by code point with no case folding.
	// Empty means every category.
	Category string
	Cursor   *string
}

// DeviceOfferedItem is one item offered to the asking Mac, with that local
// user's latest request for it. The agent route projects this into its own wire type.
type DeviceOfferedItem struct {
	Source           string
	ItemID           string
	DisplayName      string
	OfferID          string
	RevisionID       string
	TargetVersion    string
	Approval         string
	RequestAvailable bool
	Request          *SelfServiceRequest
	// InstallState (observation.State*) and InstalledVersion are set only for a
	// version 4 page. The version is empty when it is not known.
	InstallState     string
	InstalledVersion string
	// Presentation is the operator's optional display data for the item. The
	// agent route decides which of these the companion wire can carry.
	Description string
	Category    string
	IconPNG     []byte
}

// DeviceSelfService is a page of what the asking Mac may request.
type DeviceSelfService struct {
	Items []DeviceOfferedItem
	// StoreItems is set only from version 3. The page bound and the cursor
	// cover both lists, merged in item order.
	StoreItems []appsbooks.StoreOffer
	NextCursor *string
}

// DeviceRequestInput names the displayed item, offer and revision. The digests
// come from the daemon's idempotency key and request body; the raw key is never kept.
type DeviceRequestInput struct {
	ItemID             uuid.UUID
	OfferID            uuid.UUID
	RevisionID         uuid.UUID
	LocalUser          DeviceLocalUser
	IdempotencyDigest  []byte
	RequestFingerprint []byte
}

const offerColumns = `o.id, o.source, o.item_id, o.group_id, o.version_policy, o.revision_id, o.approval, o.created_at, o.created_by_user_id, o.withdrawn_at, o.withdrawn_by_user_id`

func scanOffer(row pgx.Row, extra ...any) (Offer, error) {
	var out Offer
	var id, item, group, by uuid.UUID
	var revision, withdrawnBy pgtype.UUID
	var withdrawn pgtype.Timestamptz
	if err := row.Scan(append([]any{&id, &out.Source, &item, &group, &out.VersionPolicy, &revision, &out.Approval, &out.CreatedAt, &by, &withdrawn, &withdrawnBy}, extra...)...); err != nil {
		return Offer{}, err
	}
	out.ID, out.ItemID, out.GroupID, out.CreatedByUserID = id.String(), item.String(), group.String(), by.String()
	out.CreatedAt = out.CreatedAt.UTC()
	if revision.Valid {
		value := uuid.UUID(revision.Bytes).String()
		out.RevisionID = &value
	}
	if withdrawn.Valid {
		at := withdrawn.Time.UTC()
		out.WithdrawnAt = &at
	}
	if withdrawnBy.Valid {
		value := uuid.UUID(withdrawnBy.Bytes).String()
		out.WithdrawnByUserID = &value
	}
	return out, nil
}

func parseOfferInput(input OfferInput) (group, revision uuid.UUID, err error) {
	group, err = canonicalid.Read(input.GroupID)
	if err != nil || (input.Approval != ApprovalRequired && input.Approval != ApprovalNotRequired) {
		return uuid.Nil, uuid.Nil, ErrInvalid
	}
	if input.Approval == ApprovalNotRequired && input.VersionPolicy != PolicyFixed {
		return uuid.Nil, uuid.Nil, ErrInvalid
	}
	_, revision, err = parseAssignmentInput(AssignmentInput{TargetKind: "group", TargetID: input.GroupID, VersionPolicy: input.VersionPolicy, RevisionID: input.RevisionID})
	return group, revision, err
}

// SetSelfServiceOffer records an offer. The same live offer for the same group
// replays with created false; a different live offer for the group is
// ErrConflict (withdraw it first). A fixed offer must name an approved
// revision. An offer that needs no approval is the only authority for what Macs
// then install, so it must be fixed, and its row names what made it: a browser
// session, or the use of an agent credential, which has its Owner's authority.
// Its group's members and rule then follow ordinary group management. It is the
// deployment's standing choice, as an assignment is, so it stays live when its
// creator loses the role or the account, until it is withdrawn.
// Nothing is queued: a Mac's request is what queues a delivery.
func (s *Service) SetSelfServiceOffer(ctx context.Context, session auth.Session, itemID uuid.UUID, input OfferInput) (Offer, bool, error) {
	who, err := browserActor(session)
	if err != nil {
		return Offer{}, false, err
	}
	group, revision, err := parseOfferInput(input)
	if err != nil || itemID == uuid.Nil {
		return Offer{}, false, ErrInvalid
	}
	var nativeEnrolment uuid.UUID
	if input.RefreshSystemView && input.SystemViewEnrolmentID == "" {
		return Offer{}, false, ErrInvalid
	}
	if input.SystemViewEnrolmentID != "" {
		nativeEnrolment, err = canonicalid.Read(input.SystemViewEnrolmentID)
		if err != nil || input.Approval != ApprovalNotRequired || input.VersionPolicy != PolicyFixed {
			return Offer{}, false, ErrInvalid
		}
	}
	limits, err := LimitsV1()
	if err != nil {
		return Offer{}, false, err
	}
	var out Offer
	created := false
	err = storepkg.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		var scope *mdmboundary.TargetMutationScope
		if nativeEnrolment != uuid.Nil {
			var err error
			scope, err = mdmboundary.LockTargetMutationScope(ctx, tx, mdmboundary.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{nativeEnrolment}})
			if errors.Is(err, pgx.ErrNoRows) || errors.Is(err, mdmboundary.ErrEnrolmentRetired) {
				return ErrNotFound
			}
			if err != nil {
				return err
			}
		}
		if input.Approval == ApprovalNotRequired {
			// As with group exits, take any enrolment locks before the lease.
			// Keep admission and group publication serialised through commit.
			if err := secrettarget.LockGroupWriter(ctx, tx); err != nil {
				return err
			}
		}
		now, err := who.requireFresh(ctx, tx)
		if err != nil {
			return err
		}
		target, err := loadLiveTarget(ctx, tx, itemID, true)
		if err != nil {
			return err
		}
		// A System View offer belongs to the declaration route; a companion offer
		// is delivered by the install command (#1710).
		owner := RouteCommand
		if nativeEnrolment != uuid.Nil {
			owner = RouteDeclaration
		}
		if target.route != owner {
			return ErrDeliveryRoute
		}
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM device_groups WHERE id = $1)`, group).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			return ErrNotFound
		}
		if input.Approval == ApprovalNotRequired {
			eligible, err := secrettarget.GroupEligible(ctx, tx, group)
			if err != nil {
				return err
			}
			if !eligible {
				return ErrConflict
			}
		}
		var revisionRef *uuid.UUID
		if input.VersionPolicy == PolicyFixed {
			var approved bool
			err := tx.QueryRow(ctx, `SELECT approved_at IS NOT NULL AND retired_at IS NULL FROM mdm_package_catalogue_revisions WHERE item_id = $1 AND id = $2`, itemID, revision).Scan(&approved)
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			if err != nil {
				return err
			}
			if !approved {
				return ErrConflict
			}
			revisionRef = &revision
		}
		existing, err := scanOffer(tx.QueryRow(ctx, `SELECT `+offerColumns+` FROM mdm_self_service_offers o WHERE o.item_id = $1 AND o.group_id = $2 AND o.withdrawn_at IS NULL`, itemID, group))
		if err == nil {
			same := existing.VersionPolicy == input.VersionPolicy && existing.Approval == input.Approval && (existing.RevisionID == nil) == (revisionRef == nil) &&
				(existing.RevisionID == nil || *existing.RevisionID == revision.String())
			if !same {
				return ErrConflict
			}
			existingTarget, err := optionalOfferTarget(ctx, tx, uuid.MustParse(existing.ID))
			if err != nil {
				return err
			}
			if existingTarget != nativeEnrolment {
				return ErrConflict
			}
			if input.RefreshSystemView {
				id := uuid.MustParse(existing.ID)
				if err := s.refreshOptionalPackage(ctx, tx, scope, nativeEnrolment, id); err != nil {
					return err
				}
				if err := s.appendSelfService(ctx, tx, audit.MDMSelfService{Event: audit.MDMSelfServiceOfferSet, Actor: who.user,
					Session: who.session, AgentCredential: who.token, Subject: itemID, Offer: id, Group: group, VersionPolicy: input.VersionPolicy, Approval: input.Approval, Revision: revision, At: now}); err != nil {
					return err
				}
				if err := auth.RecordAgentResource(ctx, tx, id.String()); err != nil {
					return err
				}
			}
			out = existing
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if input.RefreshSystemView {
			return ErrNotFound
		}
		var live int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM mdm_self_service_offers WHERE item_id = $1 AND withdrawn_at IS NULL`, itemID).Scan(&live); err != nil {
			return err
		}
		if live >= limits.LiveAssignmentsPerItem {
			return ErrAssignmentLimit
		}
		id := uuid.New()
		if _, err := tx.Exec(ctx, `INSERT INTO mdm_self_service_offers(id, source, item_id, group_id, version_policy, revision_id, approval, created_by_user_id, created_by_session_id, created_by_agent_use_id, created_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`, id, SelfServiceSourceSignedPackage, itemID, group, input.VersionPolicy, revisionRef, input.Approval, who.user, who.sessionRef(), agentUseOf(session), now); err != nil {
			return mapUnique(err)
		}
		if nativeEnrolment != uuid.Nil {
			if err := s.publishOptionalPackage(ctx, tx, scope, nativeEnrolment, itemID, revision, id); err != nil {
				return err
			}
		}
		fact := audit.MDMSelfService{Event: audit.MDMSelfServiceOfferSet, Actor: who.user, Session: who.session, AgentCredential: who.token, Subject: itemID,
			Offer: id, Group: group, VersionPolicy: input.VersionPolicy, Approval: input.Approval, At: now}
		if revisionRef != nil {
			fact.Revision = revision
		}
		if err := s.appendSelfService(ctx, tx, fact); err != nil {
			return err
		}
		if err := auth.RecordAgentResource(ctx, tx, id.String()); err != nil {
			return err
		}
		created = true
		out, err = scanOffer(tx.QueryRow(ctx, `SELECT `+offerColumns+` FROM mdm_self_service_offers o WHERE o.id = $1`, id))
		return err
	})
	if err != nil {
		return Offer{}, false, err
	}
	return out, created, nil
}

// WithdrawSelfServiceOffer records the one withdrawal of a live offer; a
// withdrawn offer is returned unchanged. A Mac stops listing the item, and an
// undecided request under the offer can no longer be approved. A delivery
// already queued is neither recalled nor uninstalled.
func (s *Service) WithdrawSelfServiceOffer(ctx context.Context, session auth.Session, itemID, offerID uuid.UUID) (Offer, error) {
	who, err := browserActor(session)
	if err != nil {
		return Offer{}, err
	}
	if itemID == uuid.Nil || offerID == uuid.Nil {
		return Offer{}, ErrInvalid
	}
	var out Offer
	err = storepkg.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		target, err := optionalOfferTarget(ctx, tx, offerID)
		if err != nil {
			return err
		}
		var scope *mdmboundary.TargetMutationScope
		if target != uuid.Nil {
			scope, err = mdmboundary.LockTargetMutationScope(ctx, tx, mdmboundary.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{target}})
			if err != nil && !errors.Is(err, mdmboundary.ErrEnrolmentRetired) {
				return err
			}
		}
		now, err := who.requireFresh(ctx, tx)
		if err != nil {
			return err
		}
		if _, err := loadTarget(ctx, tx, itemID, true); err != nil {
			return err
		}
		out, err = scanOffer(tx.QueryRow(ctx, `SELECT `+offerColumns+` FROM mdm_self_service_offers o WHERE o.item_id = $1 AND o.id = $2 FOR UPDATE`, itemID, offerID))
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil || out.WithdrawnAt != nil {
			return err
		}
		if scope != nil {
			engine := declarative.NewPostgresEngine(s.pool, false).WithStatusSubscriptionsEnabled(true)
			if err := engine.WithdrawOptionalPackageTx(ctx, tx, scope, target, offerID); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `UPDATE mdm_self_service_offers SET withdrawn_by_user_id = $2, withdrawn_at = $3 WHERE id = $1`, offerID, who.user, now); err != nil {
			return err
		}
		if err := auth.RecordAgentResource(ctx, tx, offerID.String()); err != nil {
			return err
		}
		if err := s.appendSelfService(ctx, tx, audit.MDMSelfService{Event: audit.MDMSelfServiceOfferWithdrawn, Actor: who.user, Session: who.session, AgentCredential: who.token,
			Subject: itemID, Offer: offerID, At: now}); err != nil {
			return err
		}
		out, err = scanOffer(tx.QueryRow(ctx, `SELECT `+offerColumns+` FROM mdm_self_service_offers o WHERE o.id = $1`, offerID))
		return err
	})
	if err != nil {
		return Offer{}, err
	}
	return out, nil
}

// ReadSelfServiceOffers lists an item's offers, live first and newest first,
// at most the published pageItems. A non-nil enrolment ID adds a target preflight
// in the same read-only snapshot; it does not assess or publish an offer.
func (s *Service) ReadSelfServiceOffers(ctx context.Context, session auth.Session, itemID, systemViewEnrolment uuid.UUID) (Offers, error) {
	who, err := browserActor(session)
	if err != nil {
		return Offers{}, err
	}
	if itemID == uuid.Nil {
		return Offers{}, ErrInvalid
	}
	pageItems, err := pageBound()
	if err != nil {
		return Offers{}, err
	}
	out := Offers{Items: []Offer{}}
	err = storepkg.WithTx(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if _, err := who.requireRead(ctx, tx); err != nil {
			return err
		}
		item, err := loadCatalogueItem(ctx, tx, itemID, false)
		if err != nil {
			return err
		}
		if systemViewEnrolment != uuid.Nil {
			prerequisites, err := readOptionalPackageTarget(ctx, tx, systemViewEnrolment)
			if err != nil {
				return err
			}
			managementApp, err := readManagementApp(ctx, tx, systemViewEnrolment)
			if err != nil {
				return err
			}
			out.SystemViewReadiness = &SystemViewReadiness{
				TargetEligibility: prerequisites.targetEligibility(),
				ManagementApp:     managementApp,
			}
		}
		rows, err := tx.Query(ctx, `SELECT `+offerColumns+`, EXISTS (
 SELECT 1 FROM mdm_declarations d WHERE d.identifier=$3 || o.id::text)
 FROM mdm_self_service_offers o WHERE o.item_id = $1
 ORDER BY o.withdrawn_at IS NOT NULL, o.created_at DESC, o.id LIMIT $2`, itemID, pageItems+1, declarative.OptionalPackagePrefix)
		if err != nil {
			return err
		}
		type offerRow struct {
			offer  Offer
			native bool
		}
		items, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (offerRow, error) {
			var native bool
			offer, err := scanOffer(row, &native)
			return offerRow{offer: offer, native: native}, err
		})
		if err != nil {
			return err
		}
		if len(items) > pageItems {
			items, out.Truncated = items[:pageItems], true
		}
		for _, row := range items {
			if row.native {
				row.offer.SystemView, err = s.readSystemViewOfferEvidence(ctx, tx, item, row.offer)
				if err != nil {
					return err
				}
			}
			out.Items = append(out.Items, row.offer)
		}
		return nil
	})
	if err != nil {
		return Offers{}, err
	}
	return out, nil
}

// readManagementApp reports whether the Mac's current managed app report shows
// the management app named in Settings in the managed state. A report from an
// earlier authentication generation, or none, is not reported. It reads in the
// caller's snapshot and changes nothing.
func readManagementApp(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID) (string, error) {
	return appsbooks.ReadManagementApp(ctx, tx, enrolment)
}

// deviceEnrolment is the Mac's one device-channel MDM enrolment, through its one
// verified agent correlation (the rule the group coverage of assignments uses).
// uuid.Nil means none. The correlation author does not affect eligibility.
func deviceEnrolment(ctx context.Context, q interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}, deviceID uuid.UUID) (uuid.UUID, error) {
	var enrolment uuid.UUID
	err := q.QueryRow(ctx, `SELECT enrolment.id FROM mdm_agent_device_correlations correlation
 JOIN managed_endpoints endpoint ON endpoint.id = correlation.agent_device_id AND endpoint.status = 'active'
 JOIN mdm_enrolments enrolment ON enrolment.device_channel_id = correlation.device_channel_id
  AND enrolment.user_channel_id IS NULL AND enrolment.enabled AND NOT enrolment.checked_out
 WHERE correlation.agent_device_id = $1 AND correlation.status = 'verified'
  AND (SELECT count(*) FROM mdm_agent_device_correlations other WHERE other.agent_device_id = $1 AND other.status IN ('verified', 'high')) = 1
 ORDER BY enrolment.id LIMIT 2`, deviceID).Scan(&enrolment)
	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, nil
	}
	return enrolment, err
}

type deviceOffer struct {
	offer      uuid.UUID
	item       uuid.UUID
	approval   string
	revision   uuid.UUID
	number     int64
	version    string
	sourceURL  string
	display    string
	bundle     string
	versionKey string
}

// coveringOffers lists, one per item, the live companion offers whose group
// holds the Mac (as an agent member) or its enrolment (as an agentless member)
// in the group's current revision and that resolve to an approved revision. When two
// groups offer the same item, one this deployment can deliver wins (see
// hasSource), then the one that needs no approval, then the newest. itemFilter
// narrows to one item when not Nil. When listing for a local user, only items
// that user can see count towards the limit. Submission resolves the offer
// without that listing filter and checks delivery authority separately.
func (s *Service) coveringOffers(ctx context.Context, tx pgx.Tx, deviceID, enrolment, itemFilter uuid.UUID, limit int, page *deviceOfferPage) ([]deviceOffer, error) {
	var localUID *int64
	var after uuid.UUID
	var search, category string
	if page != nil {
		uid := int64(page.user.UID) // #nosec G115 -- validDeviceLocalUser bounds the UID to 32 bits.
		localUID, after, search, category = &uid, page.after, page.search, page.category
	}
	// The history exception is scoped to the same device, item and UID as latestDeviceRequest.
	rows, err := tx.Query(ctx, `SELECT DISTINCT ON (o.item_id) o.id, o.item_id, o.approval, r.id, r.revision_number, r.target_version, COALESCE(r.source_url, ''),
  i.display_name, i.target_bundle_identifier, i.target_version_field
 FROM mdm_self_service_offers o
 JOIN device_groups grp ON grp.id = o.group_id
 JOIN mdm_package_catalogue_items i ON i.id = o.item_id AND i.retired_at IS NULL AND i.delivery_route = 'command'
 LEFT JOIN mdm_package_catalogue_presentation pres ON pres.item_id = o.item_id
 JOIN mdm_package_catalogue_revisions r ON r.item_id = o.item_id AND r.id = COALESCE(o.revision_id, i.active_revision_id) AND r.approved_at IS NOT NULL AND r.retired_at IS NULL
 WHERE o.withdrawn_at IS NULL AND ($3::uuid = '00000000-0000-0000-0000-000000000000' OR o.item_id = $3)
  AND o.item_id > $7::uuid AND ($8::text = '' OR strpos(lower(i.display_name), lower($8::text)) > 0)
  AND ($9::text = '' OR pres.category = $9::text)
  AND `+observation.CompanionOfferCoverageSQL+`
  AND ($6::bigint IS NULL
   OR EXISTS (SELECT 1 FROM mdm_self_service_requests req WHERE req.device_id = $1 AND req.item_id = o.item_id AND req.requester_local_uid = $6)
   OR ((r.source_url IS NOT NULL OR $5::boolean) AND NOT EXISTS (
    WITH live AS (
      SELECT a.id, a.enrolment_id, a.group_id FROM mdm_package_catalogue_assignments a WHERE a.item_id = o.item_id AND `+effectiveAssignmentSQL+`
    )`+coveredTail+` SELECT 1 FROM covered WHERE enrolment_id = $2)))
 ORDER BY o.item_id, r.source_url IS NULL AND NOT $5::boolean, o.approval = 'required', o.created_at DESC, o.id
 LIMIT $4`, deviceID, enrolment, itemFilter, limit, s.packageOrigin != "", localUID, after, search, category)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (deviceOffer, error) {
		var out deviceOffer
		return out, row.Scan(&out.offer, &out.item, &out.approval, &out.revision, &out.number, &out.version, &out.sourceURL, &out.display, &out.bundle, &out.versionKey)
	})
}

// hasSource reports whether a Mac can fetch the revision: from its own versioned
// vendor URL, else from this deployment's hosted origin, as in Reconcile (#1606).
func (s *Service) hasSource(sourceURL string) bool { return sourceURL != "" || s.packageOrigin != "" }

func validDeviceLocalUser(user DeviceLocalUser) bool {
	return user.UID >= catalogueprotocol.CatalogueV1LocalUserUIDMinimum && user.UID <= catalogueprotocol.CatalogueV1LocalUserUIDMaximum &&
		user.AuditSessionID >= int64(catalogueprotocol.CatalogueV1LocalUserAuditSessionIDMinimum) && user.AuditSessionID <= int64(catalogueprotocol.CatalogueV1LocalUserAuditSessionIDMaximum)
}

func resolveDeviceSession(ctx context.Context, tx pgx.Tx, token endpoint.SessionTokenDigest) (uuid.UUID, error) {
	session, err := device.ResolveActiveSession(ctx, tx, token)
	if errors.Is(err, device.ErrSessionRetriable) {
		return uuid.Nil, ErrDeviceRetry
	}
	if err != nil {
		return uuid.Nil, ErrForbidden
	}
	id, err := canonicalid.Read(session.DeviceID)
	if err != nil {
		return uuid.Nil, ErrForbidden
	}
	return id, nil
}

// SubmitSelfServiceRequest records one request from the Mac behind the device
// session for the exact offer and revision displayed for the item. The daemon's
// retry of the same submission replays the request (created false), and the same
// local user's request for the same selection returns its request if still open:
// either way there is one fulfilment. While another local user's request is
// open, or a replayed key is another's, it is ErrConflict and shows nothing of
// that request. A Mac whose standing assignment delivers the item, or whose fresh
// inventory answer shows a version this one must not replace, is ErrConflict too,
// and so is a revision no Mac can fetch. Every recorded submission, a coalesced
// one included, spends the local user's budget and counts against the Mac's. A
// replay costs nothing and changes nothing, and so does a refused submission: its
// charge rolls back with it, so neither budget bounds it. An offer that needs no approval queues
// its delivery here when a fresh answer allows it; without one the Mac is asked,
// the request waits (RequestAwaitingInventory) and the same user's next submission
// decides again. A waiting request holds the Mac's place against nobody else: an
// Owner cannot reject it. Nor does it hold the Mac to its offer: once the Mac is
// listed another, a submission naming the new selection can make a new request.
// Otherwise the request waits for an Owner.
func (s *Service) SubmitSelfServiceRequest(ctx context.Context, token endpoint.SessionTokenDigest, input DeviceRequestInput) (SelfServiceRequest, bool, error) {
	if s == nil || ctx == nil || len(token) == 0 || input.ItemID == uuid.Nil || input.OfferID == uuid.Nil || input.RevisionID == uuid.Nil || !validDeviceLocalUser(input.LocalUser) ||
		len(input.IdempotencyDigest) != sha256.Size || len(input.RequestFingerprint) != sha256.Size {
		return SelfServiceRequest{}, false, ErrInvalid
	}
	limits, err := LimitsV1()
	if err != nil {
		return SelfServiceRequest{}, false, err
	}
	// Discovery before the target lock prefix: which Mac, and which enrolment.
	// Both are read again under the locks below.
	var discovered uuid.UUID
	if err := s.pool.QueryRow(ctx, `SELECT device_id FROM device_sessions WHERE token_digest = $1 AND status = 'active'`, []byte(token)).Scan(&discovered); errors.Is(err, pgx.ErrNoRows) {
		return SelfServiceRequest{}, false, ErrForbidden
	} else if err != nil {
		return SelfServiceRequest{}, false, err
	}
	enrolment, err := deviceEnrolment(ctx, s.pool, discovered)
	if err != nil {
		return SelfServiceRequest{}, false, err
	}
	if enrolment == uuid.Nil {
		return SelfServiceRequest{}, false, ErrNotFound
	}
	var out SelfServiceRequest
	created := false
	err = storepkg.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		// Target locks come first, before any authority or catalogue lock.
		scope, err := mdmboundary.LockTargetMutationScope(ctx, tx, mdmboundary.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{enrolment}})
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrDeviceRetry
		}
		if err != nil {
			return err
		}
		deviceID, err := resolveDeviceSession(ctx, tx, token)
		if err != nil {
			return err
		}
		if deviceID != discovered {
			return ErrDeviceRetry
		}
		if current, err := deviceEnrolment(ctx, tx, deviceID); err != nil {
			return err
		} else if current != enrolment {
			return ErrDeviceRetry
		}
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('brewmdm.self-service-receipt.v1:' || encode($1::bytea, 'hex'), 0))`, input.IdempotencyDigest); err != nil {
			return err
		}
		var fingerprint []byte
		var replayed uuid.UUID
		err = tx.QueryRow(ctx, `SELECT request_fingerprint, request_id FROM mdm_self_service_request_receipts WHERE idempotency_digest = $1`, input.IdempotencyDigest).Scan(&fingerprint, &replayed)
		if err == nil {
			row, err := loadRequestRow(ctx, tx, replayed, false)
			if err != nil {
				return err
			}
			// The receipt binds the body and the local user who made the request.
			if !bytes.Equal(fingerprint, input.RequestFingerprint) || row.device != deviceID || row.item != input.ItemID ||
				row.offer != input.OfferID || row.revision != input.RevisionID || row.localUID != input.LocalUser.UID {
				return ErrConflict
			}
			out, err = s.readBrowserRequest(ctx, tx, row)
			return err
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if !s.deliveryEnabled() || s.selfService == nil {
			return ErrDeliveryUnavailable
		}
		item, err := loadCatalogueItem(ctx, tx, input.ItemID, true)
		if err != nil {
			return err
		}
		if item.retired || item.route != RouteCommand {
			return ErrNotFound
		}
		if reason, _, err := eligibility(ctx, tx, enrolment); err != nil {
			return err
		} else if reason != "" {
			return ErrNotFound
		}
		offers, err := s.coveringOffers(ctx, tx, deviceID, enrolment, item.id, 1, nil)
		if err != nil {
			return err
		}
		if len(offers) != 1 {
			return ErrNotFound
		}
		offer := offers[0]
		// The catalogue item lock serialises this selection with offer changes
		// and revision promotions. Never substitute the newly selected package.
		if offer.offer != input.OfferID || offer.revision != input.RevisionID {
			return ErrConflict
		}
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('brewmdm.self-service-device.v1:' || $1::text, 0))`, deviceID); err != nil {
			return err
		}
		now, err := storepkg.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		open, err := openDeviceRequest(ctx, tx, deviceID, enrolment, item.id)
		if err != nil {
			return err
		}
		if open != nil {
			sameSelection := open.offer == offer.offer && open.revision == offer.revision
			if open.waitsForInventory() && (open.localUID != input.LocalUser.UID || !sameSelection) {
				open = nil
			} else if open.localUID != input.LocalUser.UID || !sameSelection {
				return ErrConflict
			}
		}
		if err := s.admitSubmission(ctx, tx, deviceID, input.LocalUser.UID, now, limits); err != nil {
			return err
		}
		var requestID uuid.UUID
		if open != nil {
			requestID = open.id
			if open.waitsForInventory() {
				if err := s.fulfilUnattended(ctx, tx, scope, enrolment, item, open.version, audit.MDMSelfService{Event: audit.MDMSelfServiceRequested, Device: deviceID, Subject: open.id,
					Item: item.id, Offer: open.offer, Revision: open.revision, LocalUID: open.localUID, Approval: open.approval, At: now}); err != nil {
					return err
				}
			}
		} else {
			awaitsInventory, err := deliverable(ctx, tx, item, enrolment, offer.revision, offer.version, limits)
			if err != nil {
				return err
			}
			if !s.hasSource(offer.sourceURL) {
				return errNoPackageSource
			}
			requestID = uuid.New()
			if _, err := tx.Exec(ctx, `INSERT INTO mdm_self_service_requests(id, source, item_id, offer_id, revision_id, target_version, device_id, enrolment_id,
 requester_local_uid, requester_audit_session_id, approval, requested_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`,
				requestID, SelfServiceSourceSignedPackage, item.id, offer.offer, offer.revision, offer.version, deviceID, enrolment,
				int64(input.LocalUser.UID), input.LocalUser.AuditSessionID, offer.approval, now); err != nil { // #nosec G115 -- validDeviceLocalUser bounds the UID to 32 bits.
				return err
			}
			fact := audit.MDMSelfService{Event: audit.MDMSelfServiceRequested, Device: deviceID, Subject: requestID, Item: item.id, Offer: offer.offer,
				Revision: offer.revision, LocalUID: input.LocalUser.UID, Approval: offer.approval, At: now}
			if offer.approval == ApprovalNotRequired {
				if err := s.fulfilUnattended(ctx, tx, scope, enrolment, item, offer.version, fact); err != nil {
					return err
				}
			} else {
				if awaitsInventory {
					if err := s.askInventory(ctx, tx, scope, enrolment); err != nil {
						return err
					}
				}
				if err := s.appendSelfService(ctx, tx, fact); err != nil {
					return err
				}
				if err := notification.RecordSubjectInTx(ctx, tx, notification.CatalogueRequestAwaitingApproval, requestID.String(), &notification.Ref{Kind: notification.SubjectDevice, ID: deviceID.String()}, &notification.Ref{Kind: notification.SubjectEnrolment, ID: enrolment.String()}); err != nil {
					return err
				}
			}
			created = true
		}
		if _, err := tx.Exec(ctx, `INSERT INTO mdm_self_service_request_receipts(idempotency_digest, request_fingerprint, request_id, device_id, recorded_at) VALUES ($1,$2,$3,$4,$5)`,
			input.IdempotencyDigest, input.RequestFingerprint, requestID, deviceID, now); err != nil {
			return err
		}
		row, err := loadRequestRow(ctx, tx, requestID, false)
		if err != nil {
			return err
		}
		out, err = readRequestState(ctx, tx, row)
		return err
	})
	if err != nil {
		return SelfServiceRequest{}, false, err
	}
	return out, created, nil
}

// admitSubmission charges one submission before its receipt is written: the
// local user's budget, then the Mac's own bound, which a Mac cannot escape by
// naming other local users. Signed-package and store submissions share both. The
// caller holds the device's submission lock.
func (s *Service) admitSubmission(ctx context.Context, tx pgx.Tx, deviceID uuid.UUID, uid uint64, now time.Time, limits Limits) error {
	if err := s.selfService.AdmitCatalogueRequest(ctx, tx, deviceID.String(), uid); errors.Is(err, quota.ErrExhausted) {
		return ErrSelfServiceQuota
	} else if err != nil {
		return err
	}
	var recent int
	if err := tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_self_service_request_receipts WHERE device_id = $1 AND recorded_at > $2)
 + (SELECT count(*) FROM mdm_licensed_self_service_receipts WHERE device_id = $1 AND recorded_at > $2)`, deviceID, now.Add(-limits.SelfServiceDeviceWindow)).Scan(&recent); err != nil {
		return err
	}
	if recent >= limits.SelfServiceDeviceSubmissions {
		return ErrSelfServiceQuota
	}
	return nil
}

// requireSelfServiceRoute refuses, as ErrConflict, a delivery that self-service
// may not make whatever the Mac has installed: a standing assignment or another
// route owns the app there, or the Mac is below the package's own macOS minimum.
// Submission and the agent's page both ask it, so they cannot disagree.
func requireSelfServiceRoute(ctx context.Context, tx pgx.Tx, item uuid.UUID, bundle string, enrolment, revision uuid.UUID) error {
	owners, err := coveringAssignments(ctx, tx, item, enrolment)
	if err != nil {
		return err
	}
	if len(owners) != 0 {
		return errAssignedToMac
	}
	if owned, err := nativeDeliveryHeld(ctx, tx, enrolment, bundle); err != nil {
		return err
	} else if owned {
		return errRouteHeldOnMac
	}
	return requirePackageMinimum(ctx, tx, revision, enrolment)
}

// deliverable decides whether self-service may deliver version to the enrolment.
// A standing assignment of the item that covers it is the one delivery owner,
// whatever that assignment has queued so far. Otherwise only a fresh inventory
// answer decides, as it does for an assignment (see decide): the app absent, at
// this version or at an older one may be installed; a newer version is kept, and
// so is one that cannot be read or compared. Without a fresh answer (none, one
// older than InventoryFreshness, or one from before the last delivery ended) what
// the Mac has is not known, so the delivery waits for one. A Mac that the
// package's own macOS minimum rules out is refused by requirePackageMinimum.
func deliverable(ctx context.Context, tx pgx.Tx, item catalogueItem, enrolment, revision uuid.UUID, version string, limits Limits) (awaitsInventory bool, err error) {
	if err := requireSelfServiceRoute(ctx, tx, item.id, item.bundle, enrolment, revision); err != nil {
		return false, err
	}
	placed, err := placeInstalled(ctx, tx, item, enrolment, version, limits, func() (Observation, error) {
		return observe(ctx, tx, enrolment, item, limits)
	})
	if err != nil {
		return false, err
	}
	return placed.stale, placed.refusal
}

// installedPlace is what the Mac has of an item against an offered version.
type installedPlace struct {
	state   string // observation.State*
	version string // as reported, when it can be shown
	stale   bool   // no fresh answer decides, so a delivery waits for one
	refusal error  // why a delivery may not replace what the Mac has
}

// placeInstalled is the one reading of the Mac's inventory for self-service.
// Submission takes its refusal and the agent's page its state, so they cannot
// disagree. read gives the latest answer about the item.
func placeInstalled(ctx context.Context, tx pgx.Tx, item catalogueItem, enrolment uuid.UUID, version string, limits Limits, read func() (Observation, error)) (installedPlace, error) {
	// Freshness first: an answer that lands between the two reads is newer.
	fresh, err := inventoryFresh(ctx, tx, enrolment, item.bundle, limits)
	if err != nil {
		return installedPlace{}, err
	}
	if !fresh {
		return installedPlace{state: observation.StateUnknown, stale: true}, nil
	}
	observed, err := read()
	if err != nil {
		return installedPlace{}, err
	}
	switch observed.State {
	case "absent":
		return installedPlace{state: observation.StateNotInstalled}, nil
	case "reported":
		out := installedPlace{state: observation.StateInstalled, version: observation.DisplayVersion(*observed.Version), refusal: errVersionUnreadable}
		switch observed.compare(version, limits, observation.CompareVersions) {
		case 0:
			out.state, out.refusal = observation.StateUpToDate, nil
		case 1:
			out.state, out.refusal = observation.StateUpToDate, errNewerOnMac
		case -1, observation.MayBeOlder:
			out.state, out.refusal = observation.StateUpdateAvailable, nil
		}
		return out, nil
	}
	return installedPlace{state: observation.StateUnknown, refusal: errVersionUnreadable}, nil
}

// inventoryFresh reports whether the enrolment's latest inventory answer may
// decide a delivery of the bundle: it is within InventoryFreshness, and no
// delivery of the bundle, whoever queued it, ended after it. A later MDM
// Authenticate removes earlier answers with their queue entries (see observe).
func inventoryFresh(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, bundle string, limits Limits) (bool, error) {
	var fresh bool
	err := tx.QueryRow(ctx, `SELECT COALESCE((SELECT received_at FROM `+latestInventoryAnswer+`)
 >= GREATEST(clock_timestamp() - make_interval(secs => $3::double precision),
  (SELECT max(GREATEST(d.requested_at, d.acknowledged_at, d.verified_at, q.updated_at, q.parked_at, ended.received_at)) FROM mdm_enterprise_application_deliveries d
   LEFT JOIN mdm_commands c ON c.command_uuid = d.command_uuid
   LEFT JOIN mdm_enrolment_queue q ON q.command_id = c.id AND q.enrolment_id = d.enrolment_id
   LEFT JOIN mdm_command_results ended ON ended.queue_id = q.id
   WHERE d.enrolment_id = $1 AND d.bundle_identifier = $2)), false)`, enrolment, bundle, limits.InventoryFreshness.Seconds()).Scan(&fresh)
	return fresh, err
}

// askInventory asks the Mac for the fresh answer a delivery needs, in the
// transaction of the Mac's own request and under its target lock, when none is
// already on its way. A Mac that cannot be asked stays waiting, as in Reconcile.
func (s *Service) askInventory(ctx context.Context, tx pgx.Tx, scope *mdmboundary.TargetMutationScope, enrolment uuid.UUID) error {
	if s.inventory == nil {
		return nil
	}
	_, err := s.inventory.RequestInstalledApplicationsTx(ctx, tx, scope, enrolment)
	if errors.Is(err, inventory.ErrForbidden) || errors.Is(err, inventory.ErrNotFound) {
		return nil
	}
	return err
}

// errAwaitingInventory means fulfil wrote nothing because no fresh inventory
// answer decides the delivery.
var errAwaitingInventory = errors.New("self-service delivery awaits a fresh inventory answer")

// fulfilUnattended queues the delivery of a request that needs no approval and
// appends its requested fact, which names the delivery. Without a fresh inventory
// answer it asks the Mac instead and the request waits; the fact is appended by
// the submission that queues the delivery.
func (s *Service) fulfilUnattended(ctx context.Context, tx pgx.Tx, scope *mdmboundary.TargetMutationScope, enrolment uuid.UUID, item catalogueItem, version string, fact audit.MDMSelfService) error {
	delivery, err := s.fulfil(ctx, tx, scope, auth.Session{}, true, fact.Subject, enrolment, item, fact.Revision, version, fact.At)
	if errors.Is(err, errAwaitingInventory) {
		return s.askInventory(ctx, tx, scope, enrolment)
	}
	if err != nil {
		return err
	}
	fact.Delivery = delivery
	return s.appendSelfService(ctx, tx, fact)
}

// fulfil queues the request's one delivery and records it. selfService is the
// no-approval path (the offer is the authority); otherwise session is the
// approving Owner's. A Mac self-service may no longer deliver to (see
// deliverable), a revision no Mac can fetch, a script that cannot run there and
// a state the producer refuses are ErrConflict and roll the whole decision back.
// A caller without the authority is ErrForbidden. When a
// pre-install script must pass first, nothing is queued yet and the id is the one
// the delivery will take. errAwaitingInventory wrote nothing.
func (s *Service) fulfil(ctx context.Context, tx pgx.Tx, scope *mdmboundary.TargetMutationScope, session auth.Session, selfService bool, request, enrolment uuid.UUID,
	item catalogueItem, revision uuid.UUID, version string, now time.Time) (uuid.UUID, error) {
	// An in-progress delivery of the bundle always wins, as in Reconcile.
	reason, current, err := eligibility(ctx, tx, enrolment)
	if err != nil {
		return uuid.Nil, err
	}
	if reason != "" {
		return uuid.Nil, errMacIneligible
	}
	limits, err := LimitsV1()
	if err != nil {
		return uuid.Nil, err
	}
	awaitsInventory, err := deliverable(ctx, tx, item, enrolment, revision, version, limits)
	if err != nil {
		return uuid.Nil, err
	}
	latest, _, err := attemptsFor(ctx, tx, item, enrolment, current, nil, limits)
	if err != nil {
		return uuid.Nil, err
	}
	// A revision admitted from a versioned vendor URL is delivered from it; any
	// other revision from this server's hosted origin, as in Reconcile.
	desired := desiredRevision{id: revision}
	var digest []byte
	if err := tx.QueryRow(ctx, `SELECT package_sha256, package_size, COALESCE(source_url, '') FROM mdm_package_catalogue_revisions
 WHERE item_id = $1 AND id = $2 AND approved_at IS NOT NULL AND retired_at IS NULL`, item.id, revision).Scan(&digest, &desired.size, &desired.sourceURL); err != nil {
		return uuid.Nil, err
	}
	if len(digest) != len(desired.sha256) {
		return uuid.Nil, ErrObjectUnavailable
	}
	copy(desired.sha256[:], digest)
	if !s.hasSource(desired.sourceURL) {
		return uuid.Nil, errNoPackageSource
	}
	busy, err := otherDeliveryInProgress(ctx, tx, enrolment, item.bundle)
	if err != nil {
		return uuid.Nil, err
	}
	if busy || (latest != nil && latest.Outcome == "in-progress") {
		return uuid.Nil, errDeliveryUnderWay
	}
	scripts, err := s.readInstallScripts(ctx, tx, item.id, enrolment)
	if err != nil {
		return uuid.Nil, err
	}
	if awaitsInventory {
		return uuid.Nil, errAwaitingInventory
	}
	input := appinstall.Input{
		EnrolmentID:      enrolment.String(),
		Package:          appinstall.Package{URL: s.packageURL(&desired), SHA256: desired.sha256, Size: desired.size},
		BundleIdentifier: item.bundle,
		ExpectedVersion:  version,
		HostedOrigin:     s.hostedOrigin(&desired),
	}
	asked := macRequest{id: uuid.New(), item: item.id, revision: revision, enrolment: enrolment, generation: current, selfService: pgconv.ZeroToNullUUID(request), agentUse: agentUseOf(session)}
	if !selfService {
		person, err := browserActor(session)
		if err != nil {
			return uuid.Nil, err
		}
		asked.user = pgconv.ZeroToNullUUID(person.user)
	}
	if scripts.pre != nil {
		return asked.id, recordInstall(ctx, tx, asked, scripts, now)
	}
	var delivery appinstall.Delivery
	if selfService {
		delivery, err = s.apps.CreateSelfServiceTx(ctx, tx, scope, request, input)
	} else {
		delivery, err = s.apps.CreateCatalogueTx(ctx, tx, scope, session, input)
	}
	// A person's or an agent's missing authority is an answer about the caller.
	// Without a caller the offer is the authority, so the request's state refused.
	if errors.Is(err, appinstall.ErrForbidden) && !selfService {
		return uuid.Nil, ErrForbidden
	}
	if errors.Is(err, appinstall.ErrForbidden) || errors.Is(err, appinstall.ErrNotFound) {
		return uuid.Nil, errDeliveryRefused
	}
	if err != nil {
		return uuid.Nil, err
	}
	id, err := canonicalid.Read(delivery.ID)
	if err != nil {
		return uuid.Nil, err
	}
	if err := recordFulfilment(ctx, tx, request, id, current, now); err != nil || scripts.post == nil {
		return id, err
	}
	asked.id = id
	return id, recordInstall(ctx, tx, asked, scripts, now)
}

// recordFulfilment ties the request to its one queued delivery.
func recordFulfilment(ctx context.Context, tx pgx.Tx, request, delivery, generation uuid.UUID, now time.Time) error {
	_, err := tx.Exec(ctx, `WITH fulfilment AS (
 INSERT INTO mdm_self_service_fulfilments(request_id, delivery_id, authentication_generation, queued_at) VALUES ($1,$2,$3,$4)
 RETURNING request_id
) INSERT INTO mdm_self_service_failure_work(request_id) SELECT request_id FROM fulfilment`,
		request, delivery, generation, now)
	return mapUnique(err)
}

type requestRow struct {
	id, item, offer, revision, device, enrolment uuid.UUID
	source, version, approval, display, bundle   string
	localUID                                     uint64
	requestedAt                                  time.Time
	decision, reason                             pgtype.Text
	decidedBy                                    pgtype.UUID
	decidedAt                                    pgtype.Timestamptz
	delivery                                     pgtype.UUID
	issued, current                              pgtype.UUID
	ended, confirmed, withdrawn                  pgtype.Timestamptz
	retired                                      bool
	// The recorded ask, when the item's scripts run around this install.
	asked, askEnded    pgtype.Timestamptz
	askReason          pgtype.Text
	askRunsPostinstall bool
}

// waitsForInventory reports whether the request needs no approval and nothing
// has been started for it: the Mac had no fresh inventory answer.
func (r requestRow) waitsForInventory() bool {
	return r.approval == ApprovalNotRequired && !r.delivery.Valid && !r.asked.Valid
}

// unsent is the state of a request whose package waits for the pre-install script,
// or was never sent.
func (r requestRow) unsent(out SelfServiceRequest) SelfServiceRequest {
	if !r.askEnded.Valid {
		reason := ReasonAwaitingScript
		out.State, out.StateAt, out.Reason = RequestQueued, r.asked.Time.UTC(), &reason
		return out
	}
	reason := FailureNotSent
	if r.askReason.String == MacRequestScriptFailed {
		reason = FailurePreinstall
	} else if r.withdrawn.Valid {
		reason = FailureOfferWithdrawn
	}
	out.State, out.StateAt, out.Reason = RequestFailed, r.askEnded.Time.UTC(), &reason
	return out
}

const requestOfferJoin = ` JOIN mdm_self_service_offers o ON o.id = r.offer_id
 JOIN mdm_package_catalogue_items i ON i.id = r.item_id
 JOIN mdm_package_catalogue_revisions selected ON selected.id = r.revision_id AND selected.item_id = r.item_id`

const requestSelect = `SELECT r.id, r.source, r.item_id, r.offer_id, r.revision_id, r.target_version, r.device_id, r.enrolment_id, r.requester_local_uid,
 r.approval, r.requested_at, r.decision, r.decided_by_user_id, r.decided_at, r.rejection_reason, f.delivery_id, LEAST(o.withdrawn_at, i.retired_at, selected.retired_at),
 i.display_name, i.target_bundle_identifier, f.confirmed_at, f.authentication_generation,
 (i.retired_at IS NOT NULL OR selected.retired_at IS NOT NULL),
 (SELECT d.authentication_generation FROM mdm_enrolments e JOIN mdm_devices d ON d.device_channel_id = e.device_channel_id WHERE e.id = r.enrolment_id),
 (SELECT GREATEST(q.updated_at, q.parked_at, result.received_at) FROM mdm_enterprise_application_deliveries d
  JOIN mdm_commands c ON c.command_uuid = d.command_uuid
  JOIN mdm_enrolment_queue q ON q.command_id = c.id AND q.enrolment_id = d.enrolment_id
  LEFT JOIN mdm_command_results result ON result.queue_id = q.id AND result.command_id = q.command_id AND result.enrolment_id = q.enrolment_id
  WHERE d.id = f.delivery_id LIMIT 1),
 asked.created_at, asked.closed_at, asked.closed_reason, COALESCE(asked.runs_postinstall, false)
 FROM mdm_self_service_requests r` + requestOfferJoin + `
 LEFT JOIN mdm_self_service_fulfilments f ON f.request_id = r.id
 LEFT JOIN mdm_package_catalogue_mac_requests asked ON asked.self_service_request_id = r.id`

func scanRequestRow(row pgx.Row) (requestRow, error) {
	var out requestRow
	var uid int64
	if err := row.Scan(&out.id, &out.source, &out.item, &out.offer, &out.revision, &out.version, &out.device, &out.enrolment, &uid,
		&out.approval, &out.requestedAt, &out.decision, &out.decidedBy, &out.decidedAt, &out.reason, &out.delivery, &out.withdrawn,
		&out.display, &out.bundle, &out.confirmed, &out.issued, &out.retired, &out.current, &out.ended,
		&out.asked, &out.askEnded, &out.askReason, &out.askRunsPostinstall); err != nil {
		return requestRow{}, err
	}
	if uid <= 0 || uid > math.MaxUint32 {
		return requestRow{}, ErrObjectUnavailable
	}
	out.localUID = uint64(uid) // #nosec G115 -- bounded to 32 bits immediately above.
	return out, nil
}

func loadRequestRow(ctx context.Context, tx pgx.Tx, id uuid.UUID, lock bool) (requestRow, error) {
	query := requestSelect + ` WHERE r.id = $1`
	if lock {
		query += ` FOR UPDATE OF r`
	}
	row, err := scanRequestRow(tx.QueryRow(ctx, query, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return requestRow{}, ErrNotFound
	}
	return row, err
}

func latestDeviceRequest(ctx context.Context, tx pgx.Tx, deviceID, item uuid.UUID, user DeviceLocalUser) (*requestRow, error) {
	row, err := scanRequestRow(tx.QueryRow(ctx, requestSelect+` WHERE r.device_id = $1 AND r.item_id = $2 AND r.requester_local_uid = $3
 ORDER BY r.requested_at DESC, r.id DESC LIMIT 1`, deviceID, item, int64(user.UID))) // #nosec G115 -- validDeviceLocalUser bounds the UID to 32 bits.
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &row, nil
}

// openDeviceRequest is the Mac's latest request for the item while it is still
// open on this enrolment, whoever asked: queued, awaiting confirmation, or
// awaiting an approval or an inventory answer while its offer is live and reaches
// the Mac. Anything else does not hold the Mac's place.
func openDeviceRequest(ctx context.Context, tx pgx.Tx, deviceID, enrolment, item uuid.UUID) (*requestRow, error) {
	row, err := scanRequestRow(tx.QueryRow(ctx, requestSelect+` WHERE r.device_id = $1 AND r.item_id = $2 ORDER BY r.requested_at DESC, r.id DESC LIMIT 1`, deviceID, item))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if row.enrolment != enrolment {
		return nil, nil
	}
	state, err := readRequestState(ctx, tx, row)
	if err != nil {
		return nil, err
	}
	switch state.State {
	case RequestQueued, RequestAwaitingConfirmation:
		return &row, nil
	case RequestAwaitingApproval, RequestAwaitingInventory:
		covered, err := observation.OfferCovers(ctx, tx, row.offer, deviceID, enrolment)
		if err != nil || !covered {
			return nil, err
		}
		return &row, nil
	}
	return nil, nil
}

// readRequestState decides a request's state from its decision, its
// delivery's queue, acknowledgement and verification facts, and its recorded
// confirmation (see observation.ConfirmSelfServiceTx), which nothing later undoes.
func readRequestState(ctx context.Context, tx pgx.Tx, row requestRow) (SelfServiceRequest, error) {
	out := SelfServiceRequest{ID: row.id.String(), Source: row.source, ItemID: row.item.String(), ItemDisplayName: row.display, OfferID: row.offer.String(),
		RevisionID: row.revision.String(), TargetVersion: row.version, DeviceID: row.device.String(), EnrolmentID: row.enrolment.String(),
		LocalUID: row.localUID, Approval: row.approval, RequestedAt: row.requestedAt.UTC(), State: RequestAwaitingApproval, StateAt: row.requestedAt.UTC()}
	if row.decidedBy.Valid {
		by := uuid.UUID(row.decidedBy.Bytes).String()
		out.DecidedByUserID = &by
	}
	if row.decision.Valid && row.decision.String == "rejected" {
		reason := row.reason.String
		out.State, out.StateAt, out.Reason = RequestRejected, row.decidedAt.Time.UTC(), &reason
		return out, nil
	}
	if !row.delivery.Valid {
		if row.asked.Valid {
			return row.unsent(out), nil
		}
		if row.decision.Valid {
			return SelfServiceRequest{}, ErrObjectUnavailable
		}
		if row.withdrawn.Valid {
			reason := FailureOfferWithdrawn
			out.State, out.StateAt, out.Reason = RequestFailed, row.withdrawn.Time.UTC(), &reason
			return out, nil
		}
		limits, err := LimitsV1()
		if err != nil {
			return SelfServiceRequest{}, err
		}
		fresh, err := inventoryFresh(ctx, tx, row.enrolment, row.bundle, limits)
		if err != nil {
			return SelfServiceRequest{}, err
		}
		reason := ReasonAwaitingInventory
		if fresh {
			reason = ReasonAskAgain
		}
		if row.waitsForInventory() {
			out.State, out.Reason = RequestAwaitingInventory, &reason
		} else if !fresh {
			out.Reason = &reason
		}
		return out, nil
	}
	delivery := uuid.UUID(row.delivery.Bytes)
	text := delivery.String()
	out.DeliveryID = &text
	if row.confirmed.Valid {
		out.State, out.StateAt = RequestConfirmed, row.confirmed.Time.UTC()
		if row.askRunsPostinstall && !row.askEnded.Valid {
			out.State = RequestAwaitingConfirmation
		} else if row.askRunsPostinstall && row.askReason.String != MacRequestDone {
			reason := FailurePostinstall
			out.State, out.StateAt, out.Reason = RequestFailed, row.askEnded.Time.UTC(), &reason
		}
		return out, nil
	}
	statuses, err := appinstall.ReadDeliveryStatusesTx(ctx, tx, []uuid.UUID{delivery})
	if err != nil {
		return SelfServiceRequest{}, err
	}
	status, ok := statuses[delivery]
	if !ok {
		return SelfServiceRequest{}, ErrObjectUnavailable
	}
	currentEvidence := row.issued.Valid && row.current.Valid && row.issued.Bytes == row.current.Bytes
	var terminal *time.Time
	if row.ended.Valid {
		at := row.ended.Time.UTC()
		terminal = &at
	}
	outcome, ended := attemptOutcome(status, terminal)
	failed := func(reason string) (SelfServiceRequest, error) {
		out.State, out.Reason = RequestFailed, &reason
		out.StateAt = status.Queued.At.UTC()
		if ended != nil {
			out.StateAt = ended.UTC()
		}
		return out, nil
	}
	if outcome == "refused" {
		return failed(FailureInstallRefused)
	}
	if !currentEvidence {
		return failed(FailureReenrolled)
	}
	// The enterprise verifier accepts either version field, so its "verified"
	// without the item's own field above ends the request too: never open forever.
	switch outcome {
	case "lost":
		return failed(FailureDeliveryLost)
	case "not-verified", "verified":
		return failed(FailureNotVerified)
	}
	if status.Acknowledgement.State == "acknowledged" && status.Acknowledgement.At != nil {
		out.State, out.StateAt = RequestAwaitingConfirmation, status.Acknowledgement.At.UTC()
		return out, nil
	}
	out.State, out.StateAt = RequestQueued, status.Queued.At.UTC()
	return out, nil
}

// requestPending is the requests an Owner still has to decide: undecided
// requests that need approval and still have a live offer.
const requestPending = `(r.decision IS NULL AND r.approval = 'required' AND o.withdrawn_at IS NULL AND i.retired_at IS NULL AND selected.retired_at IS NULL)`

func (r requestRow) pending() bool {
	return r.approval == ApprovalRequired && !r.decision.Valid && !r.withdrawn.Valid
}

// requestOrder continues a run of requests after the place $1, $2, newest first.
const requestOrder = ` AND (r.requested_at, r.id) < ($1, $2) ORDER BY r.requested_at DESC, r.id DESC LIMIT $3`

const requestSearchFilter = ` AND (strpos(lower(i.display_name), lower($6)) > 0
  OR strpos(lower(COALESCE(names.device_name, '')), lower($6)) > 0
  OR strpos(lower(COALESCE(names.logical_name, '')), lower($6)) > 0
  OR r.device_id::text = lower($6)
  OR r.enrolment_id::text = lower($6))`

func requestPage(ctx context.Context, tx pgx.Tx, where string, before pgtype.Timestamptz, last uuid.UUID, limit int, scope SelfServiceRequestScope, search string) ([]requestRow, error) {
	device, enrolment := scope.args()
	query := requestSelect
	args := []any{before, last, limit, device, enrolment}
	if search != "" {
		query += inventory.EnrolmentNames("r.enrolment_id")
		where += requestSearchFilter
		args = append(args, search)
	}
	rows, err := tx.Query(ctx, query+where+requestOrder, args...)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (requestRow, error) { return scanRequestRow(row) })
}

// requestPlace records the last request on a page, whether it was awaiting
// approval, and the filters the caller must repeat for the next page.
type requestPlace struct {
	Pending      bool   `json:"pending"`
	RequestedAt  string `json:"requestedAt"`
	ID           string `json:"id"`
	FilterDigest string `json:"filterDigest,omitempty"`
}

func (p requestPlace) cursor() (string, error) {
	raw, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

// parseRequestCursor accepts only a cursor in the exact form cursor writes. The
// database keeps microseconds and would round anything finer to a listed time.
func parseRequestCursor(value string) (place requestPlace, at time.Time, id uuid.UUID, err error) {
	limits, err := adminapi.LimitsV1()
	if err != nil {
		return requestPlace{}, time.Time{}, uuid.Nil, err
	}
	if uint64(len(value)) > limits.CursorUTF8Bytes {
		return requestPlace{}, time.Time{}, uuid.Nil, ErrInvalid
	}
	raw, decodeErr := base64.RawURLEncoding.DecodeString(value)
	if decodeErr != nil || json.Unmarshal(raw, &place) != nil {
		return requestPlace{}, time.Time{}, uuid.Nil, ErrInvalid
	}
	canonical, err := place.cursor()
	if err != nil {
		return requestPlace{}, time.Time{}, uuid.Nil, err
	}
	at, timeErr := time.Parse(time.RFC3339Nano, place.RequestedAt)
	id, idErr := canonicalid.Read(place.ID)
	if canonical != value || timeErr != nil || at.UTC().Format(time.RFC3339Nano) != place.RequestedAt || !at.Truncate(time.Microsecond).Equal(at) || idErr != nil {
		return requestPlace{}, time.Time{}, uuid.Nil, ErrInvalid
	}
	return place, at, id, nil
}

// SelfServiceRequestScope narrows the requests list by Mac (agent device or
// MDM enrolment), search term, or approval queue state. The zero value reads
// every request.
type SelfServiceRequestScope struct {
	DeviceID, EnrolmentID uuid.UUID
	Search                string
	State                 string
}

// filterDigest binds the repeated filters without putting the variable-length
// search in the cursor. The search is trimmed and validated before this call;
// no component can contain the NUL separator.
func (s SelfServiceRequestScope) filterDigest(search string) string {
	if s.DeviceID == uuid.Nil && s.EnrolmentID == uuid.Nil && s.State == "" && search == "" {
		return ""
	}
	payload := s.DeviceID.String() + "\x00" + s.EnrolmentID.String() + "\x00" + s.State + "\x00" + search
	digest := sha256.Sum256([]byte(payload))
	return base64.RawURLEncoding.EncodeToString(digest[:])
}

// requestScope narrows a requests query to the scope in $4 and $5.
const requestScope = ` AND ($4::uuid IS NULL OR r.device_id = $4) AND ($5::uuid IS NULL OR r.enrolment_id = $5)`

func (s SelfServiceRequestScope) args() (device, enrolment pgtype.UUID) {
	return pgtype.UUID{Bytes: s.DeviceID, Valid: s.DeviceID != uuid.Nil}, pgtype.UUID{Bytes: s.EnrolmentID, Valid: s.EnrolmentID != uuid.Nil}
}

func validateRequestSearch(search string) (string, error) {
	if search == "" {
		return "", nil
	}
	limits, err := adminapi.LimitsV1()
	if err != nil {
		return "", err
	}
	if uint64(len(search)) > limits.CursorUTF8Bytes || !utf8.ValidString(search) || strings.ContainsRune(search, '\x00') {
		return "", ErrInvalid
	}
	return strings.TrimSpace(search), nil
}

func resolveEnrolmentDisplayName(display inventory.EnrolmentDisplay) *string {
	for _, candidate := range []*string{display.DeviceName, display.LogicalName} {
		if candidate == nil {
			continue
		}
		trimmed := strings.TrimSpace(*candidate)
		if trimmed != "" {
			return &trimmed
		}
	}
	return nil
}

func readEnrolmentDisplayNames(ctx context.Context, tx pgx.Tx, enrolmentIDs []string) (map[string]*string, error) {
	seen := make(map[string]struct{}, len(enrolmentIDs))
	unique := make([]string, 0, len(enrolmentIDs))
	for _, id := range enrolmentIDs {
		if id == "" {
			continue
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		unique = append(unique, id)
	}
	display, err := inventory.ReadEnrolmentDisplay(ctx, tx, unique)
	if err != nil {
		return nil, err
	}
	out := make(map[string]*string, len(display))
	for id, entry := range display {
		out[id] = resolveEnrolmentDisplayName(entry)
	}
	return out, nil
}

func enrichRequestDeviceDisplay(ctx context.Context, tx pgx.Tx, items []SelfServiceRequest) error {
	if len(items) == 0 {
		return nil
	}
	ids := make([]string, len(items))
	for i := range items {
		ids[i] = items[i].EnrolmentID
	}
	names, err := readEnrolmentDisplayNames(ctx, tx, ids)
	if err != nil {
		return err
	}
	for i := range items {
		items[i].DeviceDisplayName = names[items[i].EnrolmentID]
	}
	return nil
}

// ReadSelfServiceRequests is one page of the requests in scope, at most the published
// pageItems, each with its state decided in the same snapshot. The requests
// awaiting approval come first, then the rest, newest first in each, so however
// many requests there are an Owner reaches every one still to be decided. A
// request only ever moves from the first run to the second, so a request decided
// between two pages may be read twice but none is passed over, and a newer
// request moves no later page. cursor is empty, or the NextCursor of the page
// before: one that does not name a request in its place is ErrInvalid.
func (s *Service) ReadSelfServiceRequests(ctx context.Context, session auth.Session, scope SelfServiceRequestScope, cursor string) (SelfServiceRequests, error) {
	who, err := browserActor(session)
	if err != nil {
		return SelfServiceRequests{}, err
	}
	if scope.State != "" && scope.State != RequestStateFilterAwaitingApproval && scope.State != RequestStateFilterOther {
		return SelfServiceRequests{}, ErrInvalid
	}
	search, err := validateRequestSearch(scope.Search)
	if err != nil {
		return SelfServiceRequests{}, err
	}
	pageItems, err := pageBound()
	if err != nil {
		return SelfServiceRequests{}, err
	}
	// Every request is before this place: requested_at is always finite.
	first := pgtype.Timestamptz{InfinityModifier: pgtype.Infinity, Valid: true}
	pendingRun, before, last := scope.State != RequestStateFilterOther, first, uuid.Max
	filterDigest := scope.filterDigest(search)
	if cursor != "" {
		place, at, id, err := parseRequestCursor(cursor)
		if err != nil {
			return SelfServiceRequests{}, err
		}
		if place.FilterDigest != filterDigest ||
			(scope.State == RequestStateFilterAwaitingApproval && !place.Pending) ||
			(scope.State == RequestStateFilterOther && place.Pending) {
			return SelfServiceRequests{}, ErrInvalid
		}
		pendingRun, before, last = place.Pending, pgtype.Timestamptz{Time: at, Valid: true}, id
	}
	out := SelfServiceRequests{Items: []SelfServiceRequest{}}
	err = storepkg.WithTx(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if _, err := who.requireRead(ctx, tx); err != nil {
			return err
		}
		if cursor != "" {
			// A request listed as pending may since have been decided or its offer
			// withdrawn; one listed after those is never pending again.
			device, enrolment := scope.args()
			var listed bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM mdm_self_service_requests r`+requestOfferJoin+` WHERE r.id = $1 AND r.requested_at = $2
 AND ($4::uuid IS NULL OR r.device_id = $4) AND ($5::uuid IS NULL OR r.enrolment_id = $5)
 AND CASE WHEN $3 THEN r.approval = 'required' ELSE NOT `+requestPending+` END)`, last, before, pendingRun, device, enrolment).Scan(&listed); err != nil {
				return err
			}
			if !listed {
				return ErrInvalid
			}
		}
		var page []requestRow
		if pendingRun {
			var err error
			if page, err = requestPage(ctx, tx, ` WHERE `+requestPending+requestScope, before, last, pageItems+1, scope, search); err != nil {
				return err
			}
			before, last = first, uuid.Max
		}
		if len(page) <= pageItems && scope.State != RequestStateFilterAwaitingApproval {
			rest, err := requestPage(ctx, tx, ` WHERE NOT `+requestPending+requestScope, before, last, pageItems+1-len(page), scope, search)
			if err != nil {
				return err
			}
			page = append(page, rest...)
		}
		if len(page) > pageItems {
			page = page[:pageItems]
			end := page[pageItems-1]
			next, err := requestPlace{Pending: end.pending(), RequestedAt: end.requestedAt.UTC().Format(time.RFC3339Nano), ID: end.id.String(), FilterDigest: filterDigest}.cursor()
			if err != nil {
				return err
			}
			out.NextCursor = &next
		}
		for _, row := range page {
			request, err := readRequestState(ctx, tx, row)
			if err != nil {
				return err
			}
			if request.State == RequestAwaitingApproval && session.ReadGrant == nil {
				current, err := deviceEnrolment(ctx, tx, row.device)
				if err != nil {
					return err
				}
				if current == row.enrolment {
					request.CorrelationAuthor, err = secrettarget.ReadEnrolmentCorrelationAuthor(ctx, tx, row.enrolment, row.device)
					if err != nil {
						return err
					}
				}
			}
			out.Items = append(out.Items, request)
		}
		return enrichRequestDeviceDisplay(ctx, tx, out.Items)
	})
	if err != nil {
		return SelfServiceRequests{}, err
	}
	return out, nil
}

// ApproveSelfServiceRequest records an Owner's approval and queues the
// request's one delivery under that Owner's routine operations.create session
// (or admitted agent grant), so the producer audits it as theirs. Approving an
// approved request returns it and queues nothing. Approving one whose Mac has no
// fresh inventory answer records no approval: it asks the Mac as that Owner and
// returns the request still awaiting approval, with ReasonAwaitingInventory, to be
// approved once the Mac has answered. ErrConflict is a rejected
// request, one whose offer needs no approval or was withdrawn, one a later
// request of the Mac replaced, and one self-service may no longer deliver (see
// deliverable).
func (s *Service) ApproveSelfServiceRequest(ctx context.Context, session auth.Session, requestID uuid.UUID) (SelfServiceRequest, error) {
	return s.decide(ctx, session, requestID, "approved", "")
}

// RejectSelfServiceRequest records an Owner's refusal with a reason the Mac
// and the console show. Rejecting a rejected request returns it unchanged.
func (s *Service) RejectSelfServiceRequest(ctx context.Context, session auth.Session, requestID uuid.UUID, reason string) (SelfServiceRequest, error) {
	if !validReason(reason) {
		return SelfServiceRequest{}, ErrInvalid
	}
	return s.decide(ctx, session, requestID, "rejected", reason)
}

// validReason is one trimmed line within the catalogue protocol's bound.
func validReason(value string) bool {
	return value != "" && uint64(len(value)) <= catalogueprotocol.CatalogueV1RejectionReasonUTF8BytesMaximum && utf8.ValidString(value) && strings.TrimSpace(value) == value &&
		!strings.ContainsFunc(value, func(r rune) bool { return r < 0x20 || r == 0x7f })
}

func (s *Service) decide(ctx context.Context, session auth.Session, requestID uuid.UUID, decision, reason string) (SelfServiceRequest, error) {
	who, err := browserActor(session)
	if err != nil {
		return SelfServiceRequest{}, err
	}
	if requestID == uuid.Nil {
		return SelfServiceRequest{}, ErrInvalid
	}
	var enrolment, itemID, offerID uuid.UUID
	if err := s.pool.QueryRow(ctx, `SELECT enrolment_id, item_id, offer_id FROM mdm_self_service_requests WHERE id = $1`, requestID).Scan(&enrolment, &itemID, &offerID); errors.Is(err, pgx.ErrNoRows) {
		// Authority before existence: an unauthorised caller learns nothing.
		if err := storepkg.WithTx(ctx, s.pool, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error { _, err := who.requireRead(ctx, tx); return err }); err != nil {
			return SelfServiceRequest{}, err
		}
		return SelfServiceRequest{}, ErrNotFound
	} else if err != nil {
		return SelfServiceRequest{}, err
	}
	var out SelfServiceRequest
	err = storepkg.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		scope, err := mdmboundary.LockTargetMutationScope(ctx, tx, mdmboundary.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{enrolment}})
		if errors.Is(err, pgx.ErrNoRows) {
			scope = nil
		} else if err != nil {
			return err
		}
		now, err := who.requireFresh(ctx, tx)
		if err != nil {
			return err
		}
		// Item, then offer, then request: the order a withdrawal takes them in.
		item, err := loadCatalogueItem(ctx, tx, itemID, true)
		if err != nil {
			return err
		}
		withdrawn := false
		if decision == "approved" {
			if err := tx.QueryRow(ctx, `SELECT withdrawn_at IS NOT NULL FROM mdm_self_service_offers WHERE id = $1 FOR SHARE`, offerID).Scan(&withdrawn); errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			} else if err != nil {
				return err
			}
		}
		row, err := loadRequestRow(ctx, tx, requestID, true)
		if err != nil {
			return err
		}
		if row.decision.Valid {
			if row.decision.String != decision {
				if decision == "approved" {
					return errAlreadyRejected
				}
				return errAlreadyApproved
			}
			out, err = s.readBrowserRequest(ctx, tx, row)
			return err
		}
		if row.approval != ApprovalRequired {
			return errNoDecisionNeeded
		}
		if row.retired {
			return errRequestMacRetired
		}
		fact := audit.MDMSelfService{Actor: who.user, Session: who.session, AgentCredential: who.token, Subject: requestID, At: now}
		if decision == "approved" {
			if !s.deliveryEnabled() {
				return ErrDeliveryUnavailable
			}
			switch {
			case withdrawn || row.withdrawn.Valid:
				return errOfferWithdrawn
			case item.retired:
				return errItemRetired
			case item.route != RouteCommand:
				return ErrDeliveryRoute
			case scope == nil:
				return errRequestEnrolment
			}
			// A later request of the Mac for the item took this one's place.
			var replaced bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM mdm_self_service_requests later WHERE later.device_id = $1 AND later.item_id = $2
 AND (later.requested_at, later.id) > ($3, $4))`, row.device, row.item, row.requestedAt, requestID).Scan(&replaced); err != nil {
				return err
			}
			if replaced {
				return errRequestReplaced
			}
			// The Mac must still be one the offer reaches, on the same enrolment.
			if current, err := deviceEnrolment(ctx, tx, row.device); err != nil {
				return err
			} else if current != enrolment {
				return errRequestEnrolment
			}
			if covered, err := observation.OfferCovers(ctx, tx, row.offer, row.device, enrolment); err != nil {
				return err
			} else if !covered {
				return errOfferNoLongerFits
			}
			delivery, err := s.fulfil(ctx, tx, scope, session, false, requestID, enrolment, item, row.revision, row.version, now)
			if errors.Is(err, errAwaitingInventory) {
				if _, err := s.requestInventoryTx(ctx, tx, scope, session, enrolment); err != nil {
					return err
				}
				if err := auth.RecordAgentResource(ctx, tx, requestID.String()); err != nil {
					return err
				}
				out, err = s.readBrowserRequest(ctx, tx, row)
				return err
			}
			if err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `UPDATE mdm_self_service_requests SET decision = 'approved', decided_by_user_id = $2, decided_at = $3 WHERE id = $1`, requestID, who.user, now); err != nil {
				return err
			}
			fact.Event, fact.Delivery = audit.MDMSelfServiceApproved, delivery
		} else {
			if _, err := tx.Exec(ctx, `UPDATE mdm_self_service_requests SET decision = 'rejected', decided_by_user_id = $2, decided_at = $3, rejection_reason = $4 WHERE id = $1`, requestID, who.user, now, reason); err != nil {
				return err
			}
			fact.Event = audit.MDMSelfServiceRejected
		}
		if err := s.appendSelfService(ctx, tx, fact); err != nil {
			return err
		}
		if err := auth.RecordAgentResource(ctx, tx, requestID.String()); err != nil {
			return err
		}
		row, err = loadRequestRow(ctx, tx, requestID, false)
		if err != nil {
			return err
		}
		out, err = s.readBrowserRequest(ctx, tx, row)
		return err
	})
	if err != nil {
		return SelfServiceRequest{}, err
	}
	return out, nil
}

func (s *Service) readBrowserRequest(ctx context.Context, tx pgx.Tx, row requestRow) (SelfServiceRequest, error) {
	out, err := readRequestState(ctx, tx, row)
	if err != nil {
		return SelfServiceRequest{}, err
	}
	items := []SelfServiceRequest{out}
	if err := enrichRequestDeviceDisplay(ctx, tx, items); err != nil {
		return SelfServiceRequest{}, err
	}
	return items[0], nil
}

func (s *Service) appendSelfService(ctx context.Context, tx pgx.Tx, fact audit.MDMSelfService) error {
	entry, err := audit.NewMDMSelfService(fact)
	if err != nil {
		return err
	}
	return s.appender.Append(ctx, tx, entry)
}
