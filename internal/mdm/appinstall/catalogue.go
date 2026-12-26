package appinstall

import (
	"context"
	"errors"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/commandorigin"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/secrettarget"
)

// OneOffPackageLocator is an internal identity in the immutable delivery, not a
// download route. The existing hosted command materialiser replaces it with
// signed URLs.
const OneOffPackageLocator = HostedRoutePrefix + "one-off/"

// OneOffPackageURL names a hosted one-off package and the authentication
// generation that it was asked for.
func OneOffPackageURL(origin string, revision, generation uuid.UUID) string {
	return origin + OneOffPackageLocator + revision.String() + "/" + generation.String() + "/package"
}

// StateWaitingForScript is a one-off install that is recorded and not sent: a
// script must pass on the Mac first. The delivery is made later under the same id.
const StateWaitingForScript = "waiting-for-script"

// CatalogueSelection is the exact package that a one-off install resolved to.
type CatalogueSelection struct {
	Input    Input
	Revision uuid.UUID
	// Hold, when set, records the install and sends nothing yet.
	Hold func() (Delivery, error)
	// Sent, when set, runs after the package was queued.
	Sent func(Delivery) error
}

// CreateCatalogueSelectionTx publishes a one-off selection using the catalogue
// producer. Replays use the selection rather than the resolved package, so a
// promotion does not change the outcome of a retry. The resolver returns the
// exact revision it selected in the delivery transaction.
func (service *Service) CreateCatalogueSelectionTx(ctx context.Context, tx pgx.Tx, session auth.Session, enrolment, item, revision uuid.UUID, idempotencyKey string, authorize func(uuid.UUID) error, resolve func() (CatalogueSelection, error)) (Delivery, error) {
	if service == nil || service.pool == nil || enrolment == uuid.Nil || item == uuid.Nil {
		return Delivery{}, ErrInvalidDelivery
	}
	selection := "catalogue-selection/v1:" + enrolment.String() + ":" + item.String() + ":" + revision.String()
	key, err := deliveryReplayKey(session, idempotencyKey, []byte(selection))
	if err != nil {
		return Delivery{}, err
	}
	var result Delivery
	err = func() error {
		if replayed, err := key.replay(ctx, tx, session, authz.OperationsCreate, &result, nil); err != nil {
			return err
		} else if replayed {
			// An explicit revision is bound by the receipt fingerprint. For a
			// selection following promotions, recover what was actually accepted.
			if revision == uuid.Nil {
				original, err := selectionRevision(ctx, tx, result.ID, item, enrolment)
				if err != nil {
					return err
				}
				return authorize(original)
			}
			return authorize(revision)
		}
		scope, err := mdmboundary.LockTargetMutationScope(ctx, tx, mdmboundary.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{enrolment}})
		if errors.Is(err, pgx.ErrNoRows) || errors.Is(err, mdmboundary.ErrEnrolmentRetired) {
			if err := requireCreateAuthority(ctx, tx, session, authz.OperationsCreate); err != nil {
				return err
			}
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		// Keep group membership stable before locking user/session authority
		// and checking offer/assignment scope in authorize.
		if err := secrettarget.LockGroupDelivery(ctx, tx); err != nil {
			return err
		}
		if err := requireCreateAuthority(ctx, tx, session, authz.OperationsCreate); err != nil {
			return err
		}
		if err := authorize(revision); err != nil {
			return err
		}
		selected, err := resolve()
		if err != nil {
			return err
		}
		if selected.Revision == uuid.Nil || (revision != uuid.Nil && revision != selected.Revision) {
			return ErrInvalidDelivery
		}
		selected.Input.EnrolmentID = enrolment.String()
		if selected.Hold != nil {
			if result, err = selected.Hold(); err != nil {
				return err
			}
			// The person asks now and the sweep sends later, so this is their record.
			// The caller's answer names no command, because nothing was sent.
			asked := result
			asked.CommandUUID = heldCommandUUID(uuid.MustParse(result.ID))
			if err := service.recordAccepted(ctx, tx, session, selected.Input, asked, nil); err != nil {
				return err
			}
		} else {
			if result, err = service.createCatalogueTx(ctx, tx, scope, session, selected.Input, false); err != nil {
				return err
			}
			// Keep this link on the one-off writers only. Other catalogue producers
			// record their own intent; replays above do not write any of it again.
			if err := linkOneOff(ctx, tx, result.ID, item, selected.Revision); err != nil {
				return err
			}
			if selected.Sent != nil {
				if err := selected.Sent(result); err != nil {
					return err
				}
			}
		}
		if err := auth.RecordAgentResource(ctx, tx, result.ID); err != nil {
			return err
		}
		return key.store(ctx, tx, result, nil)
	}()
	if err != nil {
		return Delivery{}, err
	}
	return result, nil
}

// An install waiting for its pre-install script has a Mac request but no
// delivery yet. A post-install script can leave both records for the same
// revision. Never fall back to the active revision if the binding is missing.
func selectionRevision(ctx context.Context, tx pgx.Tx, delivery string, item, enrolment uuid.UUID) (uuid.UUID, error) {
	rows, err := tx.Query(ctx, `SELECT o.revision_id
 FROM mdm_package_catalogue_one_off_deliveries o
 JOIN mdm_enterprise_application_deliveries d ON d.id=o.delivery_id
 WHERE o.delivery_id=$1 AND o.item_id=$2 AND d.enrolment_id=$3
 UNION
 SELECT revision_id FROM mdm_package_catalogue_mac_requests
 WHERE id=$1 AND item_id=$2 AND enrolment_id=$3 AND kind='install' AND self_service_request_id IS NULL`, delivery, item, enrolment)
	if err != nil {
		return uuid.Nil, err
	}
	id, err := pgx.CollectExactlyOneRow(rows, pgx.RowTo[uuid.UUID])
	if errors.Is(err, pgx.ErrNoRows) || errors.Is(err, pgx.ErrTooManyRows) || (err == nil && id == uuid.Nil) {
		return uuid.Nil, ErrNotFound
	}
	return id, err
}

// heldCommandUUID is the command that a held delivery goes with once it is sent. It
// follows from the delivery's id, so the request can be audited before the command exists.
func heldCommandUUID(delivery uuid.UUID) string {
	return uuid.NewSHA1(delivery, []byte("brewmdm.mdm-held-install-command/v1")).String()
}

func linkOneOff(ctx context.Context, tx pgx.Tx, delivery string, item, revision uuid.UUID) error {
	_, err := tx.Exec(ctx, `INSERT INTO mdm_package_catalogue_one_off_deliveries(delivery_id, item_id, revision_id) VALUES ($1, $2, $3)`, delivery, item, revision)
	return err
}

// CreateCatalogueTx queues one enterprise package delivery for the managed
// package catalogue (#1132) in the caller's transaction. The caller locked the
// target scope first. It keeps every check Create applies (package shape,
// live enrolment, issued install and verification rights, fresh browser
// authority) and appends the same one delivery-requested audit fact. A routine
// browser session or an admitted agent grant can request it. An agent
// has its issuing Owner's authority, rechecked here. The catalogue's attempt
// numbering, not an Idempotency-Key, makes a reconciliation replay safe.
func (service *Service) CreateCatalogueTx(ctx context.Context, tx pgx.Tx, scope *mdmboundary.TargetMutationScope, session auth.Session, input Input) (Delivery, error) {
	if session.SelectedGrant != nil {
		return Delivery{}, ErrForbidden
	}
	return service.createCatalogueTx(ctx, tx, scope, session, input, false)
}

// CreateAssignedCatalogueTx records the person who reconciled an existing
// assignment on the receipt. The assignment owns the install command.
func (service *Service) CreateAssignedCatalogueTx(ctx context.Context, tx pgx.Tx, scope *mdmboundary.TargetMutationScope, session auth.Session, input Input) (Delivery, error) {
	if session.SelectedGrant != nil {
		return Delivery{}, ErrForbidden
	}
	return service.createCatalogueTx(ctx, tx, scope, session, input, true)
}

func (service *Service) createCatalogueTx(ctx context.Context, tx pgx.Tx, scope *mdmboundary.TargetMutationScope, session auth.Session, input Input, assigned bool) (Delivery, error) {
	if service == nil || tx == nil || scope == nil || input.IdempotencyKey != "" {
		return Delivery{}, ErrInvalidDelivery
	}
	result, err := service.createTx(ctx, tx, scope, session, input, nil, catalogueAuthority{checked: true, assigned: assigned})
	if err != nil {
		return Delivery{}, err
	}
	if err := service.recordAccepted(ctx, tx, session, input, result, nil); err != nil {
		return Delivery{}, err
	}
	return result, nil
}

// CreateSelfServiceTx queues the one enterprise package delivery that fulfils
// a self-service request whose offer needs no approval (#1573). The authority is
// the live standing offer, so there is no browser session or agent grant
// and the delivery records no requester. It is read here from the recorded
// request, never taken from the caller: the request is unfulfilled, its offer is
// live, fixed to that revision, made in a browser session or by an agent credential, and
// needs no approval, and the input is exactly that request's enrolment and approved revision, and the request's device is correlated with that
// enrolment by a verified binding. Every other check Create applies still holds.
// The caller audits the request, naming this delivery.
func (service *Service) CreateSelfServiceTx(ctx context.Context, tx pgx.Tx, scope *mdmboundary.TargetMutationScope, request uuid.UUID, input Input) (Delivery, error) {
	if service == nil || tx == nil || scope == nil || request == uuid.Nil || input.IdempotencyKey != "" || len(input.Package.Chunks) != 0 {
		return Delivery{}, ErrInvalidDelivery
	}
	if _, err := canonicalid.Read(input.EnrolmentID); err != nil {
		return Delivery{}, ErrInvalidDelivery
	}
	var authorised bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM mdm_self_service_requests q
 JOIN mdm_self_service_offers o ON o.id = q.offer_id AND o.item_id = q.item_id AND o.withdrawn_at IS NULL AND o.approval = 'not-required'
  AND o.version_policy = 'fixed' AND o.revision_id = q.revision_id AND num_nonnulls(o.created_by_session_id, o.created_by_agent_use_id) = 1
 JOIN mdm_package_catalogue_items i ON i.id = q.item_id AND i.retired_at IS NULL
 JOIN mdm_package_catalogue_revisions r ON r.item_id = q.item_id AND r.id = q.revision_id AND r.approved_at IS NOT NULL AND r.retired_at IS NULL
 JOIN mdm_enrolments e ON e.id = q.enrolment_id
 JOIN mdm_agent_device_correlations c ON c.device_channel_id = e.device_channel_id AND c.agent_device_id = q.device_id AND c.status = 'verified'
 WHERE q.id = $1 AND q.approval = 'not-required' AND q.decision IS NULL AND q.enrolment_id::text = $2
  AND i.target_bundle_identifier = $3 AND q.target_version = $4 AND r.target_version = $4 AND r.package_sha256 = $5 AND r.package_size = $6
  AND NOT EXISTS (SELECT 1 FROM mdm_self_service_fulfilments f WHERE f.request_id = q.id))`,
		request, input.EnrolmentID, input.BundleIdentifier, input.ExpectedVersion, input.Package.SHA256[:], input.Package.Size).Scan(&authorised); err != nil {
		return Delivery{}, err
	}
	if !authorised {
		return Delivery{}, ErrForbidden
	}
	return service.createTx(ctx, tx, scope, auth.Session{}, input, nil, catalogueAuthority{checked: true, selfService: true})
}

// catalogueAuthority marks a delivery the package catalogue requested. The
// catalogue records one agent resource effect per use (the item), so the
// delivery itself records none. selfService and scheduled are set only by
// their own producer after checking the recorded offer, ask or standing
// assignment. id is the delivery id that an earlier ask reserved, if any.
type catalogueAuthority struct {
	origin                                    commandorigin.Origin
	checked, selfService, scheduled, assigned bool
	id                                        uuid.UUID
}
