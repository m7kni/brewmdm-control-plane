package pkgcatalogue

import (
	"context"
	"crypto/sha256"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appsbooks"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
)

// DeviceStoreRequestInput names the displayed App Store item and offer. The
// digests follow the rules of DeviceRequestInput.
type DeviceStoreRequestInput struct {
	ItemID             uuid.UUID
	OfferID            uuid.UUID
	LocalUser          DeviceLocalUser
	IdempotencyDigest  []byte
	RequestFingerprint []byte
}

// SubmitStoreRequest records a local user's request for a licensed App Store
// app (#4321). It shares the device session, quota and replay rules of
// SubmitSelfServiceRequest and installs nothing: the Apps and Books producer
// makes the install (appsbooks.RequestStoreAppTx). It needs no package origin.
func (s *Service) SubmitStoreRequest(ctx context.Context, token endpoint.SessionTokenDigest, input DeviceStoreRequestInput) (appsbooks.StoreRequest, bool, error) {
	var out appsbooks.StoreRequest
	if s == nil || ctx == nil || len(token) == 0 || input.ItemID == uuid.Nil || input.OfferID == uuid.Nil || !validDeviceLocalUser(input.LocalUser) ||
		len(input.IdempotencyDigest) != sha256.Size || len(input.RequestFingerprint) != sha256.Size {
		return out, false, ErrInvalid
	}
	if s.selfService == nil {
		return out, false, ErrDeliveryUnavailable
	}
	limits, err := LimitsV1()
	if err != nil {
		return out, false, err
	}
	// Discovery before the target lock. Both are read again under it.
	var discovered uuid.UUID
	if err := s.pool.QueryRow(ctx, `SELECT device_id FROM device_sessions WHERE token_digest = $1 AND status = 'active'`, []byte(token)).Scan(&discovered); errors.Is(err, pgx.ErrNoRows) {
		return out, false, ErrForbidden
	} else if err != nil {
		return out, false, err
	}
	enrolment, err := deviceEnrolment(ctx, s.pool, discovered)
	if err != nil {
		return out, false, err
	}
	if enrolment == uuid.Nil {
		return out, false, ErrNotFound
	}
	created := false
	err = storepkg.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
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
		if current, err := deviceEnrolment(ctx, tx, deviceID); err != nil {
			return err
		} else if deviceID != discovered || current != enrolment {
			return ErrDeviceRetry
		}
		out, created, err = appsbooks.RequestStoreAppTx(ctx, tx, scope, appsbooks.StoreRequestInput{
			Device: deviceID, Enrolment: enrolment, ItemID: input.ItemID, OfferID: input.OfferID,
			LocalUID: input.LocalUser.UID, AuditSession: input.LocalUser.AuditSessionID,
			Digest: input.IdempotencyDigest, Fingerprint: input.RequestFingerprint, Appender: s.appender,
			Admit: func(ctx context.Context, tx pgx.Tx, now time.Time) error {
				if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('brewmdm.self-service-device.v1:' || $1::text, 0))`, deviceID); err != nil {
					return err
				}
				return s.admitSubmission(ctx, tx, deviceID, input.LocalUser.UID, now, limits)
			},
		})
		return err
	})
	switch {
	case errors.Is(err, appsbooks.ErrStoreOfferNotFound):
		return appsbooks.StoreRequest{}, false, ErrNotFound
	case errors.Is(err, appsbooks.ErrStoreRequestConflict):
		return appsbooks.StoreRequest{}, false, ErrConflict
	case err != nil:
		return appsbooks.StoreRequest{}, false, err
	}
	return out, created, nil
}

// StoreSelfServiceRequest is one Mac's request for a licensed App Store app as
// the console shows it. It has no approval: making the app optional for the
// group is the approval.
type StoreSelfServiceRequest struct {
	ID                string    `json:"id"`
	Source            string    `json:"source"`
	ItemID            string    `json:"itemId"`
	ItemDisplayName   string    `json:"itemDisplayName"`
	AppStoreID        string    `json:"appStoreId"`
	OfferID           string    `json:"offerId"`
	DeviceID          string    `json:"deviceId"`
	DeviceDisplayName *string   `json:"deviceDisplayName"`
	EnrolmentID       string    `json:"enrolmentId"`
	LocalUID          uint64    `json:"localUid"`
	RequestedAt       time.Time `json:"requestedAt"`
	State             string    `json:"state"`
	StateAt           time.Time `json:"stateAt"`
	Reason            *string   `json:"reason"`
}

// StoreSelfServiceRequests is one page of requests. NextCursor continues the list.
type StoreSelfServiceRequests struct {
	Items      []StoreSelfServiceRequest `json:"items"`
	NextCursor *string                   `json:"nextCursor"`
}

// SelfServiceSourceLicensedStore names the source of a licensed App Store request.
const SelfServiceSourceLicensedStore = "licensed-store"

// ReadStoreRequests is one page of the App Store requests in scope, newest
// first, each with its state decided in the same snapshot. It takes the
// authority and the cursor form of ReadSelfServiceRequests.
func (s *Service) ReadStoreRequests(ctx context.Context, session auth.Session, scope SelfServiceRequestScope, cursor string) (StoreSelfServiceRequests, error) {
	who, err := browserActor(session)
	if err != nil {
		return StoreSelfServiceRequests{}, err
	}
	if scope.State != "" {
		return StoreSelfServiceRequests{}, ErrInvalid
	}
	search, err := validateRequestSearch(scope.Search)
	if err != nil {
		return StoreSelfServiceRequests{}, err
	}
	pageItems, err := pageBound()
	if err != nil {
		return StoreSelfServiceRequests{}, err
	}
	// Every request is before this place: requested_at is always finite.
	place := appsbooks.StoreRequestPlace{At: pgtype.Timestamptz{InfinityModifier: pgtype.Infinity, Valid: true}, ID: uuid.Max, Search: search}
	place.Device, place.Enrolment = scope.args()
	filterDigest := scope.filterDigest(search)
	if cursor != "" {
		listed, at, id, err := parseRequestCursor(cursor)
		if err != nil {
			return StoreSelfServiceRequests{}, err
		}
		if listed.Pending || listed.FilterDigest != filterDigest {
			return StoreSelfServiceRequests{}, ErrInvalid
		}
		place.At, place.ID = pgtype.Timestamptz{Time: at, Valid: true}, id
	}
	out := StoreSelfServiceRequests{Items: []StoreSelfServiceRequest{}}
	err = storepkg.WithTx(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if _, err := who.requireRead(ctx, tx); err != nil {
			return err
		}
		found, err := appsbooks.ListStoreRequestsTx(ctx, tx, place, pageItems+1)
		if err != nil {
			return err
		}
		if len(found) > pageItems {
			found = found[:pageItems]
			end := found[pageItems-1]
			next, err := requestPlace{RequestedAt: end.RequestedAt.UTC().Format(time.RFC3339Nano), ID: end.ID.String(), FilterDigest: filterDigest}.cursor()
			if err != nil {
				return err
			}
			out.NextCursor = &next
		}
		enrolmentIDs := make([]string, len(found))
		for i, r := range found {
			enrolmentIDs[i] = r.Enrolment.String()
		}
		names, err := readEnrolmentDisplayNames(ctx, tx, enrolmentIDs)
		if err != nil {
			return err
		}
		for _, r := range found {
			enrolment := r.Enrolment.String()
			out.Items = append(out.Items, StoreSelfServiceRequest{ID: r.ID.String(), Source: SelfServiceSourceLicensedStore, ItemID: r.ItemID.String(), ItemDisplayName: r.DisplayName,
				AppStoreID: r.AppStoreID, OfferID: r.OfferID.String(), DeviceID: r.Device.String(), DeviceDisplayName: names[enrolment], EnrolmentID: enrolment, LocalUID: r.LocalUID,
				RequestedAt: r.RequestedAt.UTC(), State: r.State, StateAt: r.StateAt.UTC(), Reason: r.Reason})
		}
		return nil
	})
	if err != nil {
		return StoreSelfServiceRequests{}, err
	}
	return out, nil
}
