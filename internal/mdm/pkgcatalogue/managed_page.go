package pkgcatalogue

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appsbooks"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/observation"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
	catalogueprotocol "github.com/m7kni/brewmdm-protocol/go/catalogue"
)

type deviceOfferPage struct {
	user     DeviceLocalUser
	after    uuid.UUID
	search   string
	category string
}

type managedCursorScope struct {
	version           byte // the query's schema version, also the cursor's format byte.
	device, enrolment uuid.UUID
	user              DeviceLocalUser
	search            string
	category          string
}

// The managed catalogue query versions this server answers. A page never
// mixes them: a version 1 query gets a version 1 page.
const (
	managedCatalogueV1 uint64 = 1
	managedCatalogueV2 uint64 = 2
	managedCatalogueV3 uint64 = 3
	managedCatalogueV4 uint64 = 4
)

const managedCursorPayloadBytes = 1 + len(uuid.UUID{}) // schema version byte and last emitted item UUID.

func (s *Service) managedCursorMAC(payload []byte, scope managedCursorScope) []byte {
	mac := hmac.New(sha256.New, s.managedCursorKey[:])
	_, _ = mac.Write([]byte("brewmdm.agent-managed-items.cursor/v1\x00"))
	_, _ = mac.Write(payload)
	_, _ = mac.Write(scope.device[:])
	_, _ = mac.Write(scope.enrolment[:])
	_, _ = mac.Write(binary.BigEndian.AppendUint64(nil, scope.user.UID))
	_, _ = mac.Write(binary.BigEndian.AppendUint64(nil, uint64(scope.user.AuditSessionID))) // #nosec G115 -- the attested session is validated first.
	_, _ = mac.Write([]byte(scope.search))
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write([]byte(scope.category))
	return mac.Sum(nil)
}

func (s *Service) encodeManagedCursor(last uuid.UUID, scope managedCursorScope) string {
	payload := append([]byte{scope.version}, last[:]...)
	return base64.RawURLEncoding.EncodeToString(append(payload, s.managedCursorMAC(payload, scope)...))
}

func (s *Service) decodeManagedCursor(cursor string, scope managedCursorScope) (uuid.UUID, error) {
	if uint64(len(cursor)) != catalogueprotocol.CatalogueV1ManagedCursorUTF8Bytes || scope.enrolment == uuid.Nil {
		return uuid.Nil, ErrInvalid
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(cursor)
	if err != nil || len(raw) != managedCursorPayloadBytes+sha256.Size || raw[0] != scope.version ||
		!hmac.Equal(raw[managedCursorPayloadBytes:], s.managedCursorMAC(raw[:managedCursorPayloadBytes], scope)) {
		return uuid.Nil, ErrInvalid
	}
	last := uuid.UUID(raw[1:managedCursorPayloadBytes])
	if last == uuid.Nil {
		return uuid.Nil, ErrInvalid
	}
	return last, nil
}

// DeviceSelfServiceCatalogue lists current visible winners, seeking after the
// last item on a continuation. A cursor carries no authority; each page
// resolves the device and enrolment and reads the current offers again.
func (s *Service) DeviceSelfServiceCatalogue(ctx context.Context, token endpoint.SessionTokenDigest, query DeviceCatalogueQuery) (DeviceSelfService, error) {
	// Version 1 has no category; a later category follows the stored rules
	// exactly, so an untrimmed or empty-looking value is invalid, not a browse.
	versionOK := query.SchemaVersion >= managedCatalogueV1 && query.SchemaVersion <= managedCatalogueV4
	categoryOK := query.Category == "" || (query.SchemaVersion >= managedCatalogueV2 &&
		ValidPresentationText(query.Category, int(catalogueprotocol.CatalogueV1ManagedCategoryUTF8BytesMaximum), false))
	if s == nil || ctx == nil || len(token) == 0 || !validDeviceLocalUser(query.LocalUser) || !utf8.ValidString(query.Search) ||
		uint64(len(query.Search)) > catalogueprotocol.CatalogueV1ManagedSearchUTF8BytesMaximum || !versionOK || !categoryOK {
		return DeviceSelfService{}, ErrInvalid
	}
	const pageItems = int(catalogueprotocol.CatalogueV1ManagedPageSizeMaximum)
	page := deviceOfferPage{user: query.LocalUser, search: strings.TrimSpace(query.Search), category: query.Category}
	out := DeviceSelfService{Items: []DeviceOfferedItem{}}
	err := storepkg.WithTx(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead}, func(tx pgx.Tx) error {
		deviceID, err := resolveDeviceSession(ctx, tx, token)
		if err != nil {
			return err
		}
		enrolment, err := deviceEnrolment(ctx, tx, deviceID)
		if err != nil {
			return err
		}
		scope := managedCursorScope{version: byte(query.SchemaVersion), device: deviceID, enrolment: enrolment, user: page.user, search: page.search, category: page.category} // #nosec G115 -- the version is 1 to 4, checked above.
		if query.Cursor != nil {
			page.after, err = s.decodeManagedCursor(*query.Cursor, scope)
			if err != nil {
				return err
			}
		}
		// PostgreSQL text cannot contain NUL; no stored title can match it.
		if enrolment == uuid.Nil || strings.ContainsRune(page.search, 0) {
			return nil
		}
		offers, err := s.packagePage(ctx, tx, deviceID, enrolment, pageItems+1, &page)
		if err != nil {
			return err
		}
		if query.SchemaVersion >= managedCatalogueV3 {
			if out.StoreItems, err = storePage(ctx, tx, deviceID, enrolment, page); err != nil {
				return err
			}
		}
		if last, more := trimManagedPage(&offers, &out.StoreItems, pageItems); more {
			cursor := s.encodeManagedCursor(last, scope)
			out.NextCursor = &cursor
		}
		limits, err := LimitsV1()
		if err != nil {
			return err
		}
		// The page reads and decodes the Mac's app list once for all its rows.
		var answer inventoryAnswer
		placing := query.SchemaVersion >= managedCatalogueV4 && len(offers)+len(out.StoreItems) != 0
		if placing {
			if answer, err = readInventoryAnswer(ctx, tx, enrolment); err != nil {
				return err
			}
			if err := appsbooks.PlaceStoreOffersTx(ctx, tx, enrolment, out.StoreItems, answer.list, answer.at, limits); err != nil {
				return err
			}
		}
		for _, offer := range offers {
			entry, err := s.readDeviceOfferedItem(ctx, tx, scope, offer)
			if err != nil {
				return err
			}
			if placing {
				if err := answer.place(ctx, tx, enrolment, offer, limits, &entry); err != nil {
					return err
				}
			}
			out.Items = append(out.Items, entry)
		}
		return nil
	})
	if err != nil {
		return DeviceSelfService{}, err
	}
	return out, nil
}

// packagePage lists the signed packages after the cursor, at most limit. A Mac
// or deployment that cannot take a package delivery lists none.
func (s *Service) packagePage(ctx context.Context, tx pgx.Tx, deviceID, enrolment uuid.UUID, limit int, page *deviceOfferPage) ([]deviceOffer, error) {
	if !s.deliveryEnabled() {
		return nil, nil
	}
	if reason, _, err := eligibility(ctx, tx, enrolment); err != nil || reason != "" {
		return nil, err
	}
	return s.coveringOffers(ctx, tx, deviceID, enrolment, uuid.Nil, limit, page)
}

// storePage lists the licensed App Store items after the cursor in item order.
// They have no category, so a category filter matches none.
func storePage(ctx context.Context, tx pgx.Tx, deviceID, enrolment uuid.UUID, page deviceOfferPage) ([]appsbooks.StoreOffer, error) {
	out := []appsbooks.StoreOffer{}
	if page.category != "" {
		return out, nil
	}
	offers, err := appsbooks.StoreOffersTx(ctx, tx, deviceID, enrolment, page.user.UID)
	if err != nil {
		return nil, err
	}
	search := strings.ToLower(page.search)
	for _, offer := range offers {
		if bytes.Compare(offer.ItemID[:], page.after[:]) > 0 && strings.Contains(strings.ToLower(offer.DisplayName), search) {
			out = append(out, offer)
		}
	}
	slices.SortFunc(out, func(a, b appsbooks.StoreOffer) int { return bytes.Compare(a.ItemID[:], b.ItemID[:]) })
	return out, nil
}

// trimManagedPage keeps the first limit items of the two sorted lists merged in
// item order. more reports whether it dropped any, and last names the last item
// kept.
func trimManagedPage(packages *[]deviceOffer, apps *[]appsbooks.StoreOffer, limit int) (last uuid.UUID, more bool) {
	if len(*packages)+len(*apps) <= limit {
		return uuid.Nil, false
	}
	p, a := 0, 0
	for p+a < limit {
		if a == len(*apps) || p < len(*packages) && bytes.Compare((*packages)[p].item[:], (*apps)[a].ItemID[:]) < 0 {
			last = (*packages)[p].item
			p++
		} else {
			last = (*apps)[a].ItemID
			a++
		}
	}
	*packages, *apps = (*packages)[:p], (*apps)[:a]
	return last, true
}

func (s *Service) readDeviceOfferedItem(ctx context.Context, tx pgx.Tx, scope managedCursorScope, offer deviceOffer) (DeviceOfferedItem, error) {
	entry := DeviceOfferedItem{Source: SelfServiceSourceSignedPackage, ItemID: offer.item.String(), DisplayName: offer.display, OfferID: offer.offer.String(),
		RevisionID: offer.revision.String(), TargetVersion: offer.version, Approval: offer.approval}
	latest, err := latestDeviceRequest(ctx, tx, scope.device, offer.item, scope.user)
	if err != nil {
		return DeviceOfferedItem{}, err
	}
	if latest != nil {
		request, err := readRequestState(ctx, tx, *latest)
		if err != nil {
			return DeviceOfferedItem{}, err
		}
		entry.Request = &request
	}
	if presentation, err := readPresentation(ctx, tx, offer.item); err != nil {
		return DeviceOfferedItem{}, err
	} else if presentation != nil {
		entry.Description, entry.Category, entry.IconPNG = presentation.Description, presentation.Category, presentation.IconPNG
	}
	entry.RequestAvailable, err = s.deviceRequestAvailable(ctx, tx, scope.enrolment, offer)
	return entry, err
}

// place sets what the Mac has of the offered package. A request for what is
// already up to date does nothing, and submission refuses a version that it
// cannot read or compare, so neither can be asked for.
func (answer inventoryAnswer) place(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, offer deviceOffer, limits Limits, entry *DeviceOfferedItem) error {
	item := catalogueItem{id: offer.item, bundle: offer.bundle, versionField: offer.versionKey}
	placed, err := placeInstalled(ctx, tx, item, enrolment, offer.version, limits, func() (Observation, error) {
		return answer.observe(ctx, tx, enrolment, item, limits)
	})
	if err != nil {
		return err
	}
	entry.InstallState, entry.InstalledVersion = placed.state, placed.version
	entry.RequestAvailable = entry.RequestAvailable && placed.refusal == nil && placed.state != observation.StateUpToDate
	return nil
}

// deviceRequestAvailable reports whether the visible offer has a self-service
// action. The reader's latest request is history, not proof that it still holds
// the device's place. Delivery-based inventory freshness can also depend on
// another user's request. Leave both checks and quota to submission.
func (s *Service) deviceRequestAvailable(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, offer deviceOffer) (bool, error) {
	if s.selfService == nil || !s.hasSource(offer.sourceURL) {
		return false, nil
	}
	// History can keep an item visible even when a standing assignment owns delivery.
	err := requireSelfServiceRoute(ctx, tx, offer.item, offer.bundle, enrolment, offer.revision)
	if errors.Is(err, ErrConflict) {
		return false, nil
	}
	return err == nil, err
}
