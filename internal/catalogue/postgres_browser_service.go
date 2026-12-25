package catalogue

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
	"github.com/m7kni/brewmdm-control-plane/internal/policyname"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/cataloguedb"
)

// BrowserRequestMutation is the persistence-facing shape of a browser request
// mutation. The HTTP package owns parsing and hashing; composition may alias
// its route mutation type to this type without introducing an import cycle.
type BrowserRequestMutation struct {
	RequestID, Kind, Identity, Justification, RejectionReason string
	IdempotencyDigest, RequestFingerprint                     []byte
	ActivateAgainstRevision                                   uint64
}

// PostgresBrowserService is the browser-side catalogue request service.
type PostgresBrowserService struct {
	pool          *pgxpool.Pool
	requestPageID int32
	enrichment    catalogueEnricher
	activation    *policy.Service
}

// BrowserServiceLimits is supplied at composition from the generated
// catalogue limits. Keeping it injected prevents this persistence layer from
// becoming a second source for browser collection bounds.
type BrowserServiceLimits struct {
	PageItems uint64
}

func NewPostgresBrowserService(pool *pgxpool.Pool, limits BrowserServiceLimits) (*PostgresBrowserService, error) {
	return newPostgresBrowserService(pool, limits, newDefaultHomebrewEnrichmentCache())
}

// NewPostgresBrowserServiceWithActivation adds the existing policy publisher
// for atomic request approval and activation.
func NewPostgresBrowserServiceWithActivation(pool *pgxpool.Pool, limits BrowserServiceLimits, activation *policy.Service) (*PostgresBrowserService, error) {
	if activation == nil {
		return nil, ErrUnavailable
	}
	service, err := NewPostgresBrowserService(pool, limits)
	if err != nil {
		return nil, err
	}
	service.activation = activation
	return service, nil
}

func newPostgresBrowserService(pool *pgxpool.Pool, limits BrowserServiceLimits, enrichment catalogueEnricher) (*PostgresBrowserService, error) {
	if pool == nil || limits.PageItems == 0 || limits.PageItems >= math.MaxInt32 {
		return nil, ErrUnavailable
	}
	return &PostgresBrowserService{pool: pool, requestPageID: int32(limits.PageItems), enrichment: enrichment}, nil // #nosec G115 -- checked against MaxInt32 above.
}

func (service *PostgresBrowserService) Catalogue(ctx context.Context, session auth.Session, query BrowserCatalogueListQuery) (BrowserCataloguePage, error) {
	query, err := NormalizeBrowserCatalogueListQuery(query)
	if err != nil || query.Cursor != "" {
		return BrowserCataloguePage{}, ErrInvalidRequest
	}
	result := BrowserCataloguePage{Items: []Entry{}}
	if err := service.readAuthorized(ctx, session, func(ctx context.Context, tx pgx.Tx, _ *cataloguedb.Queries) error {
		entries, err := browserCatalogueEntries(ctx, tx)
		if err != nil {
			return err
		}
		result.Items = entries
		return loadPresentations(ctx, tx, entries)
	}); err != nil {
		return BrowserCataloguePage{}, err
	}
	if service.enrichment != nil {
		result.Items = service.enrichment.enrich(ctx, result.Items)
	}
	result.Items = filterBrowserCatalogueEntries(result.Items, query)
	return result, nil
}

func (service *PostgresBrowserService) ListRequests(ctx context.Context, session auth.Session, query BrowserRequestListQuery) (BrowserRequestPage, error) {
	query, err := NormalizeBrowserRequestListQuery(query)
	if err != nil {
		return BrowserRequestPage{}, err
	}
	cursor, err := parseBrowserRequestCursor(query)
	if err != nil {
		return BrowserRequestPage{}, err
	}
	result := BrowserRequestPage{Items: []Request{}}
	err = service.readAuthorized(ctx, session, func(ctx context.Context, _ pgx.Tx, queries *cataloguedb.Queries) error {
		if err := service.listRequestRows(ctx, queries, query, cursor, &result); err != nil {
			return fmt.Errorf("list catalogue requests: %w", err)
		}
		if len(result.Items) > int(service.requestPageID) {
			result.Items = result.Items[:service.requestPageID]
			next, err := nextBrowserRequestCursor(query, result.Items[len(result.Items)-1])
			if err != nil {
				return err
			}
			result.NextCursor = &next
		}
		return nil
	})
	if err != nil {
		return BrowserRequestPage{}, err
	}
	if service.enrichment != nil && len(result.Items) > 0 {
		entries := make([]Entry, len(result.Items))
		for index, request := range result.Items {
			entries[index] = Entry{Kind: request.Kind, Identity: request.Identity, DisplayName: request.Identity}
		}
		enriched := service.enrichment.enrich(ctx, entries)
		if len(enriched) != len(result.Items) {
			return BrowserRequestPage{}, ErrUnavailable
		}
		for index := range result.Items {
			if enriched[index].Kind != result.Items[index].Kind || enriched[index].Identity != result.Items[index].Identity {
				return BrowserRequestPage{}, ErrUnavailable
			}
			if enriched[index].GlobalPopularity != nil {
				popularity := *enriched[index].GlobalPopularity
				result.Items[index].GlobalPopularity = &popularity
			}
		}
	}
	return result, nil
}

func (service *PostgresBrowserService) listRequestRows(ctx context.Context, queries *cataloguedb.Queries, query BrowserRequestListQuery, cursor browserRequestCursor, page *BrowserRequestPage) error {
	appendResult := func(row cataloguedb.CatalogueRequest, revision int64) error {
		item, err := requestFromRow(row)
		if err != nil {
			return err
		}
		if revision > 0 {
			item.ActivatedPolicyRevision = &revision
		}
		page.Items = append(page.Items, item)
		return nil
	}
	pageLimit := service.requestPageID + 1
	search, state, kind, creatorKind := browserText(query.Search), browserText(string(query.State)), browserText(query.Kind), browserText(query.CreatorKind)
	ascending := query.Direction == BrowserSortAscending
	afterID := pgtype.UUID{}
	if cursor.ID != "" {
		afterID = pgtype.UUID{Bytes: browserCursorID(cursor), Valid: true}
	}
	switch query.Sort {
	case BrowserRequestSortCreatedAt:
		after := pgtype.Timestamptz{}
		if cursor.CreatedAt != "" {
			parsed, _ := time.Parse(time.RFC3339Nano, cursor.CreatedAt)
			after = pgTimestamp(parsed)
		}
		rows, err := queries.ListCatalogueRequestsByCreatedAt(ctx, cataloguedb.ListCatalogueRequestsByCreatedAtParams{Search: search, State: state, PackageKind: kind, CreatorKind: creatorKind, AfterCreatedAt: after, Ascending: ascending, AfterID: afterID, PageLimit: pageLimit})
		if err != nil {
			return err
		}
		for _, row := range rows {
			if err := appendResult(row.CatalogueRequest, row.ActivatedPolicyRevision); err != nil {
				return err
			}
		}
	case BrowserRequestSortIdentity:
		rows, err := queries.ListCatalogueRequestsByIdentity(ctx, cataloguedb.ListCatalogueRequestsByIdentityParams{Search: search, State: state, PackageKind: kind, CreatorKind: creatorKind, AfterIdentity: browserText(cursor.Value), Ascending: ascending, AfterID: afterID, PageLimit: pageLimit})
		if err != nil {
			return err
		}
		for _, row := range rows {
			if err := appendResult(row.CatalogueRequest, row.ActivatedPolicyRevision); err != nil {
				return err
			}
		}
	default:
		return ErrInvalidRequest
	}
	return nil
}

func (service *PostgresBrowserService) CreateRequest(ctx context.Context, session auth.Session, mutation BrowserRequestMutation) (Request, error) {
	return service.mutate(ctx, session, authz.CatalogueRequestsManage, "create", mutation, func(ctx context.Context, _ pgx.Tx, queries *cataloguedb.Queries, userID uuid.UUID, now pgtype.Timestamptz) (Request, error) {
		if mutation.RequestID != "" || !validMutation(mutation, false) {
			return Request{}, ErrInvalidRequest
		}
		request, err := (RequestService{}).NewPending(uuid.NewString(), mutation.Kind, mutation.Identity, Creator{Kind: "console-user", UserID: stringRef(userID.String())}, mutation.Justification, now.Time)
		if err != nil {
			return Request{}, err
		}
		if err := queries.InsertCatalogueRequest(ctx, insertRequestParams(request)); err != nil {
			return Request{}, fmt.Errorf("insert catalogue request: %w", err)
		}
		return request, nil
	})
}

func (service *PostgresBrowserService) ApproveRequest(ctx context.Context, session auth.Session, mutation BrowserRequestMutation) (Request, error) {
	return service.mutate(ctx, session, authz.CatalogueRequestsManage, "approve", mutation, func(ctx context.Context, tx pgx.Tx, queries *cataloguedb.Queries, userID uuid.UUID, now pgtype.Timestamptz) (Request, error) {
		if !validDecisionMutation(mutation, false) {
			return Request{}, ErrInvalidRequest
		}
		stored, request, baseline, active, baselineRevision, err := lockBaselineAndRequest(ctx, tx, queries, mutation.RequestID)
		if err != nil {
			return Request{}, err
		}
		if mutation.ActivateAgainstRevision != 0 && mutation.ActivateAgainstRevision != baselineRevision {
			return Request{}, ErrConflict
		}
		proposalID := uuid.NewString()
		approved, proposal, err := (RequestService{}).Approve(request, userID.String(), proposalID, uuidText(baseline.ID), baselineRevision, active, now.Time)
		if err != nil {
			return Request{}, err
		}
		if err := insertBrowserProposal(ctx, queries, baseline.ID, baseline.Revision, proposal, now); err != nil {
			return Request{}, err
		}
		if affected, err := queries.ApproveCatalogueRequest(ctx, cataloguedb.ApproveCatalogueRequestParams{StateChangedAt: now, StateChangedByUserID: pgUUIDText(userID.String()), ProposedPolicyRevisionID: pgUUIDText(proposal.ID), ID: stored.ID}); err != nil {
			return Request{}, fmt.Errorf("approve catalogue request: %w", err)
		} else if affected != 1 {
			return Request{}, ErrTerminalRequest
		}
		if mutation.ActivateAgainstRevision != 0 {
			receipt, err := service.activation.ActivateCatalogueProposalInTx(ctx, tx, session, proposal.ID, baselineRevision, proposal.CanonicalPayload)
			if err != nil {
				return Request{}, catalogueActivationError(err)
			}
			if receipt.Revision == 0 || receipt.Revision > math.MaxInt64 {
				return Request{}, ErrUnavailable
			}
			revision := int64(receipt.Revision) // #nosec G115 -- checked above.
			approved.ActivatedPolicyRevision = &revision
		}
		return approved, nil
	})
}

// RebaseRequest builds a fresh draft on the current active policy baseline for
// an approved request whose existing draft is based on an older revision.
func (service *PostgresBrowserService) RebaseRequest(ctx context.Context, session auth.Session, mutation BrowserRequestMutation) (Request, error) {
	return service.mutate(ctx, session, authz.CatalogueRequestsManage, "rebase", mutation, func(ctx context.Context, tx pgx.Tx, queries *cataloguedb.Queries, userID uuid.UUID, now pgtype.Timestamptz) (Request, error) {
		if !validDecisionMutation(mutation, false) || mutation.ActivateAgainstRevision != 0 {
			return Request{}, ErrInvalidRequest
		}
		stored, request, baseline, active, baselineRevision, err := lockBaselineAndRequest(ctx, tx, queries, mutation.RequestID)
		if err != nil {
			return Request{}, err
		}
		if request.State != RequestApproved {
			return Request{}, ErrTerminalRequest
		}
		if request.ProposedPolicyRevisionID == nil {
			return Request{}, ErrUnavailable
		}
		propState, err := queries.GetCatalogueRequestCurrentProposalState(ctx, cataloguedb.GetCatalogueRequestCurrentProposalStateParams{
			ProposalID: pgUUIDText(*request.ProposedPolicyRevisionID),
			RequestID:  stored.ID,
		})
		if errors.Is(err, pgx.ErrNoRows) {
			return Request{}, ErrUnavailable
		}
		if err != nil {
			return Request{}, fmt.Errorf("read current catalogue proposal state: %w", err)
		}
		if propState.ActiveBaselineRevision <= 0 {
			return Request{}, ErrUnavailable
		}
		// #nosec G115 -- positive int64 check above proves this conversion.
		rebased, proposal, err := (RequestService{}).Rebase(request, uint64(propState.ActiveBaselineRevision), propState.Activated, userID.String(), uuid.NewString(), uuidText(baseline.ID), baselineRevision, active, now.Time)
		if err != nil {
			return Request{}, err
		}
		if err := insertBrowserProposal(ctx, queries, baseline.ID, baseline.Revision, proposal, now); err != nil {
			return Request{}, err
		}
		if affected, err := queries.RebaseCatalogueRequest(ctx, cataloguedb.RebaseCatalogueRequestParams{
			ProposedPolicyRevisionID: pgUUIDText(proposal.ID),
			ID:                       stored.ID,
			PreviousProposalID:       pgUUIDText(*request.ProposedPolicyRevisionID),
		}); err != nil {
			return Request{}, fmt.Errorf("rebase catalogue request: %w", err)
		} else if affected != 1 {
			return Request{}, ErrConflict
		}
		return rebased, nil
	})
}

func lockBaselineAndRequest(ctx context.Context, tx pgx.Tx, queries *cataloguedb.Queries, requestID string) (cataloguedb.CatalogueRequest, Request, cataloguedb.LockCurrentCataloguePolicyBaselineRow, protocol.EffectivePolicyPayloadV2, uint64, error) {
	// policy_state comes before the request row, as in the agent's
	// CreateRequest replay (resolveAgentSession, then LockCatalogueRequest).
	// Locking the request first deadlocked an approval against an agent
	// retrying the same request (#1417). A missing baseline still reports
	// after a missing request, as before.
	baseline, baselineErr := lockCurrentPolicyBaseline(ctx, tx)
	if baselineErr != nil && !errors.Is(baselineErr, pgx.ErrNoRows) {
		return cataloguedb.CatalogueRequest{}, Request{}, cataloguedb.LockCurrentCataloguePolicyBaselineRow{}, protocol.EffectivePolicyPayloadV2{}, 0, fmt.Errorf("lock current policy baseline: %w", baselineErr)
	}
	stored, err := queries.LockCatalogueRequest(ctx, pgUUIDText(requestID))
	if errors.Is(err, pgx.ErrNoRows) {
		return cataloguedb.CatalogueRequest{}, Request{}, cataloguedb.LockCurrentCataloguePolicyBaselineRow{}, protocol.EffectivePolicyPayloadV2{}, 0, ErrNotFound
	}
	if err != nil {
		return cataloguedb.CatalogueRequest{}, Request{}, cataloguedb.LockCurrentCataloguePolicyBaselineRow{}, protocol.EffectivePolicyPayloadV2{}, 0, fmt.Errorf("lock catalogue request: %w", err)
	}
	request, err := requestFromRow(stored)
	if err != nil {
		return cataloguedb.CatalogueRequest{}, Request{}, cataloguedb.LockCurrentCataloguePolicyBaselineRow{}, protocol.EffectivePolicyPayloadV2{}, 0, err
	}
	if baselineErr != nil {
		return cataloguedb.CatalogueRequest{}, Request{}, cataloguedb.LockCurrentCataloguePolicyBaselineRow{}, protocol.EffectivePolicyPayloadV2{}, 0, ErrUnavailable
	}
	active, err := baselinePayload(baseline)
	if err != nil {
		return cataloguedb.CatalogueRequest{}, Request{}, cataloguedb.LockCurrentCataloguePolicyBaselineRow{}, protocol.EffectivePolicyPayloadV2{}, 0, err
	}
	if baseline.Revision <= 0 {
		return cataloguedb.CatalogueRequest{}, Request{}, cataloguedb.LockCurrentCataloguePolicyBaselineRow{}, protocol.EffectivePolicyPayloadV2{}, 0, ErrUnavailable
	}
	return stored, request, baseline, active, uint64(baseline.Revision), nil // #nosec G115 -- positive int64 check above proves this conversion.
}

func insertBrowserProposal(ctx context.Context, queries *cataloguedb.Queries, baselineID pgtype.UUID, baselineRevision int64, proposal Proposal, now pgtype.Timestamptz) error {
	if err := queries.InsertCatalogueRequestPolicyProposal(ctx, cataloguedb.InsertCatalogueRequestPolicyProposalParams{
		ID: pgUUIDText(proposal.ID), RequestID: pgUUIDText(proposal.RequestID), ActiveBaselineID: baselineID,
		ActiveBaselineRevision: baselineRevision, CanonicalPayload: proposal.CanonicalPayload,
		CanonicalPayloadDigest: proposal.CanonicalPayloadDigest, ProposedByUserID: pgUUIDText(proposal.ProposedByUserID), ProposedAt: now,
	}); err != nil {
		return fmt.Errorf("insert immutable catalogue proposal: %w", err)
	}
	return nil
}

func catalogueActivationError(err error) error {
	switch {
	case errors.Is(err, policy.ErrActivationForbidden):
		return ErrForbidden
	// An invalid activation means this approved draft cannot publish against the
	// current policy: a state error for the admin, not a server fault.
	case errors.Is(err, policy.ErrActivationConflict), errors.Is(err, policy.ErrPublishConflict), errors.Is(err, policy.ErrActivationInvalid):
		return ErrConflict
	default:
		return ErrUnavailable
	}
}

func (service *PostgresBrowserService) RejectRequest(ctx context.Context, session auth.Session, mutation BrowserRequestMutation) (Request, error) {
	return service.mutate(ctx, session, authz.CatalogueRequestsManage, "reject", mutation, func(ctx context.Context, _ pgx.Tx, queries *cataloguedb.Queries, userID uuid.UUID, now pgtype.Timestamptz) (Request, error) {
		if !validDecisionMutation(mutation, true) {
			return Request{}, ErrInvalidRequest
		}
		stored, err := queries.LockCatalogueRequest(ctx, pgUUIDText(mutation.RequestID))
		if errors.Is(err, pgx.ErrNoRows) {
			return Request{}, ErrNotFound
		}
		if err != nil {
			return Request{}, fmt.Errorf("lock catalogue request: %w", err)
		}
		request, err := requestFromRow(stored)
		if err != nil {
			return Request{}, err
		}
		rejected, err := (RequestService{}).Reject(request, userID.String(), mutation.RejectionReason, now.Time)
		if err != nil {
			return Request{}, err
		}
		if affected, err := queries.RejectCatalogueRequest(ctx, cataloguedb.RejectCatalogueRequestParams{StateChangedAt: now, StateChangedByUserID: pgUUIDText(userID.String()), RejectionReason: pgText(mutation.RejectionReason), ID: stored.ID}); err != nil {
			return Request{}, fmt.Errorf("reject catalogue request: %w", err)
		} else if affected != 1 {
			return Request{}, ErrTerminalRequest
		}
		return rejected, nil
	})
}

func (service *PostgresBrowserService) WithdrawRequest(ctx context.Context, session auth.Session, mutation BrowserRequestMutation) (Request, error) {
	return service.mutate(ctx, session, authz.CatalogueRequestsManage, "withdraw", mutation, func(ctx context.Context, _ pgx.Tx, queries *cataloguedb.Queries, userID uuid.UUID, now pgtype.Timestamptz) (Request, error) {
		if !validDecisionMutation(mutation, false) {
			return Request{}, ErrInvalidRequest
		}
		stored, err := queries.LockCatalogueRequest(ctx, pgUUIDText(mutation.RequestID))
		if errors.Is(err, pgx.ErrNoRows) {
			return Request{}, ErrNotFound
		}
		if err != nil {
			return Request{}, fmt.Errorf("lock catalogue request: %w", err)
		}
		request, err := requestFromRow(stored)
		if err != nil {
			return Request{}, err
		}
		withdrawn, err := (RequestService{}).Withdraw(request, Creator{Kind: "console-user", UserID: stringRef(userID.String())}, now.Time)
		if err != nil {
			if errors.Is(err, ErrInvalidRequest) {
				return Request{}, ErrForbidden
			}
			return Request{}, err
		}
		if affected, err := queries.WithdrawCatalogueRequest(ctx, cataloguedb.WithdrawCatalogueRequestParams{StateChangedAt: now, ID: stored.ID}); err != nil {
			return Request{}, fmt.Errorf("withdraw catalogue request: %w", err)
		} else if affected != 1 {
			return Request{}, ErrTerminalRequest
		}
		return withdrawn, nil
	})
}

type mutationOperation func(context.Context, pgx.Tx, *cataloguedb.Queries, uuid.UUID, pgtype.Timestamptz) (Request, error)

func (service *PostgresBrowserService) mutate(ctx context.Context, session auth.Session, capability authz.Capability, action string, mutation BrowserRequestMutation, operation mutationOperation) (Request, error) {
	if service == nil || service.pool == nil || ctx == nil || operation == nil || !validReceipt(mutation) {
		return Request{}, ErrInvalidRequest
	}
	userID, err := canonicalid.Read(session.UserID)
	if err != nil {
		return Request{}, ErrForbidden
	}
	var result Request
	err = store.WithTx(ctx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		nowValue, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return fmt.Errorf("read catalogue PostgreSQL time: %w", err)
		}
		if err := requireCatalogueMutation(ctx, tx, session, nowValue, capability); err != nil {
			return ErrForbidden
		}
		if mutation.ActivateAgainstRevision != 0 {
			if action != "approve" || service.activation == nil {
				return ErrUnavailable
			}
			if err := policy.RequireCatalogueActivationInTx(ctx, tx, session); err != nil {
				return catalogueActivationError(err)
			}
		}
		queries := cataloguedb.New(tx)
		receipt, err := queries.GetCatalogueRequestMutationReceipt(ctx, mutation.IdempotencyDigest)
		if err == nil {
			if !bytes.Equal(receipt.RequestFingerprint, mutation.RequestFingerprint) || receipt.Action != action || !receipt.ActorUserID.Valid || uuid.UUID(receipt.ActorUserID.Bytes) != userID {
				return ErrConflict
			}
			stored, err := queries.LockCatalogueRequest(ctx, receipt.RequestID)
			if err != nil {
				return fmt.Errorf("read catalogue replay: %w", err)
			}
			result, err = requestFromRow(stored)
			if err != nil {
				return err
			}
			if mutation.ActivateAgainstRevision != 0 {
				revision, err := queries.GetCatalogueProposalActivatedRevision(ctx, pgUUIDPointer(result.ProposedPolicyRevisionID))
				if err != nil || revision <= 0 {
					return ErrUnavailable
				}
				result.ActivatedPolicyRevision = &revision
				return auth.RecordAgentResource(ctx, tx, *result.ProposedPolicyRevisionID)
			}
			return auth.RecordAgentResource(ctx, tx, result.ID)
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("read catalogue receipt: %w", err)
		}
		now := pgTimestamp(nowValue)
		result, err = operation(ctx, tx, queries, userID, now)
		if err != nil {
			return err
		}
		if err := queries.InsertCatalogueRequestMutationReceipt(ctx, cataloguedb.InsertCatalogueRequestMutationReceiptParams{IdempotencyDigest: mutation.IdempotencyDigest, RequestFingerprint: mutation.RequestFingerprint, RequestID: pgUUIDText(result.ID), ActorUserID: pgUUIDText(userID.String()), Action: action, RecordedAt: now}); err != nil {
			return fmt.Errorf("persist catalogue receipt: %w", err)
		}
		if mutation.ActivateAgainstRevision != 0 {
			// The policy publisher records the proposal's activation as the
			// single resource effect of a combined agent mutation.
			return nil
		}
		return auth.RecordAgentResource(ctx, tx, result.ID)
	})
	if err != nil {
		return Request{}, classifyPostgresError(err)
	}
	return result, nil
}

func (service *PostgresBrowserService) readAuthorized(ctx context.Context, session auth.Session, operation func(context.Context, pgx.Tx, *cataloguedb.Queries) error, extra ...authz.Capability) error {
	if service == nil || service.pool == nil || service.requestPageID <= 0 || ctx == nil || operation == nil {
		return ErrUnavailable
	}

	// RequireSessionCapability locks the current session and user role, so even
	// read projections use a short read-write transaction. They perform no
	// domain writes after that authoritative capability check.
	err := store.WithTx(ctx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		if err := requireCatalogueRead(ctx, tx, session, now, extra...); err != nil {
			return ErrForbidden
		}
		return operation(ctx, tx, cataloguedb.New(tx))
	})
	return classifyPostgresError(err)
}

// The browser catalogue holds the current authority through its read transaction.
func requireCatalogueRead(ctx context.Context, tx pgx.Tx, session auth.Session, now time.Time, extra ...authz.Capability) error {
	if session.AgentGrant != nil {
		return auth.RequireAgentGrant(ctx, tx, session, authz.CatalogueRequestsRead, true, extra...)
	}
	user, sid, err := browserSessionIDs(session)
	if err != nil {
		return err
	}
	if err := auth.RequireSessionCapability(ctx, tx, user, sid, now, authz.CatalogueRequestsRead); err != nil {
		return err
	}
	for _, capability := range extra {
		if err := auth.RequireSessionCapability(ctx, tx, user, sid, now, capability); err != nil {
			return err
		}
	}
	return nil
}

const browserObservedCatalogueQuery = `
SELECT DISTINCT package.kind,
       CASE WHEN package.tap_key = '' THEN package.token ELSE package.tap_key || '/' || package.token END
FROM device_homebrew_inventory_current_packages AS package
JOIN managed_endpoints AS endpoint ON endpoint.id = package.device_id
WHERE endpoint.status = 'active'`

const policyBlockedSelfInstallUnavailableReason = "Package self-install is unavailable under the active policy."

func browserCatalogueEntries(ctx context.Context, tx pgx.Tx) ([]Entry, error) {
	if tx == nil {
		return nil, ErrUnavailable
	}
	entries := make(map[string]Entry)
	rows, err := tx.Query(ctx, browserObservedCatalogueQuery)
	if err != nil {
		return nil, fmt.Errorf("list observed browser catalogue packages: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var kind, identity string
		if err := rows.Scan(&kind, &identity); err != nil {
			return nil, fmt.Errorf("scan observed browser catalogue package: %w", err)
		}
		entry, err := browserCatalogueEntry(kind, identity, false, false)
		if err != nil {
			return nil, err
		}
		entries[browserCatalogueKey(kind, identity)] = entry
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate observed browser catalogue packages: %w", err)
	}

	baseline, err := lockCurrentPolicyBaseline(ctx, tx)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, fmt.Errorf("read active browser catalogue policy: %w", err)
	}
	if err == nil {
		policy, err := baselinePayload(baseline)
		if err != nil {
			return nil, err
		}
		for _, term := range browserPolicyCatalogueTerms(policy) {
			entry, err := browserCatalogueEntry(term.kind, term.identity, term.required, term.blocked)
			if err != nil {
				return nil, err
			}
			key := browserCatalogueKey(term.kind, term.identity)
			if observed, ok := entries[key]; ok {
				observed.Required = observed.Required || entry.Required
				if term.blocked {
					observed.SelfInstallable = false
					observed.SelfInstallUnavailableReason = entry.SelfInstallUnavailableReason
				}
				entries[key] = observed
			} else {
				entries[key] = entry
			}
		}
	}
	result := make([]Entry, 0, len(entries))
	for _, entry := range entries {
		result = append(result, entry)
	}
	return result, nil
}

type browserPolicyCatalogueTerm struct {
	kind, identity string
	required       bool
	blocked        bool
}

func browserPolicyCatalogueTerms(policy protocol.EffectivePolicyPayloadV2) []browserPolicyCatalogueTerm {
	terms := make([]browserPolicyCatalogueTerm, 0,
		len(policy.Formulae.Allowed)+len(policy.Formulae.Required)+len(policy.Formulae.Prohibited)+
			len(policy.Casks.Allowed)+len(policy.Casks.Required)+len(policy.Casks.Prohibited))
	appendSection := func(kind string, section protocol.EffectivePolicySectionV2) {
		for _, identity := range section.Allowed {
			terms = append(terms, browserPolicyCatalogueTerm{kind: kind, identity: identity})
		}
		for _, identity := range section.Required {
			terms = append(terms, browserPolicyCatalogueTerm{kind: kind, identity: identity, required: true})
		}
		for _, identity := range section.Prohibited {
			terms = append(terms, browserPolicyCatalogueTerm{kind: kind, identity: identity, blocked: true})
		}
	}
	appendSection("formula", policy.Formulae)
	appendSection("cask", policy.Casks)
	if policy.ForbiddenPackages != nil {
		for _, value := range *policy.ForbiddenPackages {
			terms = append(terms, browserPolicyCatalogueTerm{kind: string(value.Kind), identity: value.Identity, blocked: true})
		}
	}
	return terms
}

func browserCatalogueEntry(kind, identity string, required, blocked bool) (Entry, error) {
	if (kind != "formula" && kind != "cask") || identity == "" {
		return Entry{}, ErrUnavailable
	}
	entry := Entry{Kind: kind, Identity: identity, DisplayName: identity, Required: required}
	if kind == "formula" && !blocked {
		entry.SelfInstallable = true
	} else {
		reason := policyBlockedSelfInstallUnavailableReason
		if kind == "cask" && !blocked {
			reason = CaskSelfInstallUnavailableReason
		}
		entry.SelfInstallUnavailableReason = &reason
	}
	return entry, nil
}

func browserCatalogueKey(kind, identity string) string { return kind + "\x00" + identity }

func filterBrowserCatalogueEntries(entries []Entry, query BrowserCatalogueListQuery) []Entry {
	filtered := make([]Entry, 0, len(entries))
	search := strings.ToLower(query.Search)
	for _, entry := range entries {
		if query.Kind != "" && entry.Kind != query.Kind ||
			query.Required != nil && entry.Required != *query.Required ||
			query.SelfInstallable != nil && entry.SelfInstallable != *query.SelfInstallable ||
			search != "" && !strings.Contains(strings.ToLower(entry.Identity), search) && !strings.Contains(strings.ToLower(entry.DisplayName), search) {
			continue
		}
		filtered = append(filtered, entry)
	}
	sort.Slice(filtered, func(i, j int) bool {
		left, right := browserCatalogueSortValue(filtered[i], query.Sort), browserCatalogueSortValue(filtered[j], query.Sort)
		if left == right {
			left, right = filtered[i].Kind+"\x00"+filtered[i].Identity, filtered[j].Kind+"\x00"+filtered[j].Identity
		}
		if query.Direction == BrowserSortDescending {
			return left > right
		}
		return left < right
	})
	return filtered
}

func browserCatalogueSortValue(entry Entry, sortBy BrowserCatalogueSort) string {
	switch sortBy {
	case BrowserCatalogueSortIdentity:
		return entry.Identity
	case BrowserCatalogueSortKind:
		return entry.Kind
	case BrowserCatalogueSortAvailableVersion:
		if entry.AvailableVersion != nil {
			return *entry.AvailableVersion
		}
		return ""
	default:
		return entry.DisplayName
	}
}

func requestFromRow(row cataloguedb.CatalogueRequest) (Request, error) {
	if !row.ID.Valid || !row.CreatedAt.Valid || !row.StateChangedAt.Valid || row.CreatedAt.InfinityModifier != pgtype.Finite || row.StateChangedAt.InfinityModifier != pgtype.Finite {
		return Request{}, ErrUnavailable
	}
	creator := Creator{Kind: row.CreatorKind}
	if row.CreatorUserID.Valid {
		creator.UserID = stringRef(uuidText(row.CreatorUserID))
	}
	if row.CreatorDeviceID.Valid {
		creator.DeviceID = stringRef(uuidText(row.CreatorDeviceID))
	}
	if row.RequesterLocalUid.Valid && row.RequesterLocalUid.Int64 >= 0 {
		value := uint64(row.RequesterLocalUid.Int64)
		creator.LocalUID = &value
	}
	if row.RequesterAuditSessionID.Valid {
		value := row.RequesterAuditSessionID.Int64
		creator.AuditSessionID = &value
	}
	request := Request{ID: uuidText(row.ID), Kind: row.PackageKind, Identity: row.PackageIdentity, Creator: creator, Justification: row.Justification, State: RequestState(row.State), CreatedAt: row.CreatedAt.Time.UTC(), StateChangedAt: row.StateChangedAt.Time.UTC()}
	if row.StateChangedByUserID.Valid {
		request.StateChangedByUserID = stringRef(uuidText(row.StateChangedByUserID))
	}
	if row.RejectionReason.Valid {
		request.RejectionReason = stringRef(row.RejectionReason.String)
	}
	if row.ProposedPolicyRevisionID.Valid {
		request.ProposedPolicyRevisionID = stringRef(uuidText(row.ProposedPolicyRevisionID))
	}
	if !validRequest(request) {
		return Request{}, ErrUnavailable
	}
	return request, nil
}

func insertRequestParams(request Request) cataloguedb.InsertCatalogueRequestParams {
	return cataloguedb.InsertCatalogueRequestParams{ID: pgUUIDText(request.ID), PackageKind: request.Kind, PackageIdentity: request.Identity, CreatorKind: request.Creator.Kind, CreatorUserID: pgUUIDPointer(request.Creator.UserID), CreatorDeviceID: pgUUIDPointer(request.Creator.DeviceID), RequesterLocalUid: pgUintPointer(request.Creator.LocalUID), RequesterAuditSessionID: pgIntPointer(request.Creator.AuditSessionID), Justification: request.Justification, CreatedAt: pgTimestamp(request.CreatedAt), StateChangedAt: pgTimestamp(request.StateChangedAt)}
}

func baselinePayload(row cataloguedb.LockCurrentCataloguePolicyBaselineRow) (protocol.EffectivePolicyPayloadV2, error) {
	if !row.ID.Valid || row.Revision <= 0 || len(row.CanonicalPayloadDigest) != 32 {
		return protocol.EffectivePolicyPayloadV2{}, ErrUnavailable
	}
	var payload protocol.EffectivePolicyPayloadV2
	if json.Unmarshal(row.CanonicalPayload, &payload) != nil {
		return protocol.EffectivePolicyPayloadV2{}, ErrUnavailable
	}
	canonical, err := protocol.CanonicalizeEffectivePolicyPayloadV2(payload)
	digest := sha256.Sum256(canonical)
	if err != nil || !bytes.Equal(canonical, row.CanonicalPayload) || !bytes.Equal(digest[:], row.CanonicalPayloadDigest) {
		return protocol.EffectivePolicyPayloadV2{}, ErrUnavailable
	}
	payload, _ = policyname.Stored(payload)
	return payload, nil
}

// policy_baselines is intentionally immutable to the application role, so it
// cannot be named in a FOR UPDATE lock. Locking the singleton policy_state
// pointer is sufficient: policy activation serializes through that same row,
// and the selected immutable baseline cannot change underneath this proposal.
func lockCurrentPolicyBaseline(ctx context.Context, tx pgx.Tx) (cataloguedb.LockCurrentCataloguePolicyBaselineRow, error) {
	if tx == nil {
		return cataloguedb.LockCurrentCataloguePolicyBaselineRow{}, ErrUnavailable
	}
	if err := policy.EnterPolicyStateWrite(ctx, tx); err != nil {
		return cataloguedb.LockCurrentCataloguePolicyBaselineRow{}, err
	}
	var row cataloguedb.LockCurrentCataloguePolicyBaselineRow
	err := tx.QueryRow(ctx, `SELECT baseline.id, baseline.revision, baseline.canonical_payload,
       baseline.canonical_payload_digest
FROM policy_state AS state
JOIN policy_baselines AS baseline
  ON baseline.revision = state.current_baseline_revision
WHERE state.singleton AND state.current_baseline_revision > 0
FOR UPDATE OF state`).Scan(&row.ID, &row.Revision, &row.CanonicalPayload, &row.CanonicalPayloadDigest)
	return row, err
}

func browserSessionIDs(session auth.Session) (uuid.UUID, uuid.UUID, error) {
	if session.Scope != authz.GeneralSession {
		return uuid.Nil, uuid.Nil, ErrForbidden
	}
	userID, err := canonicalid.Read(session.UserID)
	if err != nil {
		return uuid.Nil, uuid.Nil, ErrForbidden
	}
	sessionID, err := canonicalid.Read(session.ID)
	if err != nil {
		return uuid.Nil, uuid.Nil, ErrForbidden
	}
	return userID, sessionID, nil
}

func validReceipt(mutation BrowserRequestMutation) bool {
	return len(mutation.IdempotencyDigest) == 32 && len(mutation.RequestFingerprint) == 32
}
func validMutation(mutation BrowserRequestMutation, reason bool) bool {
	return validReceipt(mutation) && mutation.Kind != "" && mutation.Identity != "" && mutation.Justification != "" && (!reason && mutation.RejectionReason == "" || reason && mutation.RejectionReason != "")
}
func validDecisionMutation(mutation BrowserRequestMutation, reason bool) bool {
	if !validReceipt(mutation) || !canonicalID(mutation.RequestID) || mutation.Kind != "" || mutation.Identity != "" || mutation.Justification != "" {
		return false
	}
	return reason && mutation.RejectionReason != "" || !reason && mutation.RejectionReason == ""
}
func classifyPostgresError(err error) error {
	if err == nil || errors.Is(err, ErrInvalidRequest) || errors.Is(err, ErrTerminalRequest) || errors.Is(err, ErrForbidden) || errors.Is(err, ErrNotFound) || errors.Is(err, ErrConflict) || errors.Is(err, ErrUnavailable) {
		return err
	}
	return ErrUnavailable
}
func stringRef(value string) *string    { return &value }
func uuidText(value pgtype.UUID) string { return uuid.UUID(value.Bytes).String() }
func pgUUIDText(value string) pgtype.UUID {
	parsed, _ := canonicalid.Read(value)
	return pgtype.UUID{Bytes: parsed, Valid: parsed != uuid.Nil}
}
func pgUUIDPointer(value *string) pgtype.UUID {
	if value == nil {
		return pgtype.UUID{}
	}
	return pgUUIDText(*value)
}
func pgTimestamp(value time.Time) pgtype.Timestamptz {
	return pgtype.Timestamptz{Time: value.UTC(), Valid: true}
}
func pgText(value string) pgtype.Text { return pgtype.Text{String: value, Valid: true} }
func browserText(value string) pgtype.Text {
	if value == "" {
		return pgtype.Text{}
	}
	return pgText(value)
}
func pgUintPointer(value *uint64) pgtype.Int8 {
	if value == nil || *value > uint64(math.MaxInt64) {
		return pgtype.Int8{}
	}
	return pgtype.Int8{Int64: int64(*value), Valid: true}
}
func pgIntPointer(value *int64) pgtype.Int8 {
	if value == nil {
		return pgtype.Int8{}
	}
	return pgtype.Int8{Int64: *value, Valid: true}
}

func requireCatalogueMutation(ctx context.Context, tx pgx.Tx, session auth.Session, now time.Time, capability authz.Capability) error {
	if session.AgentGrant != nil {
		return auth.RequireAgentGrant(ctx, tx, session, capability, true)
	}
	user, sid, err := browserSessionIDs(session)
	if err != nil {
		return err
	}
	return auth.RequireSessionCapability(ctx, tx, user, sid, now, capability)
}
