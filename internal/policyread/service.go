package policyread

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"math"
	"sort"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/policydb"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

// Service accepts pageItems from the integration-owned limits source. It has
// no fallback because a numeric bound belongs only to that source.
type Service struct {
	pool          *pgxpool.Pool
	pageItems     uint64
	responseBytes uint64
}

func NewService(pool *pgxpool.Pool, pageItems, responseBytes uint64) *Service {
	return &Service{pool: pool, pageItems: pageItems, responseBytes: responseBytes}
}

// Current returns the activated policy, or the open default before the first
// activation. Authorization and projection share one read-only transaction.
func (service *Service) Current(ctx context.Context, session auth.Session) (CurrentResponse, error) {
	result := CurrentResponse{Policy: defaultPolicy()}
	err := service.withAuthorized(ctx, session, func(queries *policydb.Queries) error {
		baseline, err := queries.GetCurrentPolicyReadBaseline(ctx)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		policy, err := projectPolicy(baseline)
		if err != nil {
			return err
		}
		result.Policy = policy
		return nil
	})
	if err != nil {
		return CurrentResponse{}, classify(err)
	}
	return result, nil
}

// ListRevisions returns newest-first policy revisions with a canonical,
// opaque-to-clients cursor derived only from the immutable revision number.
func (service *Service) ListRevisions(ctx context.Context, session auth.Session, cursor string) (RevisionPage, error) {
	decoded, err := parseRevisionCursor(cursor)
	if err != nil {
		return RevisionPage{}, ErrInvalidInput
	}
	if decoded.Revision > math.MaxInt64 {
		return RevisionPage{}, ErrInvalidInput
	}
	result := RevisionPage{}
	err = service.withAuthorized(ctx, session, func(queries *policydb.Queries) error {
		after := pgtype.Int8{}
		if decoded.Revision != 0 {
			after = pgtype.Int8{Int64: int64(decoded.Revision), Valid: true} // #nosec G115 -- the explicit MaxInt64 guard precedes this cast.
		}
		baselines, err := queries.ListPolicyReadBaselines(ctx, policydb.ListPolicyReadBaselinesParams{
			AfterRevision: after,
			PageLimit:     service.queryLimit(),
		})
		if err != nil {
			return err
		}
		policies := make([]Policy, 0, len(baselines))
		for _, baseline := range baselines {
			item, err := projectPolicy(baseline)
			if err != nil {
				return err
			}
			policies = append(policies, item)
		}
		for index, item := range policies {
			previous := defaultPolicy()
			if index+1 < len(policies) {
				previous = policies[index+1]
			}
			result.Items = append(result.Items, PolicyRevision{
				Policy:             item,
				ComparedToRevision: previous.Revision,
				Changes:            policyChanges(previous, item),
			})
		}
		result.Items, result.NextCursor = pageRevisions(result.Items, service.pageItems)
		return nil
	})
	if err != nil {
		return RevisionPage{}, classify(err)
	}
	if result.Items == nil {
		result.Items = []PolicyRevision{}
	}
	return result, nil
}

func (service *Service) withAuthorized(ctx context.Context, session auth.Session, operation func(*policydb.Queries) error) error {
	if service == nil || service.pool == nil || service.pageItems == 0 || service.pageItems >= uint64(math.MaxInt32) || service.responseBytes == 0 || service.responseBytes >= uint64(math.MaxInt64) || ctx == nil || operation == nil {
		return ErrForbidden
	}
	return store.WithTx(ctx, service.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		queries := policydb.New(tx)
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		err = RequireRead(ctx, tx, session, now)
		if errors.Is(err, auth.ErrSessionUnavailable) {
			return ErrForbidden
		}
		if err != nil {
			return ErrUnavailable
		}
		return operation(queries)
	})
}

// RequireRead checks the policy read routes in their data transaction. Only
// selected tokens have the extra fleet-only rule, even on device explanations.
func RequireRead(ctx context.Context, tx pgx.Tx, session auth.Session, now time.Time) error {
	if session.SelectedGrant == nil {
		return auth.RequireActorCapabilityRead(ctx, tx, session, now, authz.PolicyRead)
	}
	_, err := ResolveSelected(ctx, tx, session)
	return err
}

// ResolveSelected returns the issuer for a selected fleet-wide policy read.
func ResolveSelected(ctx context.Context, tx pgx.Tx, session auth.Session) (auth.Actor, error) {
	actor, err := auth.ResolveSelectedActor(ctx, tx, session, "policy:read")
	if err != nil {
		return auth.Actor{}, err
	}
	decision, err := auth.Decide(ctx, tx, actor, auth.OperationFor("policy.read", authz.PolicyRead))
	if err != nil {
		return auth.Actor{}, err
	}
	if decision.Result != auth.Permit {
		return auth.Actor{}, auth.ErrSessionUnavailable
	}
	return actor, nil
}

func (service *Service) queryLimit() int32 {
	return int32(service.pageItems + 1) // #nosec G115 -- withAuthorized rejects pageItems at or above MaxInt32.
}

func projectPolicy(baseline policydb.PolicyBaseline) (Policy, error) {
	if !baseline.ID.Valid || !baseline.ActivatedByOwnerUserID.Valid || !baseline.ActivatedAt.Valid || baseline.ActivatedAt.InfinityModifier != pgtype.Finite || baseline.Revision <= 0 || baseline.SigningEpoch <= 0 {
		return Policy{}, ErrUnavailable
	}
	policyID := uuid.UUID(baseline.ID.Bytes)
	ownerID := uuid.UUID(baseline.ActivatedByOwnerUserID.Bytes)
	if policyID == uuid.Nil || ownerID == uuid.Nil {
		return Policy{}, ErrUnavailable
	}
	var payload protocol.EffectivePolicyPayloadV2
	if json.Unmarshal(baseline.CanonicalPayload, &payload) != nil {
		return Policy{}, ErrUnavailable
	}
	canonical, err := protocol.CanonicalizeEffectivePolicyPayloadV2(payload)
	if err != nil || !bytes.Equal(canonical, baseline.CanonicalPayload) {
		return Policy{}, ErrUnavailable
	}
	activatedAt := baseline.ActivatedAt.Time.UTC()
	policyIDText, ownerIDText := policyID.String(), ownerID.String()
	return Policy{
		ID: &policyIDText, Revision: uint64(baseline.Revision), ActivatedAt: &activatedAt, ActivatedByOwnerUserID: &ownerIDText,
		Formulae: policySection(payload.Formulae), Casks: policySection(payload.Casks),
	}, nil
}

func policySection(section protocol.EffectivePolicySectionV2) PolicySection {
	return PolicySection{
		Admission:  string(section.Admission),
		Allowed:    append([]string{}, section.Allowed...),
		Required:   append([]string{}, section.Required...),
		Prohibited: append([]string{}, section.Prohibited...),
	}
}

func defaultPolicy() Policy {
	return Policy{
		Formulae: PolicySection{Admission: "open", Allowed: []string{}, Required: []string{}, Prohibited: []string{}},
		Casks:    PolicySection{Admission: "open", Allowed: []string{}, Required: []string{}, Prohibited: []string{}},
	}
}

func pageRevisions(items []PolicyRevision, pageItems uint64) ([]PolicyRevision, *string) {
	if uint64(len(items)) <= pageItems {
		return items, nil
	}
	page := items[:pageItems]
	cursor := encodeRevisionCursor(revisionCursor{Revision: page[len(page)-1].Revision})
	return page, &cursor
}

func policyChanges(before, after Policy) PolicyChanges {
	return PolicyChanges{
		Formulae: policySectionChanges(before.Formulae, after.Formulae),
		Casks:    policySectionChanges(before.Casks, after.Casks),
	}
}

func policySectionChanges(before, after PolicySection) PolicySectionChanges {
	result := PolicySectionChanges{
		Allowed:    policySetChange(before.Allowed, after.Allowed),
		Required:   policySetChange(before.Required, after.Required),
		Prohibited: policySetChange(before.Prohibited, after.Prohibited),
	}
	if before.Admission != after.Admission {
		result.Admission = &PolicyValueChange{From: before.Admission, To: after.Admission}
	}
	return result
}

func policySetChange(before, after []string) PolicySetChange {
	beforeSet, afterSet := make(map[string]struct{}, len(before)), make(map[string]struct{}, len(after))
	for _, value := range before {
		beforeSet[value] = struct{}{}
	}
	for _, value := range after {
		afterSet[value] = struct{}{}
	}
	result := PolicySetChange{Added: []string{}, Removed: []string{}}
	for value := range afterSet {
		if _, exists := beforeSet[value]; !exists {
			result.Added = append(result.Added, value)
		}
	}
	for value := range beforeSet {
		if _, exists := afterSet[value]; !exists {
			result.Removed = append(result.Removed, value)
		}
	}
	sort.Strings(result.Added)
	sort.Strings(result.Removed)
	return result
}

func classify(err error) error {
	switch {
	case errors.Is(err, ErrForbidden), errors.Is(err, ErrInvalidInput), errors.Is(err, ErrNotFound), errors.Is(err, ErrUnavailable):
		return err
	default:
		return ErrUnavailable
	}
}
