package policy

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"sort"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/devicescope"
	"github.com/m7kni/brewmdm-control-plane/internal/policyread"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/policydb"
)

// EffectivePolicyExplanation is a read-only explanation of the baseline the
// production evaluator would sign for one device. Entries intentionally carry
// a copy of their source so a consumer can render each value independently.
type EffectivePolicyExplanation struct {
	DeviceID           string                            `json:"deviceId"`
	BaselineRevision   uint64                            `json:"baselineRevision"`
	EffectiveRevision  *uint64                           `json:"effectiveRevision"`
	LastAcknowledgedAt *time.Time                        `json:"lastAcknowledgedAt"`
	Source             EffectivePolicyExplanationSource  `json:"source"`
	Entries            []EffectivePolicyExplanationEntry `json:"entries"`
	TapTrust           EffectivePolicyTapTrust           `json:"tapTrust"`
	// Omitted is what the baseline holds and this device's platform does not take.
	Omitted []EffectivePolicyExplanationOmission `json:"omitted,omitempty"`
}

type EffectivePolicyExplanationOmission struct {
	Path   string          `json:"path"`
	Value  json.RawMessage `json:"value"`
	Reason string          `json:"reason"`
}

type EffectivePolicyExplanationEntry struct {
	Path   string                           `json:"path"`
	Value  json.RawMessage                  `json:"value"`
	Source EffectivePolicyExplanationSource `json:"source"`
}

type EffectivePolicyExplanationSource struct {
	PolicyRevision uint64                               `json:"policyRevision"`
	Selector       string                               `json:"selector"`
	Group          *EffectivePolicyExplanationGroup     `json:"group"`
	Brewfiles      []EffectivePolicyExplanationBrewfile `json:"brewfiles"`
}

type EffectivePolicyExplanationGroup struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type EffectivePolicyExplanationBrewfile struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// Explain resolves the same device/group/fleet selection that Effective uses
// before it signs a transport. It does not issue or mutate a policy bundle.
func (service *Service) Explain(ctx context.Context, deviceID string) (EffectivePolicyExplanation, error) {
	device, err := parseCanonicalUUID(deviceID)
	if service == nil || service.pool == nil || ctx == nil || err != nil {
		return EffectivePolicyExplanation{}, ErrPolicyUnavailable
	}
	var result EffectivePolicyExplanation
	err = store.WithTx(ctx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		return service.explainTx(ctx, tx, device, &result)
	})
	if err != nil {
		switch {
		case errors.Is(err, ErrPolicyNotFound):
			return EffectivePolicyExplanation{}, ErrPolicyNotFound
		default:
			return EffectivePolicyExplanation{}, ErrPolicyUnavailable
		}
	}
	return result, nil
}

// ExplainForOwner authorizes the same policy-read capability as the existing
// owner policy views before invoking the shared effective-policy selector.
func (service *Service) ExplainForOwner(ctx context.Context, session auth.Session, deviceID string) (EffectivePolicyExplanation, error) {
	device, err := parseCanonicalUUID(deviceID)
	if service == nil || service.pool == nil || ctx == nil || err != nil {
		return EffectivePolicyExplanation{}, ErrPolicyUnauthorized
	}
	var result EffectivePolicyExplanation
	err = store.WithTx(ctx, service.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrPolicyUnavailable
		}
		var actor auth.Actor
		if session.SelectedGrant != nil {
			actor, err = policyread.ResolveSelected(ctx, tx, session)
		} else if err = auth.RequireActorCapabilityRead(ctx, tx, session, now, authz.PolicyRead); err == nil {
			actor, err = auth.ResolveActorForSession(ctx, tx, session, now, authz.PolicyRead, auth.LockNone)
		}
		if err != nil {
			if errors.Is(err, auth.ErrSessionUnavailable) {
				return ErrPolicyUnauthorized
			}
			return ErrPolicyUnavailable
		}
		decision, err := auth.Decide(ctx, tx, actor, auth.OperationFor("policy.effective.explain", authz.PolicyRead),
			devicescope.Target{Kind: devicescope.TargetEndpoint, ID: device})
		if err != nil {
			return ErrPolicyUnavailable
		}
		if decision.Result == auth.Invisible {
			return ErrPolicyNotFound
		}
		if decision.Result != auth.Permit {
			return ErrPolicyUnauthorized
		}
		return service.explainTx(ctx, tx, device, &result)
	})
	if err != nil {
		switch {
		case errors.Is(err, ErrPolicyNotFound):
			return EffectivePolicyExplanation{}, ErrPolicyNotFound
		case errors.Is(err, ErrPolicyUnauthorized):
			return EffectivePolicyExplanation{}, ErrPolicyUnauthorized
		default:
			return EffectivePolicyExplanation{}, ErrPolicyUnavailable
		}
	}
	return result, nil
}

func (service *Service) explainTx(ctx context.Context, tx pgx.Tx, device uuid.UUID, result *EffectivePolicyExplanation) error {
	if result == nil || device == uuid.Nil {
		return ErrPolicyUnavailable
	}
	var exists bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM managed_endpoints WHERE id=$1)`, device).Scan(&exists); err != nil {
		return ErrPolicyUnavailable
	}
	if !exists {
		return ErrPolicyNotFound
	}
	queries := policydb.New(tx)
	state, err := LockStateForShare(ctx, tx)
	if err != nil || state.CurrentBaselineRevision < 0 || state.ActiveSigningEpoch <= 0 {
		return ErrPolicyUnavailable
	}
	// Keep this call shared with Effective. Any selector change in signed
	// policy issuance therefore changes this read model at the same time.
	selected, err := selectPolicyBaseline(ctx, tx, queries, state.CurrentBaselineRevision, device)
	if err != nil {
		return err
	}
	baseline := selected.baseline
	if !baseline.ID.Valid || baseline.Revision <= 0 || baseline.SigningEpoch <= 0 || !baseline.ActivatedAt.Valid || len(baseline.CanonicalPayload) == 0 || len(baseline.CanonicalPayloadDigest) != sha256.Size {
		return ErrPolicyUnavailable
	}
	payload, _, err := projectEffectivePayloadV2(baseline, readerProjectionV1{upgradeSafety: true})
	if err != nil {
		return err
	}
	source, err := explanationSource(ctx, tx, selected)
	if err != nil {
		return err
	}
	entries, err := effectivePolicyExplanationEntries(selected.baseline.CanonicalPayload, source)
	if err != nil {
		return err
	}
	// These are authored policy remotes, not a device application report.
	// Never ascribe them to Brewfiles merely because they share a baseline.
	if payload.AllowedTaps != nil && len(*payload.AllowedTaps) != 0 {
		terms, err := selectedTapTrustTerms(ctx, queries, baseline.Revision, state.CurrentBaselineRevision)
		if err != nil {
			return err
		}
		input := AuthoringInput{payload: payload, canonical: selected.baseline.CanonicalPayload}
		if _, err := input.WithTapTrustTerms(terms); err != nil {
			return ErrPolicyUnavailable
		}
		policySource := source
		policySource.Brewfiles = []EffectivePolicyExplanationBrewfile{}
		for index, term := range terms {
			value, err := json.Marshal(term)
			if err != nil {
				return ErrPolicyUnavailable
			}
			entries = append(entries, EffectivePolicyExplanationEntry{Path: "tapTrustTerms[" + strconv.Itoa(index) + "]", Value: value, Source: policySource})
		}
	}
	linux, err := isLinuxDevice(ctx, tx, device)
	if err != nil {
		return err
	}
	var omitted []EffectivePolicyExplanationOmission
	if linux {
		entries, omitted = omitCaskEntries(entries)
		payload = linuxPayload(payload)
	}
	trust, err := explainTapTrust(ctx, tx, queries, device, baseline.Revision, payload)
	if err != nil {
		return err
	}
	*result = EffectivePolicyExplanation{
		TapTrust:         trust,
		DeviceID:         device.String(),
		BaselineRevision: uint64(selected.baseline.Revision), // #nosec G115 -- validated positive above.
		Source:           source,
		Entries:          entries,
		Omitted:          omitted,
	}
	effectiveRevision, acknowledgedAt, err := explanationAcknowledgement(ctx, tx, device, selected.baseline.Revision, selected.baseline.SigningEpoch)
	if err != nil {
		return err
	}
	result.EffectiveRevision = effectiveRevision
	result.LastAcknowledgedAt = acknowledgedAt
	return nil
}

func explanationSource(ctx context.Context, tx pgx.Tx, selected selectedPolicyBaseline) (EffectivePolicyExplanationSource, error) {
	if selected.baseline.Revision <= 0 || selected.kind == "" {
		return EffectivePolicyExplanationSource{}, ErrPolicyUnavailable
	}
	result := EffectivePolicyExplanationSource{
		PolicyRevision: uint64(selected.baseline.Revision), // #nosec G115 -- checked positive above.
		Selector:       selected.kind,
		Brewfiles:      []EffectivePolicyExplanationBrewfile{},
	}
	if selected.groupID != nil {
		var name string
		if selected.groupRevision <= 0 || tx.QueryRow(ctx, `SELECT name_snapshot FROM device_group_revisions WHERE group_id=$1 AND revision=$2`, *selected.groupID, selected.groupRevision).Scan(&name) != nil || name == "" {
			return EffectivePolicyExplanationSource{}, ErrPolicyUnavailable
		}
		result.Group = &EffectivePolicyExplanationGroup{ID: selected.groupID.String(), Name: name}
	}
	rows, err := tx.Query(ctx, `SELECT id,name FROM brewfiles WHERE compiled_policy_revision=$1 ORDER BY name,id`, selected.baseline.Revision)
	if err != nil {
		return EffectivePolicyExplanationSource{}, ErrPolicyUnavailable
	}
	defer rows.Close()
	for rows.Next() {
		var id pgtype.UUID
		var name string
		if err := rows.Scan(&id, &name); err != nil || !id.Valid || name == "" {
			return EffectivePolicyExplanationSource{}, ErrPolicyUnavailable
		}
		result.Brewfiles = append(result.Brewfiles, EffectivePolicyExplanationBrewfile{ID: uuid.UUID(id.Bytes).String(), Name: name})
	}
	if rows.Err() != nil {
		return EffectivePolicyExplanationSource{}, ErrPolicyUnavailable
	}
	return result, nil
}

func explanationAcknowledgement(ctx context.Context, tx pgx.Tx, device uuid.UUID, baselineRevision, signingEpoch int64) (*uint64, *time.Time, error) {
	var effectiveRevision int64
	err := tx.QueryRow(ctx, `SELECT effective_revision FROM policy_effective_bundles WHERE device_id=$1 AND baseline_revision=$2 AND signing_epoch=$3 ORDER BY effective_revision DESC LIMIT 1`, device, baselineRevision, signingEpoch).Scan(&effectiveRevision)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil, nil
	}
	if err != nil || effectiveRevision <= 0 {
		return nil, nil, ErrPolicyUnavailable
	}
	revision := uint64(effectiveRevision) // #nosec G115 -- checked positive above.
	var received pgtype.Timestamptz
	err = tx.QueryRow(ctx, `SELECT received_at FROM policy_application_acknowledgements WHERE endpoint_id=$1 AND effective_revision=$2 ORDER BY received_at DESC,acknowledgement_id DESC LIMIT 1`, device, effectiveRevision).Scan(&received)
	if errors.Is(err, pgx.ErrNoRows) {
		return &revision, nil, nil
	}
	if err != nil || !received.Valid || received.InfinityModifier != pgtype.Finite {
		return nil, nil, ErrPolicyUnavailable
	}
	acknowledged := received.Time.UTC()
	return &revision, &acknowledged, nil
}

func effectivePolicyExplanationEntries(canonical []byte, source EffectivePolicyExplanationSource) ([]EffectivePolicyExplanationEntry, error) {
	var payload map[string]json.RawMessage
	if err := json.Unmarshal(canonical, &payload); err != nil {
		return nil, ErrPolicyUnavailable
	}
	entries := make([]EffectivePolicyExplanationEntry, 0)
	for _, key := range sortedRawMessageKeys(payload) {
		if key == "schemaRevision" {
			continue
		}
		appendEffectivePolicyExplanationEntries(&entries, key, payload[key], source)
	}
	return entries, nil
}

func appendEffectivePolicyExplanationEntries(entries *[]EffectivePolicyExplanationEntry, path string, raw json.RawMessage, source EffectivePolicyExplanationSource) {
	var object map[string]json.RawMessage
	if json.Unmarshal(raw, &object) == nil && object != nil {
		for _, key := range sortedRawMessageKeys(object) {
			appendEffectivePolicyExplanationEntries(entries, path+"."+key, object[key], source)
		}
		return
	}
	var values []json.RawMessage
	if json.Unmarshal(raw, &values) == nil && values != nil {
		for index, value := range values {
			appendEffectivePolicyExplanationEntries(entries, path+"["+strconv.Itoa(index)+"]", value, source)
		}
		return
	}
	*entries = append(*entries, EffectivePolicyExplanationEntry{Path: path, Value: append(json.RawMessage(nil), raw...), Source: source})
}

func sortedRawMessageKeys(values map[string]json.RawMessage) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}
