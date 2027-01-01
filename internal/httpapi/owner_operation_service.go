package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/command"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	policyservice "github.com/m7kni/brewmdm-control-plane/internal/policy"
	"github.com/m7kni/brewmdm-control-plane/internal/policyname"
	"github.com/m7kni/brewmdm-control-plane/internal/targetplatform"
)

// CommandOwnerOperationService is the sole HTTP projection of the typed
// command store. The store, rather than browser session claims, establishes
// Owner authority inside every command transaction.
type CommandOwnerOperationService struct {
	store     *command.Store
	pageItems uint64
	groups    interface {
		ResolveRevisionTx(context.Context, pgx.Tx, string, uint64) (groups.FrozenRevision, error)
	}
}

var _ OwnerOperationService = (*CommandOwnerOperationService)(nil)

func NewOwnerOperationService(store *command.Store, pageItems uint64) *CommandOwnerOperationService {
	return &CommandOwnerOperationService{store: store, pageItems: pageItems}
}

func NewOwnerOperationServiceWithGroups(store *command.Store, pageItems uint64, resolver interface {
	ResolveRevisionTx(context.Context, pgx.Tx, string, uint64) (groups.FrozenRevision, error)
}) *CommandOwnerOperationService {
	return &CommandOwnerOperationService{store: store, pageItems: pageItems, groups: resolver}
}

func (service *CommandOwnerOperationService) Create(ctx context.Context, session auth.Session, input OwnerOperationCreate) (OwnerOperationDetail, error) {
	if service == nil || service.store == nil {
		return OwnerOperationDetail{}, command.ErrUnavailable
	}
	commandInput, err := ownerOperationCreateInput(session, input)
	if err != nil {
		return OwnerOperationDetail{}, err
	}
	var result command.CreateResult
	if input.TargetGroup == nil {
		result, err = service.store.Create(ctx, commandInput)
	} else if service.groups == nil {
		return OwnerOperationDetail{}, command.ErrUnavailable
	} else {
		group := *input.TargetGroup
		result, err = service.store.CreateResolved(ctx, commandInput, func(ctx context.Context, tx pgx.Tx) ([]string, *command.GroupProvenance, error) {
			frozen, resolveErr := service.groups.ResolveRevisionTx(ctx, tx, group.GroupID, group.Revision)
			if resolveErr != nil {
				switch {
				case errors.Is(resolveErr, groups.ErrNotFound), errors.Is(resolveErr, groups.ErrInvalid), errors.Is(resolveErr, groups.ErrConflict):
					return nil, nil, command.ErrConflict
				default:
					return nil, nil, command.ErrUnavailable
				}
			}
			if frozen.GroupID != group.GroupID || frozen.Revision != group.Revision || len(frozen.EndpointIDs) == 0 {
				return nil, nil, command.ErrConflict
			}
			return frozen.EndpointIDs, &command.GroupProvenance{GroupID: frozen.GroupID, Revision: frozen.Revision, Name: frozen.Name, MembershipDigest: frozen.MembershipDigest}, nil
		})
	}
	if err != nil {
		return OwnerOperationDetail{}, classifyOwnerOperationCommandError(err)
	}
	detail, err := ownerOperationDetailFromCreateResult(result, service.pageItems)
	if err != nil {
		return OwnerOperationDetail{}, err
	}
	return detail, nil
}

// RemediateForbidden atomically revalidates the current signed policy and
// current installed-package observation before creating one ordinary uninstall.
func (service *CommandOwnerOperationService) RemediateForbidden(ctx context.Context, session auth.Session, input OwnerOperationCreate) (OwnerOperationDetail, error) {
	if service == nil || service.store == nil || input.Command != "homebrew-uninstall" || len(input.TargetEndpointIDs) == 0 || input.TargetGroup != nil {
		return OwnerOperationDetail{}, ErrOwnerOperationInvalid
	}
	commandInput, err := ownerOperationCreateInput(session, input)
	if err != nil {
		return OwnerOperationDetail{}, err
	}
	result, err := service.store.CreateRevalidated(ctx, commandInput, func(ctx context.Context, tx pgx.Tx, _ command.RevalidationCoordinates) error {
		endpointIDs := append([]string(nil), input.TargetEndpointIDs...)
		parsed := make([]uuid.UUID, 0, len(endpointIDs))
		seen := map[uuid.UUID]struct{}{}
		for _, endpointID := range endpointIDs {
			id, parseErr := canonicalid.Read(endpointID)
			if parseErr != nil {
				return command.ErrInvalid
			}
			if _, duplicate := seen[id]; duplicate {
				return command.ErrInvalid
			}
			seen[id] = struct{}{}
			parsed = append(parsed, id)
		}
		rows, err := tx.Query(ctx, `SELECT head.device_id
			FROM device_homebrew_inventory_heads AS head
			WHERE head.device_id=ANY($1::uuid[]) ORDER BY head.device_id FOR SHARE`, parsed)
		if err != nil {
			return command.ErrUnavailable
		}
		lockedHeads := 0
		for rows.Next() {
			lockedHeads++
		}
		rows.Close()
		if rows.Err() != nil || lockedHeads != len(parsed) {
			return command.ErrConflict
		}
		// The store leaves these Macs out too, and refuses when none remain.
		parsed, _, err = service.store.LeaveOutLostKeyMacs(ctx, tx, parsed)
		if err != nil {
			return command.ErrUnavailable
		}
		return requireForbiddenInstalled(ctx, tx, parsed, input.Target)
	})
	if err != nil {
		return OwnerOperationDetail{}, classifyOwnerOperationCommandError(err)
	}
	return ownerOperationDetailFromCreateResult(result, service.pageItems)
}

// requireForbiddenInstalled refuses unless every Mac still reports the package
// and the policy that it follows forbids it. Its statements do not grow with
// the number of Macs.
func requireForbiddenInstalled(ctx context.Context, tx pgx.Tx, endpointIDs []uuid.UUID, target OwnerOperationPackage) error {
	if len(endpointIDs) == 0 {
		// Every Mac was left out, so creating the operation refuses.
		return nil
	}
	coordinates, err := policyservice.LockSelectedCoordinatesMany(ctx, tx, endpointIDs)
	if err != nil || len(coordinates) != len(endpointIDs) {
		return command.ErrConflict
	}
	revisions, epochs := make([]int64, len(endpointIDs)), make([]int64, len(endpointIDs))
	for index, endpointID := range endpointIDs {
		revisions[index], epochs[index] = coordinates[endpointID].BaselineRevision, coordinates[endpointID].SigningEpoch
	}
	// The package rows are locked in device order.
	rows, err := tx.Query(ctx, `SELECT found.baseline_revision FROM (
			SELECT * FROM unnest($1::uuid[],$2::bigint[],$3::bigint[]) AS listed(device_id,baseline_revision,signing_epoch) ORDER BY device_id
		) AS wanted
		CROSS JOIN LATERAL (
			SELECT bundle.baseline_revision FROM device_homebrew_inventory_current_packages AS package
			JOIN policy_effective_bundles AS bundle
			  ON bundle.device_id=package.device_id
			 AND bundle.baseline_revision=wanted.baseline_revision
			 AND bundle.signing_epoch=wanted.signing_epoch
			WHERE package.device_id=wanted.device_id AND package.kind=$4
			AND CASE WHEN package.tap_key='' THEN package.token ELSE package.tap_key || '/' || package.token END=$5
			ORDER BY bundle.effective_revision DESC LIMIT 1
			FOR SHARE OF package
		) AS found`, endpointIDs, revisions, epochs, target.Kind, target.Identity)
	if err != nil {
		return command.ErrUnavailable
	}
	followed, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	if err != nil {
		return command.ErrUnavailable
	}
	if len(followed) != len(endpointIDs) {
		return command.ErrConflict
	}
	slices.Sort(followed)
	rows, err = tx.Query(ctx, `SELECT canonical_payload FROM policy_baselines WHERE revision=ANY($1::bigint[])`, slices.Compact(followed))
	if err != nil {
		return command.ErrUnavailable
	}
	payloads, err := pgx.CollectRows(rows, pgx.RowTo[[]byte])
	if err != nil || len(payloads) == 0 {
		return command.ErrUnavailable
	}
	forbidden := protocol.EffectivePolicyBundleV2PackageReference{Kind: protocol.EffectivePolicyBundleV2PackageReferenceKind(target.Kind), Identity: target.Identity}
	for _, canonical := range payloads {
		var payload protocol.EffectivePolicyPayloadV2
		if json.Unmarshal(canonical, &payload) != nil {
			return command.ErrUnavailable
		}
		// Inventory has the name Homebrew reports; the stored rule may not.
		payload, _ = policyname.Stored(payload)
		if payload.ForbiddenPackages == nil || !slices.Contains(*payload.ForbiddenPackages, forbidden) {
			return command.ErrConflict
		}
	}
	return nil
}

func (service *CommandOwnerOperationService) List(ctx context.Context, session auth.Session, filter OwnerOperationListFilter) (OwnerOperationList, error) {
	if service == nil || service.store == nil {
		return OwnerOperationList{}, command.ErrUnavailable
	}
	ownerID, sessionID, err := ownerOperationSessionIDs(session)
	if err != nil {
		return OwnerOperationList{}, err
	}
	result, err := service.store.List(ctx, command.ListInput{
		OwnerUserID: ownerID, SessionID: sessionID, BeforeOperationID: filter.Cursor,
		PageItems: service.pageItems,
		Filter:    command.ListFilter{State: filter.State, EndpointID: filter.EndpointID, From: filter.From, To: filter.To, CompletedBy: filter.CompletedBy, Search: filter.Search, Sort: command.OperationListSort(filter.Sort), Direction: command.OperationSortDirection(filter.Direction)},
	})
	if err != nil {
		return OwnerOperationList{}, classifyOwnerOperationCommandError(err)
	}
	items := make([]OwnerOperationSummary, 0, len(result.Operations))
	for _, view := range result.Operations {
		summary, err := ownerOperationSummaryFromView(view)
		if err != nil {
			return OwnerOperationList{}, err
		}
		items = append(items, summary)
	}
	var next *string
	if result.NextOperationID != nil {
		value := *result.NextOperationID
		next = &value
	}
	return OwnerOperationList{ClosedTaps: result.ClosedTaps, SchemaVersion: int(protocol.OperationCommandFormatVersion), Items: items, NextCursor: next}, nil
}

func (service *CommandOwnerOperationService) Read(ctx context.Context, session auth.Session, operationID string, targets OwnerOperationTargetListFilter) (OwnerOperationDetail, error) {
	if service == nil || service.store == nil {
		return OwnerOperationDetail{}, command.ErrUnavailable
	}
	ownerID, sessionID, err := ownerOperationSessionIDs(session)
	if err != nil {
		return OwnerOperationDetail{}, err
	}
	view, err := service.store.Read(ctx, command.ReadInput{OwnerUserID: ownerID, SessionID: sessionID, OperationID: operationID, PageItems: service.pageItems, Targets: command.TargetListFilter{Search: targets.Search, State: targets.State, TerminalDisposition: targets.TerminalDisposition, Sort: command.OperationTargetListSort(targets.Sort), Direction: command.OperationSortDirection(targets.Direction), Cursor: targets.Cursor}})
	if err != nil {
		return OwnerOperationDetail{}, classifyOwnerOperationCommandError(err)
	}
	detail, err := ownerOperationDetailFromView(view)
	if err != nil {
		return OwnerOperationDetail{}, err
	}
	return detail, nil
}

func (service *CommandOwnerOperationService) Cancel(ctx context.Context, session auth.Session, input OwnerOperationCancel) (OwnerOperationDetail, error) {
	if service == nil || service.store == nil {
		return OwnerOperationDetail{}, command.ErrUnavailable
	}
	commandInput, err := ownerOperationCancelInput(session, input)
	if err != nil {
		return OwnerOperationDetail{}, err
	}
	if _, err := service.store.Cancel(ctx, commandInput); err != nil {
		return OwnerOperationDetail{}, classifyOwnerOperationCommandError(err)
	}
	readCtx, readSession := ownerOperationReadContext(ctx, session)
	return service.Read(readCtx, readSession, input.OperationID, OwnerOperationTargetListFilter{})
}

// ownerOperationAgent returns the admitted agent grant that issues a write in
// place of a browser session, or nil.
func ownerOperationAgent(session auth.Session) *auth.Session {
	if session.AgentGrant == nil {
		return nil
	}
	return &session
}

// ownerOperationReadContext lets a write that returns a fresh read of its
// result re-check the same admitted use for operations.read.
func ownerOperationReadContext(ctx context.Context, session auth.Session) (context.Context, auth.Session) {
	if session.AgentGrant == nil {
		return ctx, session
	}
	grant := *session.AgentGrant
	grant.Capability = authz.OperationsRead
	session.AgentGrant = &grant
	return auth.WithAdmittedAgent(ctx, session), session
}

func ownerOperationCreateInput(session auth.Session, input OwnerOperationCreate) (command.CreateInput, error) {
	ownerID, sessionID, err := ownerOperationSessionIDs(session)
	if err != nil {
		return command.CreateInput{}, err
	}
	operation, target, err := ownerOperationProtocolTarget(input.Command, input.Target, input.CaskUpgradePolicy)
	if err != nil {
		return command.CreateInput{}, err
	}
	return command.CreateInput{
		OwnerUserID:        ownerID,
		SessionID:          sessionID,
		Agent:              ownerOperationAgent(session),
		IdempotencyDigest:  append([]byte(nil), input.IdempotencyDigest...),
		RequestFingerprint: append([]byte(nil), input.RequestFingerprint...),
		Operation:          operation,
		Target:             target,
		CaskUpgradePolicy:  input.CaskUpgradePolicy,
		TargetEndpointIDs:  append([]string(nil), input.TargetEndpointIDs...),
	}, nil
}

func ownerOperationCancelInput(session auth.Session, input OwnerOperationCancel) (command.CancelInput, error) {
	ownerID, sessionID, err := ownerOperationSessionIDs(session)
	if err != nil {
		return command.CancelInput{}, err
	}
	return command.CancelInput{
		OwnerUserID:        ownerID,
		SessionID:          sessionID,
		Agent:              ownerOperationAgent(session),
		OperationID:        input.OperationID,
		IdempotencyDigest:  append([]byte(nil), input.IdempotencyDigest...),
		RequestFingerprint: append([]byte(nil), input.RequestFingerprint...),
	}, nil
}

func ownerOperationSessionIDs(session auth.Session) (string, string, error) {
	if session.AgentGrant != nil {
		// A delegated read carries no session ID: the stores recover the
		// admitted grant from the context (auth.ReadActor).
		if session.ID != "" || session.Scope != "" {
			return "", "", ErrOwnerOperationForbidden
		}
		return session.UserID, "", nil
	}
	if session.Scope != auth.GeneralSession {
		return "", "", ErrOwnerOperationForbidden
	}
	return session.UserID, session.ID, nil
}

func ownerOperationProtocolTarget(commandKind string, value OwnerOperationPackage, caskUpgradePolicy *protocol.HomebrewCaskUpgradePolicyV1) (protocol.HomebrewPolicyOperationV1, protocol.HomebrewPackageReferenceV1, error) {
	var operation protocol.HomebrewPolicyOperationV1
	switch commandKind {
	case "homebrew-install":
		operation = protocol.HomebrewPolicyOperationV1Install
	case "homebrew-upgrade":
		operation = protocol.HomebrewPolicyOperationV1Upgrade
	case "homebrew-uninstall":
		operation = protocol.HomebrewPolicyOperationV1Uninstall
	default:
		return "", protocol.HomebrewPackageReferenceV1{}, ErrOwnerOperationInvalid
	}
	var kind protocol.HomebrewPackageKindV1
	switch value.Kind {
	case string(protocol.HomebrewPackageKindV1Formula):
		kind = protocol.HomebrewPackageKindV1Formula
	case string(protocol.HomebrewPackageKindV1Cask):
		kind = protocol.HomebrewPackageKindV1Cask
	default:
		return "", protocol.HomebrewPackageReferenceV1{}, ErrOwnerOperationInvalid
	}
	if !validOwnerOperationCommandWithCaskUpgradePolicy(commandKind, value, caskUpgradePolicy, math.MaxUint64) {
		return "", protocol.HomebrewPackageReferenceV1{}, ErrOwnerOperationInvalid
	}
	return operation, protocol.HomebrewPackageReferenceV1{Kind: kind, Identity: value.Identity}, nil
}

func ownerOperationDetailFromCreateResult(result command.CreateResult, pageItems uint64) (OwnerOperationDetail, error) {
	view := command.OperationView{Request: result.Request, Counts: command.TargetCounts{Queued: int64(len(result.Targets))}, Group: result.Group}
	view.Targets = make([]command.TargetView, 0, len(result.Targets))
	for _, target := range result.Targets {
		view.Targets = append(view.Targets, command.TargetView{EndpointID: target.TargetBinding.EndpointID, State: command.TargetQueued})
	}
	if err := command.PageOperationTargets(&view, command.TargetListFilter{}, pageItems); err != nil {
		return OwnerOperationDetail{}, err
	}
	detail, err := ownerOperationDetailFromView(view)
	detail.LeftOut = result.LeftOut
	return detail, err
}

func ownerOperationDetailFromView(view command.OperationView) (OwnerOperationDetail, error) {
	summary, err := ownerOperationSummaryFromView(view)
	if err != nil {
		return OwnerOperationDetail{}, err
	}
	targets := make([]OwnerOperationTarget, 0, len(view.Targets))
	for _, target := range view.Targets {
		mapped, err := ownerOperationTargetFromView(target)
		if err != nil {
			return OwnerOperationDetail{}, err
		}
		targets = append(targets, mapped)
	}
	var next *string
	if view.NextTargetCursor != nil {
		value := *view.NextTargetCursor
		next = &value
	}
	return OwnerOperationDetail{OwnerOperationSummary: summary, FailureGroups: view.FailureGroups, Targets: targets, NextCursor: next}, nil
}

func ownerOperationSummaryFromView(view command.OperationView) (OwnerOperationSummary, error) {
	commandKind, err := ownerOperationHTTPCommand(view.Request.Operation)
	if err != nil {
		return OwnerOperationSummary{}, err
	}
	if view.Request.CreatedAt > uint64(^uint64(0)>>1) {
		return OwnerOperationSummary{}, command.ErrUnavailable
	}
	state, err := ownerOperationAggregateState(view.Counts)
	if err != nil {
		return OwnerOperationSummary{}, err
	}
	return OwnerOperationSummary{
		SchemaVersion:        int(protocol.OperationCommandFormatVersion),
		OperationID:          view.Request.OperationID,
		Operation:            OwnerOperationCommand{Kind: commandKind, Target: OwnerOperationPackage{Kind: string(view.Request.Target.Kind), Identity: view.Request.Target.Identity}, CaskUpgradePolicy: view.Request.CaskUpgradePolicy},
		CreatedAt:            int64(view.Request.CreatedAt),
		Creator:              view.Request.Creator,
		TargetSnapshotDigest: view.Request.TargetSnapshotDigest,
		TargetGroup:          ownerOperationGroupFromView(view.Group),
		Campaign:             ownerOperationCampaignFromView(view.Campaign),
		State:                state,
		TargetCounts:         ownerOperationTargetCounts(view.Counts),
	}, nil
}

func ownerOperationTargetCounts(counts command.TargetCounts) OwnerOperationTargetCounts {
	return OwnerOperationTargetCounts{
		Queued: counts.Queued, Offered: counts.Offered, Acknowledged: counts.Acknowledged, Running: counts.Running,
		Succeeded: counts.Succeeded, Failed: counts.Failed, Cancelled: counts.Cancelled, Expired: counts.Expired,
		TargetAuthorityRevoked: counts.AuthorityRevoked,
	}
}

func ownerOperationCampaignFromView(value *command.CampaignChild) *OwnerOperationCampaignChild {
	if value == nil {
		return nil
	}
	return &OwnerOperationCampaignChild{CampaignID: value.CampaignID, StageNumber: value.StageNumber, BatchNumber: value.BatchNumber}
}

func ownerOperationGroupFromView(value *command.GroupProvenance) *OwnerOperationGroupProvenance {
	if value == nil {
		return nil
	}
	return &OwnerOperationGroupProvenance{GroupID: value.GroupID, Revision: value.Revision, Name: value.Name, MembershipDigest: value.MembershipDigest, SkippedTargets: value.Skipped}
}

func ownerOperationTargetFromView(target command.TargetView) (OwnerOperationTarget, error) {
	result := OwnerOperationTarget{
		EndpointID: target.EndpointID, State: string(target.State), AttemptCount: target.AttemptCount,
		OfferBlockReason: target.OfferBlockReason, FailureCause: target.FailureCause,
		EndpointName:         target.EndpointName,
		InitialQueueEvidence: ownerOperationEvidence(target.InitialQueuedAt, operationQueueEvidenceSource),
		AcceptanceEvidence:   ownerOperationEvidence(target.AcknowledgedAt, operationAcceptanceEvidenceSource),
		TerminalEvidence:     ownerOperationEvidence(target.TerminalAt, operationTerminalEvidenceSource),
	}
	if target.TerminalDisposition != nil {
		value := *target.TerminalDisposition
		result.TerminalDisposition = &value
	}
	if target.Manifest != nil {
		if target.Manifest.RedactedBytes > uint64(^uint64(0)>>1) {
			return OwnerOperationTarget{}, command.ErrUnavailable
		}
		manifestDigest, err := protocol.HashOperationV1(*target.Manifest)
		if err != nil {
			return OwnerOperationTarget{}, command.ErrUnavailable
		}
		result.OutputManifest = &OwnerOperationOutputManifest{
			Disposition: target.Manifest.Disposition, ChunkCount: int64(len(target.Manifest.ChunkDigests)),
			RedactedBytes: int64(target.Manifest.RedactedBytes), Truncated: target.Manifest.Truncated, Digest: protocol.EncodeOperationDigestV1(manifestDigest),
		}
	}
	if target.OutputSummary != nil {
		result.OutputSummary = &OwnerOperationOutputSummary{
			StdoutCategories: append([]string{}, target.OutputSummary.StdoutCategories...),
			StderrCategories: append([]string{}, target.OutputSummary.StderrCategories...),
			Termination:      target.OutputSummary.Termination,
		}
	}
	return result, nil
}

func ownerOperationEvidence(at time.Time, source string) *OwnerOperationTransitionEvidence {
	if at.IsZero() || at.Unix() < 0 {
		return nil
	}
	return &OwnerOperationTransitionEvidence{At: at.Unix(), Source: source}
}

func ownerOperationHTTPCommand(value protocol.HomebrewPolicyOperationV1) (string, error) {
	switch value {
	case protocol.HomebrewPolicyOperationV1Install:
		return "homebrew-install", nil
	case protocol.HomebrewPolicyOperationV1Upgrade:
		return "homebrew-upgrade", nil
	case protocol.HomebrewPolicyOperationV1Uninstall:
		return "homebrew-uninstall", nil
	default:
		return "", command.ErrUnavailable
	}
}

func ownerOperationAggregateState(counts command.TargetCounts) (string, error) {
	values := []int64{counts.Queued, counts.Offered, counts.Acknowledged, counts.Running, counts.Succeeded, counts.Failed, counts.Cancelled, counts.Expired, counts.AuthorityRevoked}
	var total, terminal int64
	for _, value := range values {
		if value < 0 || uint64(value) > protocol.OperationCommandOperationTargets {
			return "", command.ErrUnavailable
		}
		total += value
	}
	if total == 0 || uint64(total) > protocol.OperationCommandOperationTargets {
		return "", command.ErrUnavailable
	}
	terminal = counts.Succeeded + counts.Failed + counts.Cancelled + counts.Expired + counts.AuthorityRevoked
	if terminal != total {
		return "active", nil
	}
	if counts.Cancelled == total {
		return "cancelled", nil
	}
	return "terminal", nil
}

func classifyOwnerOperationCommandError(err error) error {
	switch {
	case errors.Is(err, targetplatform.ErrLinux):
		return fmt.Errorf("%w: %w", ErrOwnerOperationConflict, targetplatform.ErrLinux)
	case errors.Is(err, policyservice.ErrPolicyKeyLost):
		return policyservice.ErrPolicyKeyLost
	case errors.Is(err, command.ErrForbidden):
		return ErrOwnerOperationForbidden
	case errors.Is(err, command.ErrUnauthorized), errors.Is(err, command.ErrNotFound):
		return ErrOwnerOperationNotFound
	case errors.Is(err, command.ErrInvalid):
		return ErrOwnerOperationInvalid
	case errors.Is(err, command.ErrLinuxBottle):
		return command.ErrLinuxBottle
	case errors.Is(err, command.ErrVersionCeiling):
		return ErrOwnerOperationVersionCeiling
	case errors.Is(err, command.ErrConflict):
		return ErrOwnerOperationConflict
	default:
		return fmt.Errorf("owner operation command dependency: %w", err)
	}
}
