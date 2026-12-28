package httpapi

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	operationcampaign "github.com/m7kni/brewmdm-control-plane/internal/campaign"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
	"github.com/m7kni/brewmdm-control-plane/internal/targetplatform"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

type CampaignOwnerService struct {
	store  *operationcampaign.Store
	groups interface {
		ResolveRevisionTx(context.Context, pgx.Tx, string, uint64) (groups.FrozenRevision, error)
	}
}

var _ OwnerCampaignService = (*CampaignOwnerService)(nil)

func NewOwnerCampaignService(store *operationcampaign.Store, resolver interface {
	ResolveRevisionTx(context.Context, pgx.Tx, string, uint64) (groups.FrozenRevision, error)
}) *CampaignOwnerService {
	return &CampaignOwnerService{store: store, groups: resolver}
}

func (service *CampaignOwnerService) Create(ctx context.Context, session auth.Session, input OwnerCampaignCreate) (OwnerCampaignDetail, error) {
	if service == nil || service.store == nil {
		return OwnerCampaignDetail{}, fmt.Errorf("owner campaign dependency: %w", operationcampaign.ErrUnavailable)
	}
	storeInput, err := ownerCampaignCreateInput(session, input)
	if err != nil {
		return OwnerCampaignDetail{}, err
	}
	var view operationcampaign.View
	if input.TargetGroup == nil {
		view, err = service.store.Create(ctx, storeInput)
	} else if service.groups == nil {
		return OwnerCampaignDetail{}, fmt.Errorf("owner campaign group dependency: %w", operationcampaign.ErrUnavailable)
	} else {
		group := *input.TargetGroup
		view, err = service.store.CreateResolved(ctx, storeInput, func(ctx context.Context, tx pgx.Tx) ([]string, *operationcampaign.GroupProvenance, error) {
			frozen, resolveErr := service.groups.ResolveRevisionTx(ctx, tx, group.GroupID, group.Revision)
			if resolveErr != nil {
				switch {
				case errors.Is(resolveErr, groups.ErrNotFound), errors.Is(resolveErr, groups.ErrInvalid), errors.Is(resolveErr, groups.ErrConflict):
					return nil, nil, operationcampaign.ErrConflict
				default:
					return nil, nil, operationcampaign.ErrUnavailable
				}
			}
			if frozen.GroupID != group.GroupID || frozen.Revision != group.Revision || len(frozen.EndpointIDs) == 0 {
				return nil, nil, operationcampaign.ErrConflict
			}
			return frozen.EndpointIDs, &operationcampaign.GroupProvenance{
				GroupID: frozen.GroupID, Revision: frozen.Revision, Name: frozen.Name, MembershipDigest: frozen.MembershipDigest,
			}, nil
		})
	}
	if err != nil {
		return OwnerCampaignDetail{}, classifyOwnerCampaignError(err)
	}
	return ownerCampaignDetailFromView(view)
}

func (service *CampaignOwnerService) List(ctx context.Context, session auth.Session, cursor string, limit uint64) (OwnerCampaignList, error) {
	if service == nil || service.store == nil {
		return OwnerCampaignList{}, operationcampaign.ErrUnavailable
	}
	rows, err := service.store.List(ctx, session, cursor, limit)
	if err != nil {
		return OwnerCampaignList{}, classifyOwnerCampaignError(err)
	}
	page := OwnerCampaignList{Items: make([]OwnerCampaignSummary, 0, len(rows))}
	for _, row := range rows {
		if uint64(len(page.Items)) == limit {
			page.NextCursor = &page.Items[len(page.Items)-1].CampaignID
			break
		}
		page.Items = append(page.Items, OwnerCampaignSummary{CampaignID: row.ID, State: row.State,
			Operation:    OwnerOperationCommand{Kind: row.Command, Target: OwnerOperationPackage{Kind: row.Kind, Identity: row.Identity}, CaskUpgradePolicy: row.Policy},
			CurrentStage: row.CurrentStage, StageCount: row.StageCount, CreatedAt: row.CreatedAt.Unix()})
	}
	return page, nil
}

func (service *CampaignOwnerService) Read(ctx context.Context, session auth.Session, campaignID string) (OwnerCampaignDetail, error) {
	if service == nil || service.store == nil {
		return OwnerCampaignDetail{}, fmt.Errorf("owner campaign dependency: %w", operationcampaign.ErrUnavailable)
	}
	ownerID, sessionID, err := ownerOperationSessionIDs(session)
	if err != nil {
		return OwnerCampaignDetail{}, ErrOwnerCampaignForbidden
	}
	view, err := service.store.Read(ctx, ownerID, sessionID, campaignID)
	if err != nil {
		return OwnerCampaignDetail{}, classifyOwnerCampaignError(err)
	}
	return ownerCampaignDetailFromView(view)
}

func (service *CampaignOwnerService) Promote(ctx context.Context, session auth.Session, input OwnerCampaignMutation) (OwnerCampaignDetail, error) {
	if service == nil || service.store == nil {
		return OwnerCampaignDetail{}, fmt.Errorf("owner campaign dependency: %w", operationcampaign.ErrUnavailable)
	}
	return service.mutate(ctx, session, input, service.store.Promote)
}

func (service *CampaignOwnerService) Cancel(ctx context.Context, session auth.Session, input OwnerCampaignMutation) (OwnerCampaignDetail, error) {
	if service == nil || service.store == nil {
		return OwnerCampaignDetail{}, fmt.Errorf("owner campaign dependency: %w", operationcampaign.ErrUnavailable)
	}
	return service.mutate(ctx, session, input, service.store.Cancel)
}

func (service *CampaignOwnerService) StopRemaining(ctx context.Context, session auth.Session, input OwnerCampaignMutation) (OwnerCampaignDetail, error) {
	if service == nil || service.store == nil {
		return OwnerCampaignDetail{}, fmt.Errorf("owner campaign dependency: %w", operationcampaign.ErrUnavailable)
	}
	return service.mutate(ctx, session, input, service.store.StopRemaining)
}

func (service *CampaignOwnerService) mutate(ctx context.Context, session auth.Session, input OwnerCampaignMutation, mutation func(context.Context, operationcampaign.MutationInput) (operationcampaign.View, error)) (OwnerCampaignDetail, error) {
	if service == nil || service.store == nil || mutation == nil {
		return OwnerCampaignDetail{}, fmt.Errorf("owner campaign dependency: %w", operationcampaign.ErrUnavailable)
	}
	ownerID, sessionID, err := ownerOperationSessionIDs(session)
	if err != nil {
		return OwnerCampaignDetail{}, ErrOwnerCampaignForbidden
	}
	view, err := mutation(ctx, operationcampaign.MutationInput{
		OwnerUserID: ownerID, SessionID: sessionID, Agent: ownerOperationAgent(session), CampaignID: input.CampaignID,
		IdempotencyDigest: append([]byte(nil), input.IdempotencyDigest...), RequestFingerprint: append([]byte(nil), input.RequestFingerprint...),
	})
	if err != nil {
		return OwnerCampaignDetail{}, classifyOwnerCampaignError(err)
	}
	return ownerCampaignDetailFromView(view)
}

func ownerCampaignCreateInput(session auth.Session, input OwnerCampaignCreate) (operationcampaign.CreateInput, error) {
	ownerID, sessionID, err := ownerOperationSessionIDs(session)
	if err != nil {
		return operationcampaign.CreateInput{}, ErrOwnerCampaignForbidden
	}
	operation, target, err := ownerOperationProtocolTarget(input.Command, input.Target, input.CaskUpgradePolicy)
	if err != nil {
		return operationcampaign.CreateInput{}, ErrOwnerCampaignInvalid
	}
	return operationcampaign.CreateInput{
		OwnerUserID: ownerID, SessionID: sessionID, Agent: ownerOperationAgent(session),
		IdempotencyDigest: append([]byte(nil), input.IdempotencyDigest...), RequestFingerprint: append([]byte(nil), input.RequestFingerprint...),
		Operation: operation, Target: target, CaskUpgradePolicy: input.CaskUpgradePolicy,
		TargetEndpointIDs:          append([]string(nil), input.TargetEndpointIDs...),
		CumulativeStageBasisPoints: append([]uint64(nil), input.CumulativeStageBasisPoints...),
	}, nil
}

func ownerCampaignDetailFromView(view operationcampaign.View) (OwnerCampaignDetail, error) {
	commandKind, err := ownerOperationHTTPCommand(view.Operation)
	if err != nil || view.CreatedAt.Unix() < 0 || view.UpdatedAt.Unix() < 0 {
		return OwnerCampaignDetail{}, fmt.Errorf("owner campaign projection: %w", operationcampaign.ErrUnavailable)
	}
	result := OwnerCampaignDetail{
		filtered:      view.Filtered,
		SchemaVersion: int(protocol.OperationCampaignV1FormatVersion), CampaignID: view.CampaignID, State: view.State,
		Operation:    OwnerOperationCommand{Kind: commandKind, Target: OwnerOperationPackage{Kind: string(view.Package.Kind), Identity: view.Package.Identity}, CaskUpgradePolicy: view.CaskUpgradePolicy},
		CurrentStage: view.CurrentStage, CreatedAt: view.CreatedAt.Unix(), UpdatedAt: view.UpdatedAt.Unix(),
		Stages: make([]OwnerCampaignStage, 0, len(view.Stages)), Targets: make([]OwnerCampaignTarget, 0, len(view.Targets)), Children: make([]OwnerCampaignChild, 0, len(view.Children)),
		TargetCounts: OwnerCampaignTargetCounts{
			Pending: view.Counts.Pending, Queued: view.Counts.Queued, Offered: view.Counts.Offered,
			Acknowledged: view.Counts.Acknowledged, Running: view.Counts.Running, Succeeded: view.Counts.Succeeded,
			Failed: view.Counts.Failed, Cancelled: view.Counts.Cancelled, Expired: view.Counts.Expired,
			TargetAuthorityRevoked: view.Counts.AuthorityRevoked,
		},
		LeftOut: view.LeftOut,
	}
	for _, stage := range view.Stages {
		result.Stages = append(result.Stages, OwnerCampaignStage{Number: stage.Number, CumulativeBasisPoints: stage.CumulativeBasisPoints, StartTarget: stage.StartTarget, EndTarget: stage.EndTarget})
	}
	for _, target := range view.Targets {
		result.Targets = append(result.Targets, OwnerCampaignTarget{EndpointID: target.EndpointID, Ordinal: target.Ordinal, StageNumber: target.StageNumber})
	}
	for _, child := range view.Children {
		state, err := ownerOperationAggregateState(child.Counts)
		if err != nil {
			return OwnerCampaignDetail{}, operationcampaign.ErrUnavailable
		}
		result.Children = append(result.Children, OwnerCampaignChild{
			StageNumber: child.StageNumber, BatchNumber: child.BatchNumber, OperationID: child.OperationID,
			State: state, TargetCounts: ownerOperationTargetCounts(child.Counts),
		})
	}
	if view.Group != nil {
		result.TargetGroup = &OwnerOperationGroupProvenance{GroupID: view.Group.GroupID, Revision: view.Group.Revision, Name: view.Group.Name, MembershipDigest: view.Group.MembershipDigest, SkippedTargets: view.Group.Skipped}
	}
	return result, nil
}

func classifyOwnerCampaignError(err error) error {
	switch {
	case errors.Is(err, targetplatform.ErrLinux):
		return fmt.Errorf("%w: %w", ErrOwnerCampaignConflict, targetplatform.ErrLinux)
	case errors.Is(err, policy.ErrPolicyKeyLost):
		return policy.ErrPolicyKeyLost
	case errors.Is(err, operationcampaign.ErrForbidden):
		return ErrOwnerCampaignForbidden
	case errors.Is(err, operationcampaign.ErrNotFound):
		return ErrOwnerCampaignNotFound
	case errors.Is(err, operationcampaign.ErrInvalid):
		return ErrOwnerCampaignInvalid
	case errors.Is(err, operationcampaign.ErrConflict):
		return ErrOwnerCampaignConflict
	default:
		return fmt.Errorf("owner campaign store dependency: %w", err)
	}
}
