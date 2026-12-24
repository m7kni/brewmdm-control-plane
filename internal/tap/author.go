package tap

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
)

type immutableGroupResolver interface {
	ResolveRevisionTx(context.Context, pgx.Tx, string, uint64) (groups.FrozenRevision, error)
}

// AuthoringService binds the public Owner adapter to immutable group
// resolution without moving either authority decision outside Store's
// transaction.
type AuthoringService struct {
	store  *Store
	groups immutableGroupResolver
}

func NewAuthoringService(store *Store, resolver immutableGroupResolver) (*AuthoringService, error) {
	if store == nil || resolver == nil {
		return nil, ErrUnavailable
	}
	return &AuthoringService{store: store, groups: resolver}, nil
}

func (service *AuthoringService) Create(ctx context.Context, input AuthorInput) (Operation, error) {
	if service == nil || service.store == nil || service.groups == nil || ctx == nil {
		return Operation{}, ErrUnavailable
	}
	create := CreateInput{
		OwnerUserID: input.OwnerUserID, SessionID: input.SessionID, Agent: input.Agent,
		IdempotencyDigest: append([]byte(nil), input.IdempotencyDigest...), RequestFingerprint: append([]byte(nil), input.RequestFingerprint...),
		TapName: input.TapName, GitRemoteURL: input.GitRemoteURL,
		TargetEndpointIDs: append([]string(nil), input.TargetEndpointIDs...),
	}
	if input.TargetGroup == nil {
		return service.store.Create(ctx, create)
	}
	if len(input.TargetEndpointIDs) != 0 || input.TargetGroup.GroupID == "" || input.TargetGroup.Revision == 0 {
		return Operation{}, ErrInvalid
	}
	target := *input.TargetGroup
	return service.store.CreateResolved(ctx, create, func(ctx context.Context, tx pgx.Tx) ([]string, *GroupProvenance, error) {
		frozen, err := service.groups.ResolveRevisionTx(ctx, tx, target.GroupID, target.Revision)
		if err != nil {
			switch {
			case errors.Is(err, groups.ErrInvalid):
				return nil, nil, ErrInvalid
			case errors.Is(err, groups.ErrNotFound):
				return nil, nil, ErrNotFound
			case errors.Is(err, groups.ErrConflict):
				return nil, nil, ErrConflict
			default:
				return nil, nil, ErrUnavailable
			}
		}
		if frozen.GroupID != target.GroupID || frozen.Revision != target.Revision || len(frozen.EndpointIDs) == 0 {
			return nil, nil, ErrConflict
		}
		return frozen.EndpointIDs, &GroupProvenance{
			GroupID: frozen.GroupID, Revision: frozen.Revision, Name: frozen.Name,
			MembershipDigest: frozen.MembershipDigest,
		}, nil
	})
}
