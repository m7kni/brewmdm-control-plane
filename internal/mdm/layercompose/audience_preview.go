package layercompose

import (
	"context"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
)

type profilePreviewMember struct {
	target      schema.Target
	platform    string
	persistable bool
}

// readProfilePreviewAudience selects fresh routes; removal previews instead
// qualify each delivery's persisted route.
func (a *Authoring) readProfilePreviewAudience(ctx context.Context, tx pgx.Tx, ids []uuid.UUID) (map[uuid.UUID]profilePreviewMember, error) {
	inputs, err := profiles.ReadLayerRouteInputsManyTx(ctx, tx, ids, a.routing)
	if err != nil {
		return nil, err
	}
	routes := make([]profiles.StandingProfileRoute, 0, len(inputs))
	members := make(map[uuid.UUID]profilePreviewMember, len(inputs))
	for _, id := range ids {
		input, ok := inputs[id]
		if !ok {
			continue
		}
		decision, err := profiles.SelectRoute(input)
		if err != nil {
			return nil, err
		}
		routes = append(routes, profiles.StandingProfileRoute{EnrolmentID: id, Route: decision.Route})
		members[id] = profilePreviewMember{target: input.Target, persistable: decision.Persistable}
	}
	platforms, err := profiles.StandingProfilePlatformsManyTx(ctx, tx, inputs, routes)
	if err != nil {
		return nil, err
	}
	for route, platform := range platforms {
		member := members[route.EnrolmentID]
		member.platform = platform
		members[route.EnrolmentID] = member
	}
	return members, nil
}
