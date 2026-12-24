package pkgcatalogue

import (
	"context"
	"maps"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/flatpkg"
)

// TeamSource returns the Owner's approved publisher teams at the moment
// admission applies them, so a change in Settings needs no restart.
type TeamSource func(context.Context) ([]string, error)

// SetOwnerPublisherTeams adds the teams source returns, each time admission
// applies its policy, to the teams the policy was enabled with. A failed read
// or a malformed entry adds nothing: admission then trusts the enabled teams
// only, never more.
func (s *Service) SetOwnerPublisherTeams(source TeamSource) {
	s.ownerTeams = source
}

// currentPolicy is the enabled policy with the Owner's teams added.
func (s *Service) currentPolicy(ctx context.Context) (policy flatpkg.TrustPolicy) {
	policy = s.policy
	if s.ownerTeams == nil || ctx == nil {
		return policy
	}
	extra, err := s.ownerTeams(ctx)
	if err != nil || len(extra) == 0 {
		return policy
	}
	teams := maps.Clone(policy.Teams)
	if teams == nil {
		teams = map[string]bool{}
	}
	for _, team := range extra {
		if teamPattern.MatchString(team) {
			teams[team] = true
		}
	}
	policy.Teams = teams
	return policy
}
