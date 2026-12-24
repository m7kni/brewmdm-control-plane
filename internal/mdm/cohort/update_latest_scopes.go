package cohort

import (
	"context"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/softwareupdate"
)

// Both preview and stored resolution use the same live group verdicts as
// workload targeting. Group priority is descending; identical priorities are
// ordered by group UUID, never by mutable names or insertion order.
const latestActiveGroupIDs = `ARRAY(SELECT g.id::text FROM mdm_update_latest_intents i
 JOIN device_groups g ON g.id=CASE WHEN i.group_priority>0 THEN i.role::uuid END
 ORDER BY i.group_priority DESC,g.id)`

const latestCorrelatedAgent = `(SELECT c.agent_device_id FROM mdm_agent_device_correlations c
 WHERE c.device_channel_id=e.device_channel_id AND c.status='verified')`

type latestScopeSelector struct {
	ids   []string
	cache map[string]cachedGroup
}

// winner selects only proven memberships. A device's issued role remains the
// default if no group matches; resolving the winner never tries another intent
// just because the winner cannot identify an installable release.
func (selector *latestScopeSelector) winner(ctx context.Context, tx pgx.Tx, s *Service, id uuid.UUID, agent *uuid.UUID, now time.Time, until *time.Time) (string, error) {
	if len(selector.ids) == 0 {
		return "", nil
	}
	if selector.cache == nil {
		selector.cache = map[string]cachedGroup{}
	}
	device := Device{Groups: map[string]Membership{}}
	bodies := []Body{{Proposal: Proposal{Workload: Workload{IncludeGroups: selector.ids}}}}
	if err := s.groupMemberships(ctx, tx, &device, id, agent, bodies, now, selector.cache, until); err != nil {
		return "", err
	}
	for _, group := range selector.ids {
		if device.Groups[group].Verdict == groups.VerdictTrue {
			return group, nil
		}
	}
	return "", nil
}

// latestDeclarationScope recognises Mac declarations only. The separate iOS
// publication path never participates in a device-group move.
func latestDeclarationScope(identifier string) string {
	if value, ok := strings.CutPrefix(identifier, declarative.CohortUpdateSourcePrefix); ok {
		if scope, _, found := strings.Cut(value, "."); found && scope != softwareupdate.LatestIOSRole && softwareupdate.ValidLatestScope(scope) {
			return scope
		}
	}
	return ""
}

// competingLatestScopes prevents independently published intents from both
// being active during a group move. The prior workload must be withdrawn via
// its existing publication before moving the device. Different releases of
// the same intent keep the existing Apple conflict rules.
func competingLatestScopes(a, b string) bool {
	return a != "" && b != "" && a != b && (softwareupdate.LatestDeviceGroup(a) || softwareupdate.LatestDeviceGroup(b))
}

// applyLatestScope filters a stored publication link through the same selector
// again. A changed priority or group membership must not let a stale link add
// a device to a policy it no longer matches. Newly eligible devices still need
// the existing resolver to add them to the correct stored hardware group.
func (s *Service) applyLatestScope(ctx context.Context, tx pgx.Tx, selector *latestScopeSelector, device *Device, id uuid.UUID, agent *uuid.UUID, bodies []Body, now time.Time, until *time.Time) error {
	winner := ""
	checked := false
	for _, body := range bodies {
		scope := latestDeclarationScope(body.DeclarationIdentifier)
		if scope == "" || len(body.Proposal.IncludeGroups) != 1 {
			continue
		}
		link := body.Proposal.IncludeGroups[0]
		membership := device.Groups[link]
		if membership.Verdict != groups.VerdictTrue {
			continue
		}
		if !checked {
			var err error
			winner, err = selector.winner(ctx, tx, s, id, agent, now, until)
			if err != nil {
				return err
			}
			if winner == "" {
				winner = device.Profile.Role
			}
			checked = true
		}
		if scope != winner {
			membership.Verdict = groups.VerdictFalse
			device.Groups[link] = membership
		}
	}
	return nil
}
