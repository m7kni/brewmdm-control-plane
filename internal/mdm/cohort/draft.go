package cohort

import (
	"context"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layerread"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/settingoverlap"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// Draft contains schema keys only. Changed describes unsaved edits relative
// to the editor's loaded version. It never confers publication authority.
type Draft struct {
	Identifier  string   `json:"identifier"`
	PayloadType string   `json:"payloadType"`
	Keys        []string `json:"keys"`
	Changed     bool     `json:"changed"`
}
type Impact struct {
	Targets []ImpactTarget `json:"targets"`
	Partial bool           `json:"partial"`
}
type ImpactTarget struct {
	ID       string   `json:"id"`
	Delta    Delta    `json:"delta"`
	Reason   string   `json:"reason"`
	Overlaps []string `json:"overlaps"`
}

func (s *Service) DraftImpact(ctx context.Context, session auth.Session, request Request, draft Draft) (Impact, error) {
	if len(request.Workloads) != 1 || validateRequest(request, s.limits) != nil || draft.PayloadType == "" || uint64(len(draft.Keys)) > s.limits.Rules {
		return Impact{}, ErrInvalid
	}
	proposal := request.Workloads[0]
	if proposal.Kind == AppWorkload || isIOSUpdate(proposal.Workload) {
		return Impact{}, ErrInvalid
	}
	user, id, err := sessionIDs(session)
	if err != nil || session.AgentGrant != nil || session.ReadGrant != nil || session.SelectedGrant != nil {
		return Impact{}, ErrForbidden
	}
	ctx, cancel := s.operationContext(ctx)
	defer cancel()
	result := Impact{Targets: []ImpactTarget{}}
	err = store.WithTx(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		if auth.RequireOIDCAdministrativeSessionRead(ctx, tx, user, id, now) != nil {
			return ErrForbidden
		}
		snapshot, err := s.captureScope(ctx, tx, request, now, &draft)
		if err != nil {
			return err
		}
		members := []uuid.UUID{}
		index := map[string]int{}
		for _, d := range snapshot.Decisions {
			row := ImpactTarget{ID: d.DeviceID, Delta: d.Delta, Overlaps: []string{}}
			switch d.Class {
			case Unknown:
				row.Reason = "Eligibility could not be confirmed."
				if len(d.Reasons) > 0 {
					row.Reason = d.Reasons[len(d.Reasons)-1].Detail
				}
			case Included:
				index[row.ID] = len(result.Targets)
				members = append(members, uuid.MustParse(row.ID))
			}
			result.Targets = append(result.Targets, row)
		}
		if err := s.unreachedMembers(ctx, tx, proposal, &result); err != nil {
			return err
		}
		if len(members) == 0 {
			return nil
		}
		reader, err := layerread.NewService(s.pool, s.limits.PageItems)
		if err != nil {
			return err
		}
		keys := draft.Keys
		if proposal.Kind == ProfileWorkload {
			// Eligibility checks all paths. Profile overlaps compare the same top-level
			// keys as ReadProfile, including wire keys that themselves contain dots.
			nested := map[string]bool{}
			for _, item := range schema.Items {
				if item.Family == schema.FamilyProfile && item.Name == draft.PayloadType && len(item.Segments) > 1 {
					nested[item.Path] = true
				}
			}
			keys = slices.DeleteFunc(slices.Clone(keys), func(key string) bool { return nested[key] })
		}
		candidate := settingoverlap.DraftPayload(proposal.Kind == ProfileWorkload, draft.Identifier, draft.PayloadType, keys)
		overlaps, err := reader.DraftOverlaps(ctx, tx, candidate, members)
		if err != nil {
			return err
		}
		result.Partial = overlaps.Truncated || overlaps.Uncomparable > 0 || len(candidate.Settings) < len(keys)
		for _, member := range overlaps.Affected {
			row := &result.Targets[index[member.EnrolmentID]]
			for _, clash := range member.Overlaps {
				for _, source := range clash.Sources {
					if source.ID == candidate.ID {
						continue
					}
					name := source.Identifier
					if source.Name != nil && *source.Name != "" {
						name = *source.Name
					}
					row.Overlaps = append(row.Overlaps, source.Key+" · "+name)
				}
			}
		}
		return nil
	})
	return result, err
}

func (s *Service) draftDecision(ctx context.Context, tx pgx.Tx, reads *captureReads, now time.Time, d Device, w Workload, draft *Draft) (*Decision, error) {
	prior := d.Previous[w.ID] != ""
	if !prior && len(w.IncludeGroups) > 0 && !w.Exceptions[d.ID] && !slices.ContainsFunc(w.IncludeGroups, func(id string) bool { return d.Groups[id].Verdict != groups.VerdictFalse }) {
		return nil, nil
	}
	decision := evaluate(now, EvaluationLimits{FactsMaxAge: secondsBound(s.limits.FactsMaxAgeSeconds)}, d, w, false)
	switch decision.Class {
	case Excluded:
		if !prior {
			return nil, nil
		}
	case Included:
		item, err := reads.preflight.get(ctx, tx, uuid.MustParse(d.EnrolmentID))
		if err != nil {
			return nil, err
		}
		if reason := draft.refusal(w.Kind, item.target, d.Profile.issuedRightsMask); reason != "" {
			decision.Class, decision.Delta = Unknown, Unchanged
			decision.Reasons = append(decision.Reasons, Reason{Detail: reason})
		} else if prior && !draft.Changed {
			decision.Delta = Unchanged
		}
	}
	decision.Sources = nil
	return &decision, nil
}

func (draft Draft) refusal(kind Kind, target *schema.Target, rights int64) string {
	if target == nil {
		return "The enrolment has no current target information."
	}
	family := schema.FamilyDeclaration
	if kind == ProfileWorkload {
		family = schema.FamilyProfile
		right, err := schema.RequiredAccessRight("InstallProfile", *target)
		if err != nil || schema.CheckAccessRight(rights, right) != nil {
			return "The enrolment does not grant permission to install profiles."
		}
	}
	if schema.Validate(family, draft.PayloadType, *target) != nil {
		return "This configuration does not support the device’s platform, OS version or enrolment."
	}
	for _, key := range draft.Keys {
		if schema.ValidateKey(family, draft.PayloadType, key, *target) != nil {
			return "A selected setting does not support the device’s OS, channel or supervision."
		}
	}
	return ""
}

// The cohort scan is Mac-only. Include other current roster members in
// the explanation, without treating them as delivery candidates.
func (s *Service) unreachedMembers(ctx context.Context, tx pgx.Tx, p Proposal, result *Impact) error {
	if len(p.IncludeGroups) == 0 {
		return nil
	}
	rows, err := tx.Query(ctx, `WITH roster AS (
 SELECT m.enrolment_id id FROM device_groups g JOIN device_group_enrolment_memberships m ON m.group_id=g.id AND m.revision=g.current_revision
 WHERE g.id::text=ANY($1::text[])
 EXCEPT
 SELECT m.enrolment_id FROM device_groups g JOIN device_group_enrolment_memberships m ON m.group_id=g.id AND m.revision=g.current_revision
 WHERE g.id::text=ANY($2::text[])
 ), endpoints AS (
 SELECT m.endpoint_id FROM device_groups g JOIN device_group_memberships m ON m.group_id=g.id AND m.revision=g.current_revision
 WHERE g.id::text=ANY($1::text[])
 UNION
 SELECT id FROM managed_endpoints WHERE $4 AND status='active' AND platform='macos'
 ) SELECT r.id::text FROM roster r JOIN mdm_enrolments e ON e.id=r.id JOIN mdm_devices d USING(device_channel_id)
 WHERE d.platform<>'macos' OR e.enrolment_type NOT IN ('device','user-enrollment-device')
 UNION
 SELECT m.endpoint_id::text FROM endpoints m WHERE NOT EXISTS(SELECT 1 FROM mdm_agent_device_correlations c JOIN mdm_enrolments e USING(device_channel_id)
 WHERE c.agent_device_id=m.endpoint_id AND c.status='verified' AND e.enrolment_type IN ('device','user-enrollment-device'))
 AND NOT EXISTS(SELECT 1 FROM device_groups x JOIN device_group_memberships a ON a.group_id=x.id AND a.revision=x.current_revision WHERE x.id::text=ANY($2::text[]) AND a.endpoint_id=m.endpoint_id)
 ORDER BY 1 LIMIT $3`, p.IncludeGroups, p.ExcludeGroups, signedBound(s.limits.Targets)+1, slices.Contains(p.IncludeGroups, groups.AllMacOSDevices))
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return err
		}
		if included, ok := p.Exceptions[id]; ok && !included {
			continue
		}
		if uint64(len(result.Targets)) >= s.limits.Targets {
			return ErrInvalid
		}
		result.Targets = append(result.Targets, ImpactTarget{ID: id, Delta: Unchanged, Reason: "This group assignment requires a Mac device enrolment.", Overlaps: []string{}})
	}
	return rows.Err()
}
