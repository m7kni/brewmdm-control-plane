package layerread

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/devicescope"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/builderread"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

type Settings struct {
	EnrolmentID string       `json:"enrolmentId"`
	Rows        []SettingRow `json:"rows"`
	Partial     bool         `json:"partial"`
}
type Requirement struct {
	Name   string          `json:"name"`
	Group  string          `json:"group"`
	Value  json.RawMessage `json:"value"`
	Masked bool            `json:"masked"`
}
type SettingRow struct {
	Key      string        `json:"key"`
	Required *Requirement  `json:"required"`
	Others   []Requirement `json:"others"`
	Rule     string        `json:"rule"`
}

func (s *Service) Settings(ctx context.Context, session auth.Session, enrolmentID string, values bool) (Settings, error) {
	id, err := canonicalID(enrolmentID)
	if err != nil {
		return Settings{}, err
	}
	result := Settings{EnrolmentID: enrolmentID, Rows: []SettingRow{}}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	err = store.WithTx(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		actor, sid, identityErr := auth.OperationIdentity(session)
		if values {
			if identityErr != nil || session.ReadGrant != nil || session.SelectedGrant != nil {
				return ErrForbidden
			}
			if session.AgentGrant != nil {
				if auth.RequireAgentGrant(ctx, tx, session, "", true) != nil {
					return ErrForbidden
				}
			} else if auth.RequireFreshNativeAdministrativeSession(ctx, tx, actor, sid, now) != nil {
				return ErrForbidden
			}
		}
		principal, err := auth.ResolveActorForSession(ctx, tx, session, now, authz.FleetRead, auth.LockNone)
		if err != nil {
			return ErrForbidden
		}
		allowed, err := auth.ReadableTargets(ctx, tx, principal, devicescope.Target{Kind: devicescope.TargetEnrolment, ID: id})
		if err != nil {
			return ErrUnavailable
		}
		if !allowed {
			return ErrNotFound
		}
		labelAssignments, err := qualifyConfigurationGroupNames(ctx, tx, session, now, principal)
		if err != nil {
			return ErrUnavailable
		}
		if err := s.readSettings(ctx, tx, id, principal, labelAssignments, values, &result); err != nil {
			return err
		}
		if values {
			event, err := audit.NewEffectiveValuesRead(actor, id)
			if err != nil || audit.NewPostgresAppender().Append(ctx, tx, event) != nil {
				return ErrUnavailable
			}
			if session.AgentGrant != nil && auth.RequireAgentGrant(ctx, tx, session, "", true) != nil {
				return ErrForbidden
			}
		}
		return nil
	})
	if err != nil {
		return Settings{}, err
	}
	return result, nil
}

// Group names require a complete assignment covering the cited group. The
// caller's enrolment may also appear in groups outside that assignment.
func qualifyConfigurationGroupNames(ctx context.Context, tx pgx.Tx, session auth.Session, now time.Time, actor auth.Actor) ([]uuid.UUID, error) {
	if auth.RequireActorSecondaryRead(ctx, tx, session, now, authz.FleetRead, authz.DeviceGroupsRead, false) != nil {
		return nil, nil
	}
	ids, err := auth.QualifyForList(ctx, tx, actor, auth.OperationFor("layerread.selector-names", authz.FleetRead, authz.DeviceGroupsRead))
	if errors.Is(err, auth.ErrSessionUnavailable) {
		return nil, nil
	}
	return ids, err
}

// The enclosing caller CTE binds the current actor, qualifying assignments
// and any group bounds from the credential before this projection reads names.
const configurationGroupNamesCTE = `group_name_scope AS MATERIALIZED (
 SELECT scope.fleet, scope.group_id FROM caller
 CROSS JOIN LATERAL public.access_rows(caller.user_id, caller.assignments, false, caller.token_groups) scope
), visible_configuration_groups AS (
 SELECT g.id, g.name, g.current_revision FROM device_groups g
 WHERE EXISTS(SELECT 1 FROM group_name_scope scope WHERE scope.fleet OR scope.group_id=g.id)
)`

// Read accepted revisions, including their suppressed claims, never the
// latest edited claim. A profile's accepted file can be newer than its pin.
var effectiveInputs = `WITH caller AS (
 SELECT $2::uuid user_id, $4::uuid[] assignments, $5::uuid[] token_groups
), ` + configurationGroupNamesCTE + `, accepted AS (
 SELECT e.* FROM mdm_layer_generation_entries e JOIN mdm_layer_device_state s USING(enrolment_id)
 WHERE e.enrolment_id=$1 AND s.accepted_generation=e.generation AND e.desired='present'
), claims AS (
 SELECT source_assignment_id assignment_id,source_revision revision,canonical_key,false suppressed,value->>'profileId' file_id,selector_kind winner FROM accepted
 UNION ALL SELECT (other->>'assignmentId')::uuid,(other->>'revision')::bigint,canonical_key,true,NULL,selector_kind
 FROM accepted CROSS JOIN LATERAL jsonb_array_elements(suppressed) other
), inputs AS (
 SELECT c.canonical_key layer_key,c.suppressed,c.winner,a.display_name name,
 CASE WHEN a.selector_kind='group' THEN COALESCE(g.name,'Group name restricted')
 WHEN a.selector_kind='all-devices' THEN 'All devices' ELSE 'Device assignment' END origin,
 a.cohort_workload_id workload,p.id profile_id,NULL::uuid revision_id,NULL::text kind
 FROM claims c JOIN mdm_layer_assignments a ON a.id=c.assignment_id
 JOIN mdm_layer_assignment_revisions r ON r.assignment_id=c.assignment_id AND r.revision=c.revision
 JOIN mdm_profiles p ON p.id=COALESCE(c.file_id::uuid,r.profile_id)
 LEFT JOIN visible_configuration_groups g ON g.id=a.group_id
 UNION ALL
 SELECT '',false,'',COALESCE(NULLIF(p.display_name,''),p.profile_identifier),'Direct assignment',NULL,p.id,NULL,NULL
 FROM mdm_profile_assignments a JOIN mdm_profiles p ON p.id=a.desired_profile_id
 WHERE a.enrolment_id=$1 AND a.owner='direct' AND a.desired_present
 UNION ALL
 SELECT '',false,'',COALESCE(NULLIF(d.display_name,''),standing.display_name,d.identifier),
 CASE WHEN standing.id IS NOT NULL THEN 'All devices' ELSE 'Direct assignment' END,a.cohort_workload_id,NULL,d.current_revision_id,d.declaration_type
 FROM mdm_declaration_assignments a JOIN mdm_declarations d ON d.id=a.declaration_id
 LEFT JOIN mdm_layer_assignments standing ON standing.id=a.standing_assignment_id
 WHERE a.enrolment_id=$1 AND d.declaration_class='configuration' AND ` + builderread.OperatorDeclarationSQL() + `
)
SELECT i.layer_key,i.suppressed,i.winner,i.name,
 CASE WHEN i.workload IS NULL THEN i.origin
 WHEN (r.body #> '{proposal,includeGroups}') ? 'all-macos-devices' THEN 'All devices (macOS)'
 ELSE COALESCE((SELECT string_agg(g.name,', ' ORDER BY g.name) FROM visible_configuration_groups g
 WHERE (r.body #> '{proposal,includeGroups}') ? g.id::text AND (
 EXISTS(SELECT 1 FROM device_group_enrolment_memberships m WHERE m.group_id=g.id AND m.revision=g.current_revision AND m.enrolment_id=$1)
 OR EXISTS(SELECT 1 FROM device_group_memberships m JOIN mdm_agent_device_correlations c ON c.agent_device_id=m.endpoint_id AND c.status='verified' JOIN mdm_enrolments e USING(device_channel_id)
 WHERE m.group_id=g.id AND m.revision=g.current_revision AND e.id=$1))),
 CASE WHEN cardinality($4::uuid[])>0 THEN 'Cohort assignment' ELSE 'Group name restricted' END) END,
 i.profile_id IS NOT NULL,COALESCE(i.kind,''),COALESCE(p.raw_profile,convert_to(v.payload::text,'UTF8'))
 FROM inputs i LEFT JOIN mdm_profiles p ON p.id=i.profile_id LEFT JOIN mdm_declaration_revisions v ON v.id=i.revision_id
 LEFT JOIN mdm_cohort_target_heads h ON h.workload_id=i.workload AND h.enrolment_id=$1
 LEFT JOIN mdm_cohort_native_receipts n ON n.id=h.native_receipt_id
 LEFT JOIN mdm_cohort_outbox o ON o.id=n.outbox_id
 LEFT JOIN mdm_cohort_desired_revisions r ON r.id=o.revision_id
 ORDER BY i.layer_key,i.suppressed,i.name,i.profile_id,i.revision_id LIMIT $3`

type settingClaim struct {
	requirement   Requirement
	layer, winner string
	suppressed    bool
}

func (s *Service) readSettings(ctx context.Context, tx pgx.Tx, id uuid.UUID, actor auth.Actor, labelAssignments []uuid.UUID, values bool, result *Settings) error {
	rows, err := tx.Query(ctx, effectiveInputs, id, actor.Principal.UserID, s.maximum+1, labelAssignments, actor.TokenGroups)
	if err != nil {
		return err
	}
	defer rows.Close()
	byKey := map[string][]settingClaim{}
	var count, size int64
	for rows.Next() {
		var c settingClaim
		var profile bool
		var kind string
		var raw []byte
		if err := rows.Scan(&c.layer, &c.suppressed, &c.winner, &c.requirement.Name, &c.requirement.Group, &profile, &kind, &raw); err != nil {
			return err
		}
		count++
		size += int64(len(raw))
		if count > s.maximum || size > s.overlap.BodyBytes {
			result.Partial = true
			break
		}
		if strings.HasPrefix(c.layer, "pppc/") {
			entries, err := profiles.DecodeLayerPPPC(raw)
			if err != nil {
				result.Partial = true
				continue
			}
			for _, entry := range entries {
				if entry.Key != c.layer {
					continue
				}
				var setting struct {
					Authorization string
					Allowed       *bool
				}
				if json.Unmarshal(entry.Value, &setting) != nil {
					result.Partial = true
					continue
				}
				switch {
				case setting.Authorization != "":
					c.requirement.Value, _ = json.Marshal(setting.Authorization)
				case setting.Allowed != nil:
					c.requirement.Value, _ = json.Marshal(*setting.Allowed)
				default:
					c.requirement.Masked = true
				}
				key := entry.Key + "/" + entry.Service
				byKey[key] = append(byKey[key], c)
			}
			continue
		}
		settings, partial := builderread.ConfiguredSettings(profile, kind, raw)
		result.Partial = result.Partial || partial
		for _, item := range settings {
			c.requirement.Masked = item.Masked
			c.requirement.Value = item.Value
			byKey[item.Canonical] = append(byKey[item.Canonical], c)
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	keys := make([]string, 0, len(byKey))
	for key := range byKey {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		if int64(len(result.Rows)) >= s.maximum {
			result.Partial = true
			break
		}
		row := resolveSetting(key, byKey[key])
		if !values {
			if row.Required != nil {
				row.Required.Value = nil
				row.Required.Masked = true
			}
			for i := range row.Others {
				row.Others[i].Value = nil
				row.Others[i].Masked = true
			}
		}
		result.Rows = append(result.Rows, row)
	}
	return nil
}

func resolveSetting(key string, claims []settingClaim) SettingRow {
	row := SettingRow{Key: key, Others: []Requirement{}}
	active := slices.DeleteFunc(slices.Clone(claims), func(c settingClaim) bool { return c.suppressed })
	winner := -1
	if len(active) == 1 {
		winner = 0
		if len(claims) > 1 {
			switch active[0].winner {
			case "device":
				row.Rule = "A device assignment takes precedence over a group."
			case "group":
				row.Rule = "The highest-priority group takes precedence over other groups and all devices."
			}
		}
	} else if len(active) > 1 {
		winner, row.Rule = passcodeWinner(key, active)
		if winner < 0 {
			row.Rule = "Apple resolves the overlap. The winning value is not confirmed."
		}
	}
	if winner >= 0 {
		chosen := active[winner].requirement
		row.Required = &chosen
		active = slices.Delete(active, winner, winner+1)
	}
	for _, other := range active {
		row.Others = append(row.Others, other.requirement)
	}
	for _, other := range claims {
		if other.suppressed {
			row.Others = append(row.Others, other.requirement)
		}
	}
	return row
}

func passcodeWinner(key string, claims []settingClaim) (int, string) {
	name, ok := strings.CutPrefix(key, "com.apple.configuration.passcode.settings/")
	if !ok || !slices.Contains([]string{"MinimumLength", "MinimumComplexCharacters", "PasscodeReuseLimit", "MaximumFailedAttempts", "MaximumPasscodeAgeInDays", "MaximumInactivityInMinutes", "MaximumGracePeriodInMinutes"}, name) {
		return -1, ""
	}
	best, value := 0, 0
	for i, claim := range claims {
		var current int
		if claim.requirement.Masked || json.Unmarshal(claim.requirement.Value, &current) != nil || (current < 0 || current == 0 && name != "MaximumGracePeriodInMinutes") {
			return -1, ""
		}
		if i == 0 || strings.HasPrefix(name, "Maximum") && current < value || !strings.HasPrefix(name, "Maximum") && current > value {
			best, value = i, current
		}
	}
	return best, "The strictest passcode requirement applies."
}
