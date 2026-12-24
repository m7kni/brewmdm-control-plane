package groups

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/secrettarget"
)

const (
	directoryGroupFact      = secrettarget.AssignedDirectoryGroupFact
	directoryDepartmentFact = secrettarget.AssignedDirectoryDepartmentFact
	directoryTitleFact      = secrettarget.AssignedDirectoryTitleFact
)

func directoryFact(fact string) bool {
	return fact == directoryGroupFact || fact == directoryDepartmentFact || fact == directoryTitleFact
}

func usesAssignedDirectory(rule Rule) bool {
	return ruleUsesFact(rule, func(p Predicate) bool { return directoryFact(p.Fact) })
}

// OrdinaryRuleOnly identifies rule inputs outside the live cohort and Fleet
// Config contracts. These consumers cannot fall back to a different OR arm.
func OrdinaryRuleOnly(rule Rule) bool {
	return ruleUsesFact(rule, func(p Predicate) bool { return p.Fact == deviceGroupFact || directoryFact(p.Fact) })
}

func directoryPredicates(rule Rule) []Predicate {
	var terms []Predicate
	ruleUsesFact(rule, func(p Predicate) bool {
		if directoryFact(p.Fact) && !slices.Contains(terms, p) {
			terms = append(terms, p)
		}
		return false
	})
	return terms
}

// A group key is stable across rename and repeat pushes and is bound to the
// connection. An external ID reused by a replacement provider cannot match.
const directoryGroupKeySQL = `substr(encode(sha256(convert_to(g.connection_id::text || ':' || g.external_group_id, 'UTF8')), 'hex'), 1, 32)::uuid::text`

func directoryGroupChoices(ctx context.Context, tx pgx.Tx) ([]PredicateChoice, error) {
	rows, err := tx.Query(ctx, `SELECT `+directoryGroupKeySQL+`,g.display_name
		FROM scim_groups g JOIN oidc_connections c ON c.id=g.connection_id AND c.state='active'
		ORDER BY lower(g.display_name),1`)
	if err != nil {
		return nil, ErrUnavailable
	}
	choices, err := pgx.CollectRows(rows, pgx.RowToStructByPos[PredicateChoice])
	if err != nil {
		return nil, ErrUnavailable
	}
	return choices, nil
}

type assignedDirectoryUser struct {
	department, title *string
	observedAt        *time.Time
	memberships       []string
}

type assignedDirectoryGroup struct {
	label      string
	observedAt time.Time
}

type assignedDirectorySnapshot struct {
	groups                map[string]assignedDirectoryGroup
	endpoints, enrolments map[uuid.UUID]assignedDirectoryUser
}

// Read both subject kinds, the current provider and the selected group pushes
// in one statement. A correlated Mac uses its agent row, but a native link can
// identify its user too. When both records have links they must agree. Do not
// infer identity from a typed label, a historical link or the enrolling user.
// Nil member lists mean the evaluator's full universe; empty lists mean none.
func readAssignedDirectory(ctx context.Context, tx pgx.Tx, terms []Predicate, endpoints, enrolments []string) (*assignedDirectorySnapshot, error) {
	if len(terms) == 0 {
		return nil, nil
	}
	var keys []string
	for _, p := range terms {
		if p.Fact == directoryGroupFact {
			keys = append(keys, p.Value)
		}
	}
	rows, err := tx.Query(ctx, `WITH pushed_groups AS (
		SELECT `+directoryGroupKeySQL+` AS key,g.connection_id,g.external_group_id,g.display_name,g.updated_at
		FROM scim_groups g JOIN oidc_connections c ON c.id=g.connection_id AND c.state='active'
	), selected AS (
		SELECT * FROM pushed_groups WHERE key=ANY($1::text[])
	), native_links AS (
		SELECT a.*,cor.agent_device_id AS correlated_endpoint
		FROM device_directory_assignments a
		JOIN mdm_enrolments e ON e.id=a.target_enrolment_id
		LEFT JOIN mdm_agent_device_correlations cor ON cor.device_channel_id=e.device_channel_id AND cor.status='verified'
		WHERE a.ended_at IS NULL AND e.enabled AND NOT e.checked_out AND e.user_channel_id IS NULL AND e.enrolment_type='device'
		AND NOT EXISTS (SELECT 1 FROM mdm_retired_device_channels r WHERE r.device_channel_id=e.device_channel_id)
	), links AS (
		SELECT false AS native,a.device_id AS target,a.oidc_identity_id,a.provider,a.subject_id,a.kind,a.verified
		FROM device_directory_assignments a JOIN managed_endpoints e ON e.id=a.device_id AND e.status='active'
		WHERE a.ended_at IS NULL AND ($2::text[] IS NULL OR a.device_id=ANY(($2::text[])::uuid[]))
		UNION ALL
		SELECT false,a.correlated_endpoint,a.oidc_identity_id,a.provider,a.subject_id,a.kind,a.verified
		FROM native_links a JOIN managed_endpoints e ON e.id=a.correlated_endpoint AND e.status='active'
		WHERE ($2::text[] IS NULL OR a.correlated_endpoint=ANY(($2::text[])::uuid[]))
		UNION ALL
		SELECT true,a.target_enrolment_id,a.oidc_identity_id,a.provider,a.subject_id,a.kind,a.verified
		FROM native_links a WHERE ($3::text[] IS NULL OR a.target_enrolment_id=ANY(($3::text[])::uuid[]))
	), linked AS (
		SELECT native,target,min(oidc_identity_id::text)::uuid AS identity,min(provider) AS provider,min(subject_id) AS subject
		FROM links GROUP BY native,target
		HAVING bool_and(kind='user' AND verified AND oidc_identity_id IS NOT NULL) AND count(DISTINCT oidc_identity_id)=1
		AND count(DISTINCT provider)=1 AND count(DISTINCT subject_id)=1
	)
	SELECT g.key,g.display_name,g.updated_at,NULL::boolean,NULL::uuid,NULL::text,NULL::text,NULL::timestamptz,NULL::text[]
	FROM selected g
	UNION ALL
	SELECT NULL,NULL,NULL,a.native,a.target,s.department,s.title,s.last_pushed_at,
		ARRAY(SELECT g.key FROM scim_group_memberships m JOIN selected g USING(connection_id,external_group_id)
			WHERE m.scim_identity_id=s.id AND m.connection_id=s.connection_id)
	FROM linked a
	JOIN oidc_identities i ON i.id=a.identity AND i.issuer=a.provider AND i.subject=a.subject AND i.state='active'
	JOIN oidc_connections c ON c.id=i.connection_id AND c.state='active'
	JOIN users u ON u.id=i.user_id AND u.state='active' AND u.removed_at IS NULL
	JOIN scim_identities s ON s.oidc_identity_id=i.id AND s.connection_id=c.id AND s.active`, keys, endpoints, enrolments)
	if err != nil {
		return nil, verdictReadFailure{cause: err}
	}
	defer rows.Close()
	result := &assignedDirectorySnapshot{groups: map[string]assignedDirectoryGroup{}, endpoints: map[uuid.UUID]assignedDirectoryUser{}, enrolments: map[uuid.UUID]assignedDirectoryUser{}}
	for rows.Next() {
		var key, label *string
		var pushedAt *time.Time
		var native *bool
		var id *uuid.UUID
		var user assignedDirectoryUser
		if err := rows.Scan(&key, &label, &pushedAt, &native, &id, &user.department, &user.title, &user.observedAt, &user.memberships); err != nil {
			return nil, verdictReadFailure{cause: err}
		}
		switch {
		case key != nil:
			result.groups[*key] = assignedDirectoryGroup{*label, *pushedAt}
		case *native:
			result.enrolments[*id] = user
		default:
			result.endpoints[*id] = user
		}
	}
	if err := rows.Err(); err != nil {
		return nil, verdictReadFailure{cause: err}
	}
	return result, nil
}

// DirectoryMemberEvidence is a reading of the saved rule's directory terms
// now, not a reconstruction of the inputs to a historical revision.
type DirectoryMemberEvidence struct {
	ID    string                  `json:"id"`
	Kind  string                  `json:"kind"`
	Terms []DirectoryTermEvidence `json:"terms"`
}

// DirectoryTermEvidence includes the accepted SCIM push time independently of
// group evaluation time. Verdict is for the term before any enclosing NOT.
type DirectoryTermEvidence struct {
	Fact       string     `json:"fact"`
	Op         string     `json:"op"`
	Expected   string     `json:"expected"`
	Value      *string    `json:"value"`
	ObservedAt *time.Time `json:"observedAt"`
	Verdict    Verdict    `json:"verdict"`
}

func (s *assignedDirectorySnapshot) term(p Predicate, id uuid.UUID, native bool) (DirectoryTermEvidence, matchResult) {
	e := DirectoryTermEvidence{Fact: p.Fact, Op: p.Op, Expected: p.Value, Verdict: VerdictUnknown}
	if p.Fact == directoryGroupFact {
		e.Expected = "Unavailable directory group"
	}
	if s == nil {
		return e, matchUnknown
	}
	user, linked := s.endpoints[id]
	if native {
		user, linked = s.enrolments[id]
	}
	var result matchResult
	switch p.Fact {
	case directoryGroupFact:
		if group, exists := s.groups[p.Value]; exists {
			e.Expected = group.label
			if linked {
				present := slices.Contains(user.memberships, p.Value)
				value := "Not a member"
				if present {
					value = "Member"
				}
				e.Value, e.ObservedAt = &value, &group.observedAt
				result = matchBool(present == (p.Op == "present"))
			}
		}
	case directoryDepartmentFact, directoryTitleFact:
		e.Value, e.ObservedAt = user.department, user.observedAt
		if p.Fact == directoryTitleFact {
			e.Value = user.title
		}
		if e.Value != nil && *e.Value != "" && e.ObservedAt != nil {
			result = matchText(*e.Value, p)
		}
	}
	switch result {
	case matchTrue:
		e.Verdict = VerdictTrue
	case matchFalse:
		e.Verdict = VerdictFalse
	}
	return e, result
}

func readDirectoryTerms(ctx context.Context, tx pgx.Tx, actor auth.Session, now time.Time, groupID uuid.UUID) ([]Predicate, error) {
	if err := auth.RequireActorSecondaryRead(ctx, tx, actor, now, authz.DeviceGroupsRead, authz.FleetMetadataRead, false); err != nil {
		if errors.Is(err, auth.ErrSessionUnavailable) {
			return nil, nil
		}
		return nil, ErrUnavailable
	}
	var raw []byte
	if err := tx.QueryRow(ctx, `SELECT rule FROM device_group_rules WHERE group_id=$1`, groupID).Scan(&raw); err != nil {
		return nil, ErrUnavailable
	}
	var rule Rule
	if json.Unmarshal(raw, &rule) != nil {
		return nil, ErrUnavailable
	}
	canonical, err := CanonicalizeRule(rule)
	if err != nil {
		return nil, ErrUnavailable
	}
	return directoryPredicates(canonical), nil
}

func addDirectoryEvidence(ctx context.Context, tx pgx.Tx, actor auth.Session, now time.Time, groupID uuid.UUID, result *MutationResult, responseBytes uint64) error {
	if result.Group.Kind != KindDynamic || result.Group.MemberCount == 0 {
		return nil
	}
	terms, err := readDirectoryTerms(ctx, tx, actor, now, groupID)
	if err != nil || len(terms) == 0 {
		return err
	}
	endpoints, enrolments := result.Revision.EndpointIDs, result.Revision.AgentlessEnrolmentIDs
	snapshot, err := readAssignedDirectory(ctx, tx, terms, endpoints, enrolments)
	if err != nil {
		return err
	}
	core, err := json.Marshal(CurrentDetail{Result: *result})
	if err != nil {
		return ErrUnavailable
	}
	size := uint64(len(core) + len(`,"directoryMembers":[]`) + 1)
	for _, roster := range []struct {
		ids    []string
		kind   string
		native bool
	}{{endpoints, "endpoint", false}, {enrolments, "mdm", true}} {
		for _, id := range roster.ids {
			member := DirectoryMemberEvidence{ID: id, Kind: roster.kind, Terms: make([]DirectoryTermEvidence, 0, len(terms))}
			for _, p := range terms {
				term, _ := snapshot.term(p, uuid.MustParse(id), roster.native)
				member.Terms = append(member.Terms, term)
			}
			encoded, err := json.Marshal(member)
			if err != nil {
				return ErrUnavailable
			}
			size += uint64(len(encoded) + 1)
			if size > responseBytes {
				result.DirectoryMembersIncomplete = true
				return nil
			}
			result.DirectoryMembers = append(result.DirectoryMembers, member)
		}
	}
	return nil
}
