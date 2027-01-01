// Package layerread exposes persisted C1 provenance without running selection
// or confusing a delivery workflow with current device-observed configuration.
package layerread

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/builderread"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layering"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/settingoverlap"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"
)

var (
	ErrInvalidInput = errors.New("MDM configuration read is invalid")
	ErrForbidden    = errors.New("MDM configuration read is forbidden")
	ErrNotFound     = errors.New("MDM configuration read is not found")
	ErrUnavailable  = errors.New("MDM configuration read is unavailable")
)

type Configuration struct {
	EnrolmentID        string      `json:"enrolmentId"`
	Status             string      `json:"status"`
	AcceptedGeneration int64       `json:"acceptedGeneration"`
	Pending            bool        `json:"pending"`
	Evaluation         *Evaluation `json:"evaluation"`
	Entries            []Entry     `json:"entries"`
	Intents            []Intent    `json:"intents"`
	Withheld           []Withheld  `json:"withheld"`
	Conflicts          []Conflict  `json:"conflicts"`
	// SettingOverlaps lists each setting that two or more payloads assigned to
	// this enrolment both set (a declaration and a profile, or two of one
	// type), naming the payloads and the key each writes. It is a warning: no
	// assignment is refused for it, and Apple's own merge or precedence for
	// that setting decides the device's value. Key names only, never a value.
	// At most the read's item bound is listed; SettingOverlapsTruncated says
	// more exist.
	SettingOverlaps          []settingoverlap.Overlap `json:"settingOverlaps"`
	SettingOverlapsTruncated bool                     `json:"settingOverlapsTruncated"`
	// SingleCopyClashes lists, on an iPhone or iPad, each payload type Apple
	// allows only once that two or more assigned profiles carry. Only one of
	// them can install. It refuses no assignment.
	SingleCopyClashes []settingoverlap.Clash `json:"singleCopyClashes"`
}
type Evaluation struct {
	ID          string    `json:"id"`
	Status      string    `json:"status"`
	Targeting   string    `json:"targeting"`
	EvaluatedAt time.Time `json:"evaluatedAt"`
}

// Source kinds: where an entry's claim on the device comes from. Layer entries
// are the accepted C1 generation (Entries); direct and cohort claims are
// listed in Intents.
const (
	SourceDirect     = "direct"
	SourceCohort     = "cohort"
	SourceLayer      = "layer"
	SourceAllDevices = "all-devices"
	SourceStanding   = "standing-all-devices"
)

// Intent is a direct profile intent or a directly assigned or cohort-owned
// declaration, read beside the layer entries. It is value-free: no payload, no
// profile body and no server token. State is the builder library's status word
// (OK, WARN, FAIL) for a declaration against the device's reported item, taken
// only from a report of the device's current authentication generation. It is
// null for a profile intent: profile workflow rows predate
// authentication-generation attribution, so none is a current observation.
//
// RevisionID names the intent's content revision by its stored id: a
// declaration's current revision id, or a profile's desired body id (while a
// removal is in flight, the applied body id), null when no body is recorded.
// Type is the Apple declaration type of a declaration, null for a profile,
// whose Apple types are PayloadTypes (empty for a declaration). Name is the
// operator-chosen display name, null when none was set. A body digest or
// server token is never returned: either is an unsalted digest over the
// payload and would let a fleet.read caller confirm a guessed value.
type Intent struct {
	Kind       string    `json:"kind"`
	SourceKind string    `json:"sourceKind"`
	ID         string    `json:"id"`
	Identifier string    `json:"identifier"`
	Name       *string   `json:"name"`
	Class      *string   `json:"class"`
	Desired    string    `json:"desired"`
	State      *string   `json:"state"`
	Delivery   *Delivery `json:"delivery"`

	RevisionID   *string  `json:"revisionId"`
	Type         *string  `json:"type"`
	PayloadTypes []string `json:"payloadTypes"`
}
type Entry struct {
	SelectorName      string            `json:"selectorName,omitempty"`
	SourceKind        string            `json:"sourceKind"`
	Key               string            `json:"key"`
	Name              string            `json:"name"`
	Desired           string            `json:"desired"`
	Targeting         string            `json:"targeting"`
	Source            layering.Source   `json:"source"`
	SuppressedSources []layering.Source `json:"suppressedSources"`
	Delivery          *Delivery         `json:"delivery"`
	Observation       Observation       `json:"observation"`
}
type Delivery struct {
	DesiredRoute    string                  `json:"desiredRoute"`
	TransitionState string                  `json:"transitionState"`
	Issue           *profiles.DeliveryIssue `json:"issue,omitempty"`
}
type Observation struct {
	Status string `json:"status"`
	Reason string `json:"reason"`
}
type Withheld struct {
	Key             string           `json:"key"`
	Kind            string           `json:"kind"`
	AcceptedSource  *layering.Source `json:"acceptedSource,omitempty"`
	CandidateSource *layering.Source `json:"candidateSource,omitempty"`
	WithheldSince   time.Time        `json:"withheldSince"`
}
type Conflict struct {
	Key       string            `json:"key"`
	Claimants []layering.Source `json:"claimants"`
}
type Service struct {
	pool    *pgxpool.Pool
	maximum int64
	overlap GroupOverlapLimits
}

func NewService(pool *pgxpool.Pool, maximumItems uint64) (*Service, error) {
	if pool == nil || maximumItems == 0 || maximumItems >= uint64(math.MaxInt32) {
		return nil, ErrInvalidInput
	}
	return &Service{pool: pool, maximum: int64(maximumItems), overlap: groupOverlapLimits}, nil
}
func canonicalID(value string) (uuid.UUID, error) { return canonicalid.ParseOr(value, ErrInvalidInput) }

func (s *Service) Configuration(ctx context.Context, session auth.Session, enrolmentID string) (Configuration, error) {
	id, err := canonicalID(enrolmentID)
	if err != nil {
		return Configuration{}, err
	}
	if s == nil || s.pool == nil || ctx == nil {
		return Configuration{}, ErrForbidden
	}
	result := Configuration{EnrolmentID: enrolmentID, Status: "unavailable", Entries: []Entry{}, Intents: []Intent{}, Withheld: []Withheld{}, Conflicts: []Conflict{}, SettingOverlaps: []settingoverlap.Overlap{}, SingleCopyClashes: []settingoverlap.Clash{}}
	err = store.WithTx(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		if err := auth.RequireActorCapabilityRead(ctx, tx, session, now, authz.FleetRead); err != nil {
			return ErrForbidden
		}
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_enrolments WHERE id=$1)`, id).Scan(&exists); err != nil {
			return ErrUnavailable
		}
		if !exists {
			return ErrNotFound
		}
		includeRefusals := session.AgentGrant == nil
		if err := s.layer(ctx, tx, id, &result, includeRefusals); err != nil {
			return err
		}
		if session.AgentGrant == nil && session.ReadGrant == nil && len(result.Entries) > 0 && auth.RequireActorSecondaryRead(ctx, tx, session, now, authz.FleetRead, authz.DeviceGroupsRead, false) == nil {
			if err := nameSelectors(ctx, tx, session, now, result.Entries); err != nil {
				return err
			}
		}
		if err := s.queuedWork(ctx, tx, id, &result); err != nil {
			return err
		}
		if err := s.intents(ctx, tx, id, &result, includeRefusals); err != nil {
			return err
		}
		return s.settingOverlaps(ctx, tx, id, &result)
	})
	if err != nil {
		return Configuration{}, err
	}
	return result, nil
}

// queuedWork marks the read pending while work that can change what this
// enrolment has assigned is not settled (memberWorkQueued). A profile upload,
// for one, queues a layer trigger and the worker applies the profile later, so
// until then the read does not list it.
func (s *Service) queuedWork(ctx context.Context, tx pgx.Tx, id uuid.UUID, result *Configuration) error {
	if result.Pending {
		return nil
	}
	queued, err := memberWorkQueued(ctx, tx, []uuid.UUID{id}, nil)
	result.Pending = queued
	return err
}

// unavailable records why a configuration read failed on the request's span
// before it becomes the bare 503 the caller sees. Call sites supply fixed causes
// only, never the driver error or row data.
func unavailable(ctx context.Context, cause string) error {
	trace.SpanFromContext(ctx).AddEvent("mdm.layerread.layer.failed", trace.WithAttributes(attribute.String("cause", cause)))
	return ErrUnavailable
}

func entriesUnavailable(ctx context.Context, cause string) error {
	trace.SpanFromContext(ctx).AddEvent("mdm.layerread.entries.failed", trace.WithAttributes(attribute.String("cause", cause)))
	return ErrUnavailable
}

// layer reads the persisted accepted C1 generation. A device with no layer
// state (including every user-channel enrolment) leaves the layer view
// unavailable; direct and cohort intents are still read beside it.
func (s *Service) layer(ctx context.Context, tx pgx.Tx, id uuid.UUID, result *Configuration, includeRefusals bool) error {
	var dirty, evaluated int64
	var accepted, latest *uuid.UUID
	err := tx.QueryRow(ctx, `SELECT accepted_generation,accepted_evaluation_id,latest_evaluation_id,dirty_seq,evaluated_seq FROM mdm_layer_device_state WHERE enrolment_id=$1`, id).Scan(&result.AcceptedGeneration, &accepted, &latest, &dirty, &evaluated)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return unavailable(ctx, "device_state")
	}
	result.Pending = dirty > evaluated
	result.Status = "pending"
	if latest != nil {
		var ev Evaluation
		var withheld []byte
		var deliveryBlocked bool
		if err := tx.QueryRow(ctx, `SELECT id,status,targeting,evaluated_at,withheld_changes,jsonb_array_length(unit_rejections)>0 FROM mdm_layer_evaluations WHERE id=$1 AND enrolment_id=$2`, *latest, id).Scan(&ev.ID, &ev.Status, &ev.Targeting, &ev.EvaluatedAt, &withheld, &deliveryBlocked); err != nil {
			return unavailable(ctx, "evaluation")
		}
		if err := json.Unmarshal(withheld, &result.Withheld); err != nil || result.Withheld == nil || int64(len(result.Withheld)) > s.maximum {
			return unavailable(ctx, "withheld_decode")
		}
		ev.EvaluatedAt = ev.EvaluatedAt.UTC()
		result.Evaluation = &ev
		result.Status = "evaluated"
		if len(result.Withheld) > 0 || deliveryBlocked {
			result.Pending = true
		}
		rows, err := tx.Query(ctx, `SELECT canonical_key,claimants FROM mdm_layer_conflicts WHERE evaluation_id=$1 ORDER BY canonical_key LIMIT $2`, *latest, s.maximum+1)
		if err != nil {
			return unavailable(ctx, "conflicts_query")
		}
		for rows.Next() {
			var c Conflict
			var raw []byte
			if err := rows.Scan(&c.Key, &raw); err != nil {
				rows.Close()
				return unavailable(ctx, "conflicts_scan")
			}
			if err := json.Unmarshal(raw, &c.Claimants); err != nil || int64(len(c.Claimants)) > s.maximum {
				rows.Close()
				return unavailable(ctx, "conflicts_decode")
			}
			result.Conflicts = append(result.Conflicts, c)
		}
		err = rows.Err()
		rows.Close()
		if err != nil || int64(len(result.Conflicts)) > s.maximum {
			return unavailable(ctx, "conflicts_rows")
		}
	}
	if result.AcceptedGeneration == 0 {
		if accepted != nil {
			return unavailable(ctx, "accepted_without_generation")
		}
		return nil
	}
	if accepted == nil {
		return unavailable(ctx, "generation_without_accepted")
	}
	// Check the selected evaluation belongs to this exact enrolment/generation;
	// never select MAX(generation), latest evaluation entries, or current groups.
	var valid bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_layer_evaluations WHERE id=$1 AND enrolment_id=$2 AND generation=$3 AND status='selected')`, *accepted, id, result.AcceptedGeneration).Scan(&valid); err != nil || !valid {
		return unavailable(ctx, "accepted_evaluation")
	}
	// Withdrawal tombstones have no compile_unit. Include their retained
	// unit workflow in the overall pending indicator without inventing a
	// per-key evidence join or publishing any payload from that workflow.
	var deliveryPending bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_layer_units u JOIN mdm_profile_assignments p ON p.id=u.profile_assignment_id AND p.enrolment_id=u.enrolment_id AND p.owner='layer' AND p.layer_generation=u.authority_generation WHERE u.enrolment_id=$1 AND u.authority_generation=$2 AND p.transition_state LIKE '%\_pending' ESCAPE '\' AND (NOT $3::boolean OR NOT EXISTS (SELECT 1 FROM mdm_profile_delivery_issues issue WHERE issue.assignment_id=p.id AND issue.state IN ('parked','failed'))))`, id, result.AcceptedGeneration, includeRefusals).Scan(&deliveryPending); err != nil {
		return unavailable(ctx, "delivery_pending")
	}
	result.Pending = result.Pending || deliveryPending
	return s.entries(ctx, tx, id, result, includeRefusals)
}

func (s *Service) entries(ctx context.Context, tx pgx.Tx, id uuid.UUID, result *Configuration, includeRefusals bool) error {
	rows, err := tx.Query(ctx, `SELECT e.canonical_key,a.display_name,e.desired,e.targeting,e.source_assignment_id,e.source_revision,e.authoring_kind,e.selector_kind,e.selector_id,e.selector_revision,e.group_priority,e.group_priority_revision,e.suppressed,p.desired_route,p.transition_state,a.cohort_workload_id IS NOT NULL,
 COALESCE((r.body #> '{proposal,includeGroups}') ? $4, false),
 issue.action_id::text,issue.profile_identifier,issue.action,issue.state,issue.failed_command_uuid,issue.status,issue.received_at,issue.raw_payload
 FROM mdm_layer_generation_entries e
 JOIN mdm_layer_assignments a ON a.id=e.source_assignment_id
 LEFT JOIN mdm_cohort_target_heads h ON h.workload_id=a.cohort_workload_id AND h.enrolment_id=e.enrolment_id
 LEFT JOIN mdm_cohort_native_receipts n ON n.id=h.native_receipt_id AND n.assignment_id=a.id AND n.assignment_revision=e.source_revision AND n.kind='profile'
 LEFT JOIN mdm_cohort_outbox o ON o.id=n.outbox_id
 LEFT JOIN mdm_cohort_desired_revisions r ON r.id=o.revision_id
 LEFT JOIN mdm_layer_units u ON u.enrolment_id=e.enrolment_id AND u.compile_unit=e.compile_unit AND u.authority_generation=e.generation
 LEFT JOIN mdm_profile_assignments p ON p.id=u.profile_assignment_id AND p.enrolment_id=e.enrolment_id AND p.owner='layer' AND p.layer_generation=e.generation
 LEFT JOIN LATERAL (
   SELECT * FROM mdm_profile_delivery_issues WHERE $5::boolean AND assignment_id=p.id
   ORDER BY CASE state WHEN 'parked' THEN 0 WHEN 'failed' THEN 1 WHEN 'pending' THEN 2 ELSE 3 END,received_at DESC,action_id LIMIT 1
 ) issue ON true
 WHERE e.enrolment_id=$1 AND e.generation=$2 ORDER BY e.canonical_key LIMIT $3`, id, result.AcceptedGeneration, s.maximum+1, groups.AllMacOSDevices, includeRefusals)
	if err != nil {
		return ErrUnavailable
	}
	defer rows.Close()
	for rows.Next() {
		var e Entry
		var suppressed []byte
		var route, state *string
		var cohort, allDevices bool
		var issue profiles.OptionalDeliveryIssue
		if err := rows.Scan(issue.ScanAfter(&e.Key, &e.Name, &e.Desired, &e.Targeting, &e.Source.AssignmentID, &e.Source.Revision, &e.Source.AuthoringKind, &e.Source.SelectorKind, &e.Source.SelectorID, &e.Source.SelectorRevision, &e.Source.GroupPriority, &e.Source.GroupPriorityRevision, &suppressed, &route, &state, &cohort, &allDevices)...); err != nil {
			return entriesUnavailable(ctx, "scan")
		}
		if err := json.Unmarshal(suppressed, &e.SuppressedSources); err != nil {
			return entriesUnavailable(ctx, "suppressed_sources_decode")
		}
		if e.SuppressedSources == nil {
			return entriesUnavailable(ctx, "suppressed_sources_null")
		}
		if int64(len(e.SuppressedSources)) > s.maximum {
			return entriesUnavailable(ctx, "suppressed_sources_limit")
		}
		if route != nil && state != nil {
			e.Delivery = profileDelivery(*route, *state, issue.Value())
			if strings.HasSuffix(e.Delivery.TransitionState, "_pending") {
				result.Pending = true
			}
		}
		// Profile workflow rows predate authentication-generation attribution. Even
		// transition_state=effective is not a current, generation-bound observation.
		e.SourceKind = SourceLayer
		if e.Source.SelectorKind == "all-devices" {
			e.SourceKind = SourceStanding
		} else if allDevices {
			e.SourceKind = SourceAllDevices
		} else if cohort {
			e.SourceKind = SourceCohort
		}
		e.Observation = Observation{Status: "unavailable", Reason: "authentication-bound-profile-evidence-unavailable"}
		result.Entries = append(result.Entries, e)
	}
	if rows.Err() != nil {
		return entriesUnavailable(ctx, "rows")
	}
	if int64(len(result.Entries)) > s.maximum {
		return entriesUnavailable(ctx, "entry_limit")
	}
	return nil
}

func (s *Service) intents(ctx context.Context, tx pgx.Tx, id uuid.UUID, result *Configuration, includeRefusals bool) error {
	if err := s.profileIntents(ctx, tx, id, result, includeRefusals); err != nil {
		return err
	}
	return s.declarationIntents(ctx, tx, id, result)
}

// profileIntents lists direct-owner profile intents that are still wanted or
// being withdrawn. Layer-owned rows are the layer entries, and a completed
// withdrawal is history, not configuration.
func (s *Service) profileIntents(ctx context.Context, tx pgx.Tx, id uuid.UUID, result *Configuration, includeRefusals bool) error {
	rows, err := tx.Query(ctx, `SELECT p.id::text,p.profile_identifier,COALESCE(dp.display_name,ep.display_name),p.desired_present,p.desired_route,p.transition_state,
   COALESCE(dp.id,ep.id)::text,COALESCE(dp.payload_types,ep.payload_types),
   issue.action_id::text,issue.profile_identifier,issue.action,issue.state,issue.failed_command_uuid,issue.status,issue.received_at,issue.raw_payload
 FROM mdm_profile_assignments p LEFT JOIN mdm_profiles dp ON dp.id=p.desired_profile_id
 LEFT JOIN mdm_profiles ep ON ep.id=p.effective_profile_id
 LEFT JOIN LATERAL (
   SELECT * FROM mdm_profile_delivery_issues WHERE $3::boolean AND assignment_id=p.id
   ORDER BY CASE state WHEN 'parked' THEN 0 WHEN 'failed' THEN 1 WHEN 'pending' THEN 2 ELSE 3 END,received_at DESC,action_id LIMIT 1
 ) issue ON true
 WHERE p.enrolment_id=$1 AND p.owner='direct' AND (p.desired_present OR p.transition_state<>'absent')
 ORDER BY p.profile_identifier,p.id LIMIT $2`, id, s.maximum+1, includeRefusals)
	if err != nil {
		return ErrUnavailable
	}
	defer rows.Close()
	var count int64
	for rows.Next() {
		count++
		in := Intent{Kind: "profile", SourceKind: SourceDirect}
		var name *string
		var present bool
		var route, state string
		var issue profiles.OptionalDeliveryIssue
		if err := rows.Scan(issue.ScanAfter(&in.ID, &in.Identifier, &name, &present, &route, &state, &in.RevisionID, &in.PayloadTypes)...); err != nil {
			return ErrUnavailable
		}
		if in.PayloadTypes == nil {
			in.PayloadTypes = []string{}
		}
		if name != nil && *name != "" {
			in.Name = name
		}
		in.Desired = "absent"
		if present {
			in.Desired = "present"
		}
		in.Delivery = profileDelivery(route, state, issue.Value())
		if strings.HasSuffix(in.Delivery.TransitionState, "_pending") {
			result.Pending = true
		}
		result.Intents = append(result.Intents, in)
	}
	if rows.Err() != nil || count > s.maximum {
		return ErrUnavailable
	}
	return nil
}

func profileDelivery(route, state string, issue *profiles.DeliveryIssue) *Delivery {
	if issue != nil && (issue.State == "parked" || issue.State == "failed") {
		state = issue.State
	}
	return &Delivery{DesiredRoute: route, TransitionState: state, Issue: issue}
}

// declarationIntents lists operator-authored declarations assigned to this
// enrolment, directly or by a cohort, each with the library classifier's state
// word against the device's current-generation status report. Derived
// declarations (profile route, status subscription, agent package) are not
// operator configuration and are not listed.
func (s *Service) declarationIntents(ctx context.Context, tx pgx.Tx, id uuid.UUID, result *Configuration) error {
	// One budget covers profile and declaration intents together.
	remaining := s.maximum - int64(len(result.Intents))
	rows, err := tx.Query(ctx, `WITH reported AS (
   SELECT DISTINCT ON (k.report_key, e.item->>'identifier') k.report_key, e.item->>'identifier' AS identifier, e.item
   FROM mdm_declaration_status_facts f
   CROSS JOIN (VALUES ('activations'), ('configurations'), ('assets'), ('management')) AS k(report_key)
   CROSS JOIN LATERAL jsonb_array_elements(
     CASE WHEN jsonb_typeof(f.value -> k.report_key) = 'array' THEN f.value -> k.report_key ELSE '[]'::jsonb END
   ) WITH ORDINALITY AS e(item, ordinal)
   WHERE f.enrolment_id = $1 AND f.path = 'management.declarations' AND e.item->>'identifier' IS NOT NULL
     AND `+statusfacts.UsableStatusFactPredicate("f")+`
   ORDER BY k.report_key, e.item->>'identifier', e.ordinal DESC
 )
 SELECT a.id::text, d.identifier, d.display_name, d.declaration_class, d.declaration_type, h.id::text, a.cohort_workload_id IS NOT NULL,
 COALESCE((r.body #> '{proposal,includeGroups}') ? $3, false), `+builderread.DeclarationStateSQL(`d.declaration_class`)+`
 FROM mdm_declaration_assignments a
 JOIN mdm_declarations d ON d.id = a.declaration_id AND `+builderread.OperatorDeclarationSQL()+`
 JOIN mdm_declaration_revisions h ON h.id = d.current_revision_id AND h.declaration_id = d.id
 LEFT JOIN mdm_cohort_target_heads target ON target.workload_id=a.cohort_workload_id AND target.enrolment_id=a.enrolment_id
 LEFT JOIN mdm_cohort_native_receipts n ON n.id=target.native_receipt_id AND n.assignment_id=a.id AND n.declaration_id=d.id AND n.kind IN ('declaration','update-policy')
 LEFT JOIN mdm_cohort_outbox o ON o.id=n.outbox_id
 LEFT JOIN mdm_cohort_desired_revisions r ON r.id=o.revision_id
 LEFT JOIN reported rep ON rep.report_key = `+builderread.DeclarationReportKeySQL+` AND rep.identifier = d.identifier
 WHERE a.enrolment_id = $1
 ORDER BY d.identifier, a.id LIMIT $2`, id, remaining+1, groups.AllMacOSDevices)
	if err != nil {
		return ErrUnavailable
	}
	defer rows.Close()
	var count int64
	for rows.Next() {
		count++
		in := Intent{Kind: "declaration", SourceKind: SourceDirect, Desired: "present", PayloadTypes: []string{}}
		var class, declarationType, revision, state string
		var cohort, allDevices bool
		if err := rows.Scan(&in.ID, &in.Identifier, &in.Name, &class, &declarationType, &revision, &cohort, &allDevices, &state); err != nil {
			return ErrUnavailable
		}
		in.Type = &declarationType
		in.RevisionID = &revision
		if allDevices {
			in.SourceKind = SourceAllDevices
		} else if cohort {
			in.SourceKind = SourceCohort
		}
		in.Class = &class
		word := builderread.DeclarationStateWord(state)
		in.State = &word
		result.Intents = append(result.Intents, in)
	}
	if rows.Err() != nil || count > remaining {
		return ErrUnavailable
	}
	return nil
}

// payloadBody names one stored body: a profile, or a declaration revision with
// the class and type that say how its payload reads.
type payloadBody struct {
	kind, class, declarationType string
	id                           uuid.UUID
}

// assignedPayload is one payload an enrolment has assigned, without its
// settings, and the body that holds them.
type assignedPayload struct {
	payload settingoverlap.Payload
	body    payloadBody
	bytes   int64
}

// assignedPayloadRows lists every payload assigned to each enrolment that it
// still wants (direct and layer-owned profiles by their desired body, operator
// declarations directly or cohort assigned by their current revision), by
// enrolment. No body is read here.
func (s *Service) assignedPayloadRows(ctx context.Context, tx pgx.Tx, ids []uuid.UUID) (map[uuid.UUID][]assignedPayload, error) {
	out := map[uuid.UUID][]assignedPayload{}
	// Each enrolment has its own bound per kind, so one query over several is
	// bounded too, and an enrolment over its bound is always seen.
	bound := int64(len(ids))*s.maximum + 1
	read := func(rows pgx.Rows, err error, scan func(pgx.Rows, *uuid.UUID, *assignedPayload) error) error {
		if err != nil {
			return ErrUnavailable
		}
		defer rows.Close()
		counts := map[uuid.UUID]int64{}
		for rows.Next() {
			var id uuid.UUID
			var row assignedPayload
			if err := scan(rows, &id, &row); err != nil {
				return ErrUnavailable
			}
			if counts[id]++; counts[id] > s.maximum {
				return ErrUnavailable
			}
			out[id] = append(out[id], row)
		}
		if rows.Err() != nil {
			return ErrUnavailable
		}
		return nil
	}
	profiles, err := tx.Query(ctx, `SELECT p.enrolment_id,p.id::text,p.profile_identifier,NULLIF(b.display_name,''),b.id,octet_length(b.raw_profile)
 FROM mdm_profile_assignments p JOIN mdm_profiles b ON b.id=p.desired_profile_id
 WHERE p.enrolment_id=ANY($1::uuid[]) AND p.desired_present
 ORDER BY p.enrolment_id,p.profile_identifier,p.id LIMIT $2`, ids, bound)
	if err := read(profiles, err, func(rows pgx.Rows, id *uuid.UUID, row *assignedPayload) error {
		row.payload.Kind, row.body.kind = settingoverlap.KindProfile, settingoverlap.KindProfile
		return rows.Scan(id, &row.payload.ID, &row.payload.Identifier, &row.payload.Name, &row.body.id, &row.bytes)
	}); err != nil {
		return nil, err
	}
	declarations, err := tx.Query(ctx, `SELECT a.enrolment_id,a.id::text,d.identifier,d.display_name,d.declaration_class,d.declaration_type,h.id,octet_length(h.payload::text)
 FROM mdm_declaration_assignments a
 JOIN mdm_declarations d ON d.id=a.declaration_id AND `+builderread.OperatorDeclarationSQL()+`
 JOIN mdm_declaration_revisions h ON h.id=d.current_revision_id AND h.declaration_id=d.id
 WHERE a.enrolment_id=ANY($1::uuid[])
 ORDER BY a.enrolment_id,d.identifier,a.id LIMIT $2`, ids, bound)
	if err := read(declarations, err, func(rows pgx.Rows, id *uuid.UUID, row *assignedPayload) error {
		row.payload.Kind, row.body.kind = settingoverlap.KindDeclaration, settingoverlap.KindDeclaration
		return rows.Scan(id, &row.payload.ID, &row.payload.Identifier, &row.payload.Name, &row.body.class, &row.body.declarationType, &row.body.id, &row.bytes)
	}); err != nil {
		return nil, err
	}
	return out, nil
}

// payloadBodies parses each distinct body once, however many enrolments have
// it. Bodies are read only to name their keys; none leaves this type.
type payloadBodies struct {
	wanted map[payloadBody]bool
	bytes  int64
	read   map[payloadBody]settingoverlap.Read
}

func newPayloadBodies() *payloadBodies {
	return &payloadBodies{wanted: map[payloadBody]bool{}, read: map[payloadBody]settingoverlap.Read{}}
}

// add wants every body of one enrolment, unless the distinct bodies wanted
// would then pass maximum or maximumBytes: it then adds none and says so.
func (b *payloadBodies) add(rows []assignedPayload, maximum int, maximumBytes int64) bool {
	fresh, bytes := map[payloadBody]bool{}, b.bytes
	for _, row := range rows {
		if !b.wanted[row.body] && !fresh[row.body] {
			fresh[row.body] = true
			bytes += row.bytes
		}
	}
	if len(b.wanted)+len(fresh) > maximum || bytes > maximumBytes {
		return false
	}
	for body := range fresh {
		b.wanted[body] = true
	}
	b.bytes = bytes
	return true
}

func (b *payloadBodies) load(ctx context.Context, tx pgx.Tx) error {
	profiles, declarations := []uuid.UUID{}, []uuid.UUID{}
	byRevision := map[uuid.UUID]payloadBody{}
	for body := range b.wanted {
		if body.kind == settingoverlap.KindProfile {
			profiles = append(profiles, body.id)
		} else {
			declarations = append(declarations, body.id)
			byRevision[body.id] = body
		}
	}
	// Rows stream, so one raw body is held at a time.
	each := func(rows pgx.Rows, err error, parse func(uuid.UUID, []byte)) error {
		if err != nil {
			return ErrUnavailable
		}
		defer rows.Close()
		for rows.Next() {
			var id uuid.UUID
			var raw []byte
			if err := rows.Scan(&id, &raw); err != nil {
				return ErrUnavailable
			}
			parse(id, raw)
		}
		if rows.Err() != nil {
			return ErrUnavailable
		}
		return nil
	}
	rows, err := tx.Query(ctx, `SELECT id,raw_profile FROM mdm_profiles WHERE id=ANY($1::uuid[])`, profiles)
	if err := each(rows, err, func(id uuid.UUID, raw []byte) {
		b.read[payloadBody{kind: settingoverlap.KindProfile, id: id}] = settingoverlap.ReadProfile(raw)
	}); err != nil {
		return err
	}
	rows, err = tx.Query(ctx, `SELECT id,payload FROM mdm_declaration_revisions WHERE id=ANY($1::uuid[])`, declarations)
	return each(rows, err, func(id uuid.UUID, raw []byte) {
		body := byRevision[id]
		b.read[body] = settingoverlap.ReadDeclaration(body.class, body.declarationType, raw)
	})
}

// assignedPayloads reads every payload assigned to the enrolment with the
// settings it sets.
func (s *Service) assignedPayloads(ctx context.Context, tx pgx.Tx, id uuid.UUID) ([]settingoverlap.Payload, error) {
	assigned, err := s.assignedPayloadRows(ctx, tx, []uuid.UUID{id})
	if err != nil {
		return nil, err
	}
	bodies := newPayloadBodies()
	bodies.add(assigned[id], math.MaxInt, math.MaxInt64)
	if err := bodies.load(ctx, tx); err != nil {
		return nil, err
	}
	payloads := []settingoverlap.Payload{}
	for _, row := range assigned[id] {
		row.payload.Settings = bodies.read[row.body].Settings
		row.payload.PayloadTypes = bodies.read[row.body].PayloadTypes
		payloads = append(payloads, row.payload)
	}
	return payloads, nil
}

// settingOverlaps lists the settings two or more of the enrolment's assigned
// payloads set.
func (s *Service) settingOverlaps(ctx context.Context, tx pgx.Tx, id uuid.UUID, result *Configuration) error {
	payloads, err := s.assignedPayloads(ctx, tx, id)
	if err != nil {
		return err
	}
	platforms, err := devicePlatforms(ctx, tx, []uuid.UUID{id})
	if err != nil {
		return err
	}
	result.SingleCopyClashes = settingoverlap.SingleCopyClashes(platforms[id], payloads)
	overlaps := settingoverlap.WithoutClashes(settingoverlap.Overlaps(payloads), result.SingleCopyClashes)
	if int64(len(overlaps)) > s.maximum {
		overlaps = overlaps[:s.maximum]
		result.SettingOverlapsTruncated = true
	}
	result.SettingOverlaps = overlaps
	return nil
}

// devicePlatforms names each enrolment's device platform.
func devicePlatforms(ctx context.Context, tx pgx.Tx, ids []uuid.UUID) (map[uuid.UUID]string, error) {
	rows, err := tx.Query(ctx, `SELECT e.id,COALESCE(d.platform,'') FROM mdm_enrolments e JOIN mdm_devices d USING(device_channel_id) WHERE e.id=ANY($1::uuid[])`, ids)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	out := map[uuid.UUID]string{}
	for rows.Next() {
		var id uuid.UUID
		var platform string
		if err := rows.Scan(&id, &platform); err != nil {
			return nil, ErrUnavailable
		}
		out[id] = platform
	}
	if rows.Err() != nil {
		return nil, ErrUnavailable
	}
	return out, nil
}

// Keep display names out of layering.Source: it is immutable evidence and
// also participates in the selection digest.
func nameSelectors(ctx context.Context, tx pgx.Tx, session auth.Session, now time.Time, entries []Entry) error {
	groupIDs := []uuid.UUID{}
	for _, entry := range entries {
		if entry.Source.SelectorKind != "group" {
			continue
		}
		id, err := canonicalID(entry.Source.SelectorID)
		if err != nil {
			return ErrUnavailable
		}
		groupIDs = append(groupIDs, id)
	}
	if len(groupIDs) == 0 {
		return nil
	}
	// The secondary capability check covers the enrolment. A device can also
	// belong to groups outside that grant. Apply the groups list predicate
	// with assignments that independently qualify for both reads.
	actor, err := auth.ResolveActorForSession(ctx, tx, session, now, authz.FleetRead, auth.LockNone)
	if err != nil {
		return ErrUnavailable
	}
	qualified, err := auth.QualifyForList(ctx, tx, actor, auth.OperationFor("layerread.selector-names", authz.FleetRead, authz.DeviceGroupsRead))
	if err != nil || len(qualified) == 0 {
		return nil
	}
	rows, err := tx.Query(ctx, `WITH access_scope AS MATERIALIZED (
		SELECT fleet, group_id FROM public.access_rows($2::uuid, $3::uuid[], false, NULL::uuid[])
	)
	SELECT g.id::text,g.name FROM device_groups g
	WHERE g.id=ANY($1::uuid[])
	  AND (EXISTS (SELECT 1 FROM access_scope WHERE fleet) OR EXISTS (SELECT 1 FROM access_scope sc WHERE sc.group_id = g.id))`,
		groupIDs, actor.Principal.UserID, qualified)
	if err != nil {
		return ErrUnavailable
	}
	defer rows.Close()
	names := map[string]string{}
	for rows.Next() {
		var id, name string
		if err := rows.Scan(&id, &name); err != nil {
			return ErrUnavailable
		}
		names[id] = name
	}
	if rows.Err() != nil {
		return ErrUnavailable
	}
	for i := range entries {
		if entries[i].Source.SelectorKind == "group" {
			entries[i].SelectorName = names[entries[i].Source.SelectorID]
		}
	}
	return nil
}
