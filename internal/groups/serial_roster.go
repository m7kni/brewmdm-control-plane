package groups

import (
	"context"
	"regexp"
	"slices"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// SerialQueryer is the read seam a serial roster needs from its caller's snapshot.
type SerialQueryer interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
	QueryRow(context.Context, string, ...any) pgx.Row
}

// SerialRoster compares a static group with the serial numbers that name its
// members. Serials identify hardware, so callers never log one.
type SerialRoster struct {
	// Endpoints and Enrolments are the members the serials name here.
	Endpoints, Enrolments []string
	// AgentOnly lists selected serials known only from agent reports.
	AgentOnly []string
	// Current holds the serials of the devices in the group now.
	Current []string
	// Unidentified counts active members with no serial, or more than one.
	Unidentified int
	// Waiting serials name no device enrolled here.
	Waiting []string
	// Ambiguous serials do not name exactly one device. None is guessed, so
	// duplicate reports add neither agent and leave existing members in place.
	Ambiguous []string
	// Leaving holds the MDM enrolments that the serials no longer name.
	Leaving []SerialEnrolment
	// InSync means the active members are exactly Endpoints and Enrolments.
	InSync bool
}

// SerialEnrolment is an MDM enrolment. Its serial is empty when BrewMDM has no
// usable one: Apple withholds the serial number of a personal device.
type SerialEnrolment struct {
	ID     uuid.UUID
	Serial string
}

// serialPattern is what an MDM device's stored serial number can hold.
var serialPattern = regexp.MustCompile(`^[!-~]{1,127}$`)

// ValidSerial reports whether a value can be the serial number of a device.
func ValidSerial(serial string) bool { return serialPattern.MatchString(serial) }

type serialDevice struct {
	Endpoint  bool
	AgentOnly bool
	ID        uuid.UUID
	Serials   []string
	Member    bool
}

// SerialGroup names the devices that one static group should hold. A nil ID is
// a group with no members yet.
type SerialGroup struct {
	ID      uuid.UUID
	Serials []string
}

// ReadSerialRoster is ReadSerialRosters for one group.
func ReadSerialRoster(ctx context.Context, q SerialQueryer, group uuid.UUID, serials []string) (SerialRoster, error) {
	rosters, err := ReadSerialRosters(ctx, q, []SerialGroup{{ID: group, Serials: serials}})
	if err != nil {
		return SerialRoster{}, err
	}
	return rosters[0], nil
}

// Select the latest decision before filtering so an unbind always wins.
const latestAgentBinding = `SELECT DISTINCT ON (device_channel_id) device_channel_id,agent_device_id
 FROM mdm_correlation_resolutions ORDER BY device_channel_id,created_at DESC,id DESC`

// A system update can put the agent and MDM versions out of step. Allow a
// bound agent to keep reporting its serial only while its contact is current.
const boundSerialReports = `SELECT latest.device_channel_id,ep.id AS endpoint_id,
 upper(nullif(btrim(obs.facts #>> '{hardware,serialNumber}'),'')) AS serial
 FROM (` + latestAgentBinding + `) latest
 JOIN managed_endpoints ep ON ep.id=latest.agent_device_id AND ep.status='active'
 JOIN device_fact_heads head ON head.device_id=ep.id
 JOIN device_fact_observations obs ON obs.id=head.observation_id
 CROSS JOIN endpoint_liveness_runtime_policy policy
 WHERE ep.first_authoritative_activity_at IS NOT NULL AND ep.last_seen_at >= now() - policy.stale_after`

// Only a live verified link supplies a serial without an agent report.
// Keep agents with no usable serial so a plan can account for departures.
const serialSubjects = `WITH enrolled AS MATERIALIZED (
 SELECT enrolment.id,upper(nullif(btrim(device.serial_number),'')) AS serial,
        enrolment.enabled AND NOT enrolment.checked_out AS active,
        coalesce(ep.id,bound.endpoint_id) AS endpoint_id
 FROM mdm_enrolments enrolment JOIN mdm_devices device USING(device_channel_id)
 LEFT JOIN mdm_agent_device_correlations c ON c.device_channel_id=device.device_channel_id AND c.status='verified'
 LEFT JOIN managed_endpoints ep ON ep.id=c.agent_device_id AND ep.status='active'
 LEFT JOIN (` + boundSerialReports + `) bound ON c.id IS NULL AND bound.device_channel_id=device.device_channel_id
 AND bound.serial=upper(btrim(device.serial_number))
 WHERE enrolment.user_channel_id IS NULL
), reported AS (
 SELECT head.device_id,upper(nullif(btrim(obs.facts #>> '{hardware,serialNumber}'),'')) AS serial
 FROM device_fact_heads head JOIN device_fact_observations obs ON obs.id=head.observation_id
), device AS MATERIALIZED (
 SELECT true AS endpoint,ep.id,confirmed.serials IS NULL AS agent_only,
        coalesce(confirmed.serials,array_remove(ARRAY[report.serial],NULL)) AS serials
 FROM managed_endpoints ep
 LEFT JOIN (SELECT endpoint_id,array_agg(DISTINCT serial) AS serials FROM enrolled
            WHERE active AND endpoint_id IS NOT NULL AND serial IS NOT NULL GROUP BY endpoint_id) confirmed ON confirmed.endpoint_id=ep.id
 LEFT JOIN (SELECT * FROM reported r WHERE NOT EXISTS (SELECT 1 FROM enrolled e WHERE e.serial=r.serial
            AND (e.active OR e.endpoint_id IS DISTINCT FROM r.device_id))) report ON report.device_id=ep.id
 WHERE ep.status='active'
 UNION ALL
 SELECT false,id,false,array_remove(ARRAY[serial],NULL) FROM enrolled WHERE active AND endpoint_id IS NULL
)`

func ruleUsesSerial(rule Rule) bool {
	return ruleUsesFact(rule, func(p Predicate) bool { return p.Fact == "serial_number" || p.Fact == migrationWaveFact })
}

// An ambiguous report cannot add an agent. A saved rule may keep its existing
// member while the same serial still matches. A new preview has no prior group.
const uniqueEndpointSerialJoin = ` LEFT JOIN (` + serialSubjects + `
       SELECT id,serial,agent_only FROM (
         SELECT id,serials[1] AS serial,agent_only,count(*) OVER (PARTITION BY serials[1]) AS reports
         FROM device WHERE endpoint AND cardinality(serials)=1
       ) candidate WHERE reports=1 OR (agent_only AND EXISTS (
         SELECT 1 FROM device_groups g JOIN device_group_memberships m ON m.group_id=g.id AND m.revision=g.current_revision
         WHERE g.id=$4 AND m.endpoint_id=candidate.id))
      ) identity ON identity.id=endpoint.id `

// ReadSerialRosters resolves each group's serials, which are upper case and
// unique, against the active devices, and answers in the order asked. A device
// counts once: by its agent, or by its MDM enrolment when no agent stands for
// it. A member that has since left management is ignored, and the next revision
// drops it. The fleet is read once however many groups there are, because a
// plan has a time limit.
func ReadSerialRosters(ctx context.Context, q SerialQueryer, wanted []SerialGroup) ([]SerialRoster, error) {
	if len(wanted) == 0 {
		return nil, nil
	}
	ids, positions, serials := make([]uuid.UUID, len(wanted)), []int64{}, []string{}
	for i, group := range wanted {
		ids[i] = group.ID
		for _, serial := range group.Serials {
			positions, serials = append(positions, int64(i+1)), append(serials, serial)
		}
	}
	rows, err := q.Query(ctx, serialSubjects+`, target AS (
 SELECT target.position,g.id,g.current_revision FROM unnest($1::uuid[]) WITH ORDINALITY AS target(id,position) JOIN device_groups AS g ON g.id=target.id
), member AS (
 SELECT target.position,true AS endpoint,m.endpoint_id AS id FROM target JOIN device_group_memberships AS m ON m.group_id=target.id AND m.revision=target.current_revision
 UNION ALL
 SELECT target.position,false,m.enrolment_id FROM target JOIN device_group_enrolment_memberships AS m ON m.group_id=target.id AND m.revision=target.current_revision
), match AS (
 SELECT member.position,device.endpoint,device.id,device.serials,device.agent_only,true AS member
 FROM device JOIN member ON member.endpoint=device.endpoint AND member.id=device.id
 UNION ALL
 SELECT wanted.position,known.endpoint,known.id,known.serials,known.agent_only,false
 FROM (SELECT device.*,unnest(device.serials) AS serial FROM device) AS known
 JOIN unnest($2::bigint[],$3::text[]) AS wanted(position,serial) ON wanted.serial=known.serial
)
SELECT position,endpoint,id,serials,agent_only,bool_or(member) FROM match GROUP BY position,endpoint,id,serials,agent_only ORDER BY position,id`, ids, positions, serials)
	if err != nil {
		return nil, ErrUnavailable
	}
	devices := make([][]serialDevice, len(wanted))
	var position int64
	var device serialDevice
	if _, err := pgx.ForEachRow(rows, []any{&position, &device.Endpoint, &device.ID, &device.Serials, &device.AgentOnly, &device.Member}, func() error {
		found := device
		found.Serials = slices.Clone(device.Serials)
		devices[position-1] = append(devices[position-1], found)
		return nil
	}); err != nil {
		return nil, ErrUnavailable
	}
	rosters := make([]SerialRoster, len(wanted))
	for i, group := range wanted {
		rosters[i] = serialRoster(devices[i], group.Serials)
	}
	return rosters, nil
}

func serialRoster(devices []serialDevice, serials []string) SerialRoster {
	roster := SerialRoster{Endpoints: []string{}, Enrolments: []string{}, Current: []string{}, InSync: true}
	named := map[string][]serialDevice{}
	for _, serial := range serials {
		named[serial] = nil
	}
	for i := range devices {
		// An agent can report text that no document can hold.
		devices[i].Serials = slices.DeleteFunc(devices[i].Serials, func(serial string) bool { return !ValidSerial(serial) })
		device := devices[i]
		for _, serial := range device.Serials {
			if _, ok := named[serial]; ok {
				named[serial] = append(named[serial], device)
			}
		}
	}
	wanted := make(map[uuid.UUID]bool, len(devices))
	for _, serial := range serials {
		matches := named[serial]
		exact := len(matches) == 1 && len(matches[0].Serials) == 1
		switch {
		case exact && matches[0].AgentOnly:
			roster.AgentOnly = append(roster.AgentOnly, serial)
		case len(matches) == 0:
			roster.Waiting = append(roster.Waiting, serial)
		case !exact:
			roster.Ambiguous = append(roster.Ambiguous, serial)
		}
		for _, device := range matches {
			if exact || device.Member {
				wanted[device.ID] = true
			}
		}
	}
	for _, device := range devices {
		if wanted[device.ID] {
			if device.Endpoint {
				roster.Endpoints = append(roster.Endpoints, device.ID.String())
			} else {
				roster.Enrolments = append(roster.Enrolments, device.ID.String())
			}
		}
		roster.InSync = roster.InSync && device.Member == wanted[device.ID]
		if !device.Member {
			continue
		}
		known := slices.DeleteFunc(slices.Clone(device.Serials), func(serial string) bool { return len(named[serial]) == 0 })
		if len(known) == 0 {
			known = device.Serials
		}
		if !wanted[device.ID] && !device.Endpoint {
			leaving := SerialEnrolment{ID: device.ID}
			if len(known) == 1 {
				leaving.Serial = known[0]
			}
			roster.Leaving = append(roster.Leaving, leaving)
		}
		switch {
		case wanted[device.ID] || len(known) == 1:
			roster.Current = append(roster.Current, known...)
		default:
			roster.Unidentified++
		}
	}
	slices.Sort(roster.Current)
	roster.Current = slices.Compact(roster.Current)
	return roster
}

// ReadLayerPriority returns a group's layer priority, or nil when it has none.
func ReadLayerPriority(ctx context.Context, q SerialQueryer, group uuid.UUID) (*int32, error) {
	var priority *int32
	if err := q.QueryRow(ctx, `SELECT (SELECT priority FROM mdm_layer_group_priorities WHERE group_id=$1)`, group).Scan(&priority); err != nil {
		return nil, ErrUnavailable
	}
	return priority, nil
}
