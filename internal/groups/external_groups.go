package groups

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/externaldevicemetadata"
)

// externalMembership is one enrolment's matched membership and, under a
// maximum age, when the evidence identifying it stops being current.
type externalMembership struct {
	ids        []string
	validUntil time.Time
}

type externalGroupMatches struct {
	endpoints, enrolments map[uuid.UUID]externalMembership
}

// Match every active enrolment against the directory once, before filtering
// subjects. Keep the directory's own match across an update or checkout
// only for the same linked or bound endpoint. A verified enrolment can also
// supply membership when its current identity matches the directory.
func readExternalGroups(ctx context.Context, tx pgx.Tx, snapshot uuid.UUID, opts verdictReadOptions, now time.Time) (*externalGroupMatches, error) {
	if opts.external != nil && opts.maximumAge == 0 && opts.external.enrolments != nil {
		return opts.external, nil
	}
	type claim struct {
		claims int
		groups []string
		known  bool
	}
	records := map[string]*claim{}
	result := &externalGroupMatches{endpoints: map[uuid.UUID]externalMembership{}, enrolments: map[uuid.UUID]externalMembership{}}
	candidates := map[string][]uuid.UUID{}
	rows, err := tx.Query(ctx, `SELECT r.serial_number,r.model,r.operating_system,r.os_version,r.group_membership_state='collected',r.transitive_group_ids,c.endpoint_id
 FROM external_device_metadata_records r LEFT JOIN external_device_metadata_correlations c
 ON c.snapshot_id=r.snapshot_id AND c.provider_configuration_id=r.provider_configuration_id AND c.external_record_id=r.id AND c.status IN ('verified','high')
 WHERE r.snapshot_id=$1`, snapshot)
	if err != nil {
		return nil, verdictReadFailure{cause: err}
	}
	defer rows.Close()
	for rows.Next() {
		var serial, model, system, version *string
		var collected bool
		var encoded []byte
		var endpoint *uuid.UUID
		if err := rows.Scan(&serial, &model, &system, &version, &collected, &encoded, &endpoint); err != nil {
			return nil, verdictReadFailure{cause: err}
		}
		key, complete := externaldevicemetadata.IdentityKey(serial, model, system, version)
		if !complete {
			continue
		}
		var groups []string
		if json.Unmarshal(encoded, &groups) != nil {
			return nil, ErrUnavailable
		}
		if records[key] == nil {
			records[key] = &claim{known: collected, groups: groups}
		}
		// A binding names this record even if another shares its identity.
		if endpoint != nil && collected {
			result.endpoints[*endpoint] = externalMembership{ids: groups}
			number := strings.ToUpper(strings.TrimSpace(*serial))
			candidates[number] = append(candidates[number], *endpoint)
		}
		records[key].claims++
	}
	if err := rows.Err(); err != nil {
		return nil, verdictReadFailure{cause: err}
	}
	// Ambiguity is judged over every eligible enrolment, whichever the caller asked about.
	rows, err = tx.Query(ctx, `SELECT enrolment.id,d.serial_number,d.model_identifier,d.platform,d.model_family,d.os_version,o.observed_at,
 enrolment.enabled AND NOT enrolment.checked_out,ep.id,coalesce(c.agent_device_id,binding.agent_device_id)
 FROM mdm_enrolments AS enrolment JOIN mdm_devices d USING(device_channel_id)
 LEFT JOIN mdm_agent_device_correlations c ON c.device_channel_id=d.device_channel_id AND c.status='verified'
 LEFT JOIN managed_endpoints ep ON ep.id=c.agent_device_id AND ep.status='active'
 LEFT JOIN (`+latestAgentBinding+`) binding ON binding.device_channel_id=d.device_channel_id
 LEFT JOIN mdm_device_os_observations o ON o.device_channel_id=d.device_channel_id
 AND o.os_version=d.os_version AND o.authentication_generation=d.authentication_generation
 WHERE enrolment.user_channel_id IS NULL`)
	if err != nil {
		return nil, verdictReadFailure{cause: err}
	}
	defer rows.Close()
	matched := map[uuid.UUID][]string{}
	confirmed := map[uuid.UUID]uuid.UUID{}
	enrolments := map[string]int{}
	witnessed := map[uuid.UUID]time.Time{}
	for rows.Next() {
		var id uuid.UUID
		var serial, model, platform, family, version *string
		var observed *time.Time
		var active bool
		var endpoint, linked *uuid.UUID
		if err := rows.Scan(&id, &serial, &model, &platform, &family, &version, &observed, &active, &endpoint, &linked); err != nil {
			return nil, verdictReadFailure{cause: err}
		}
		if serial != nil {
			for _, candidate := range candidates[strings.ToUpper(strings.TrimSpace(*serial))] {
				if linked == nil || candidate != *linked {
					delete(result.endpoints, candidate)
				}
			}
		}
		if endpoint != nil {
			confirmed[id] = *endpoint
		}
		if !active || platform == nil {
			continue
		}
		// An unwitnessed version still makes another enrolment's match ambiguous.
		if observed != nil && !observed.After(now) && version != nil && validNumericDottedVersion(*version) {
			witnessed[id] = *observed
		}
		systems := []string{*platform}
		if *platform == "ios" && family != nil && *family == "iPad" {
			// Directories report an iPad as either system.
			systems = []string{"ios", "ipados"}
		}
		for _, system := range systems {
			if key, complete := externaldevicemetadata.IdentityKey(serial, model, &system, version); complete && records[key] != nil {
				matched[id] = append(matched[id], key)
				enrolments[key]++
			}
		}
	}
	if err := rows.Err(); err != nil {
		return nil, verdictReadFailure{cause: err}
	}
	for id, keys := range matched {
		record := records[keys[0]]
		observed, ok := witnessed[id]
		if !ok || len(keys) != 1 || record.claims != 1 || !record.known || enrolments[keys[0]] != 1 {
			continue
		}
		membership := externalMembership{ids: record.groups}
		if opts.maximumAge > 0 {
			if !opts.current(observed, now, opts.maximumAge) {
				continue
			}
			earlierBoundary(&membership.validUntil, observed.Add(opts.maximumAge), now)
		}
		if endpoint, ok := confirmed[id]; ok {
			result.endpoints[endpoint] = membership
		} else {
			result.enrolments[id] = membership
		}
	}
	if opts.external != nil && opts.maximumAge == 0 {
		*opts.external = *result
	}
	return result, nil
}
