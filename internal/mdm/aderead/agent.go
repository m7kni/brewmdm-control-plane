package aderead

import (
	"context"
	"errors"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
)

const agentFacts = `SELECT head.device_id,COALESCE(o.facts#>>'{hardware,serialNumber}','') AS serial_number,COALESCE(o.facts#>>'{hardware,modelIdentifier}','') AS model_identifier,COALESCE(o.facts#>>'{operatingSystem,name}','') AS operating_system,COALESCE(o.facts#>>'{operatingSystem,version}','') AS os_version FROM device_fact_heads head JOIN device_fact_observations o ON o.id=head.observation_id JOIN managed_endpoints endpoint ON endpoint.id=head.device_id WHERE endpoint.status='active'`

// attachAgents gives each active enrolment the agent of its channel. It
// re-evaluates only the complete-current-tuple equivalence classes of those
// channels in this same snapshot. All MDM and active agent peers in a class
// participate, including peers without ADE lineage, so preselection cannot hide
// an ambiguity. Stored correlations and explicit bindings still cannot donate
// missing facts.
func (s *Service) attachAgents(ctx context.Context, snap *snapshot, enrolments []projection) error {
	channels := []string{}
	for _, e := range enrolments {
		if _, known := snap.agents[e.channel]; e.Active != nil && !known {
			channels = append(channels, e.channel)
		}
	}
	if len(channels) > 0 {
		rows, err := snap.tx.Query(ctx, `SELECT COALESCE(serial_number,''),COALESCE(model_identifier,''),COALESCE(operating_system,''),COALESCE(os_version,'') FROM mdm_devices WHERE device_channel_id=ANY($1::text[])`, channels)
		if err != nil {
			return ErrUnavailable
		}
		classes, seen := []tupleClass{}, map[tupleClass]bool{}
		var serial, model, os, version string
		if _, err = pgx.ForEachRow(rows, []any{&serial, &model, &os, &version}, func() error {
			if class, complete := newTupleClass(serial, model, os, version); complete && !seen[class] {
				seen[class] = true
				classes = append(classes, class)
			}
			return nil
		}); err != nil {
			return ErrUnavailable
		}
		if err = s.correlate(ctx, snap, classes); err != nil {
			return err
		}
	}
	for _, e := range enrolments {
		if e.Active == nil {
			continue
		}
		e.Active.Agent = Agent{Status: "uncorrelated"}
		if a, ok := snap.agents[e.channel]; ok {
			e.Active.Agent = a
		}
	}
	return nil
}

func (s *Service) agentChannels(ctx context.Context, snap *snapshot, id string) ([]string, error) {
	var a mdm.AgentDeviceIdentity
	err := snap.tx.QueryRow(ctx, agentFacts+` AND head.device_id=$1`, id).Scan(&a.DeviceID, &a.SerialNumber, &a.ModelIdentifier, &a.OperatingSystem, &a.OSVersion)
	if errors.Is(err, pgx.ErrNoRows) {
		return []string{}, nil
	}
	if err != nil {
		return nil, ErrUnavailable
	}
	if class, complete := newTupleClass(a.SerialNumber, a.ModelIdentifier, a.OperatingSystem, a.OSVersion); complete {
		if err = s.correlate(ctx, snap, []tupleClass{class}); err != nil {
			return nil, err
		}
	}
	channels := []string{}
	for channel, result := range snap.agents {
		if result.DeviceID != nil && *result.DeviceID == id {
			channels = append(channels, channel)
		}
	}
	return channels, nil
}

// correlate records the agent of every channel in each class. One scan with all
// the serials finds the candidates. Each class then selects its own peers from
// them, up to the snapshot bound, and is correlated by itself.
func (s *Service) correlate(ctx context.Context, snap *snapshot, classes []tupleClass) error {
	if len(classes) == 0 {
		return nil
	}
	var serials, models, systems, versions []string
	for _, class := range classes {
		serials = append(serials, class.serial)
		models = append(models, class.model)
		systems = append(systems, class.os)
		versions = append(versions, class.version)
	}
	// Each pattern is anchored at both ends, so the alternation matches exactly
	// the serials that one of them matches.
	params := []any{tupleTrim, strings.Join(serials, "|"), serials, models, systems, versions, s.maximumItems + 1}
	devices := make([][]mdm.DeviceIdentity, len(classes))
	channels := []string{}
	var ordinal int
	var d mdm.DeviceIdentity
	rows, err := snap.tx.Query(ctx, `WITH candidates AS MATERIALIZED (
 SELECT device_channel_id,serial_number,model_identifier,operating_system,os_version FROM mdm_devices
 WHERE NOT EXISTS(SELECT 1 FROM mdm_enrolments ue WHERE ue.device_channel_id=mdm_devices.device_channel_id AND ue.enrolment_type IN ('user-enrollment-device','user-enrollment'))
 AND btrim(serial_number,$1) COLLATE "C" ~ $2
 )
 SELECT wanted.ordinal,peer.device_channel_id,peer.serial_number,peer.model_identifier,peer.operating_system,peer.os_version
 FROM unnest($3::text[],$4::text[],$5::text[],$6::text[]) WITH ORDINALITY AS wanted(serial,model,os,version,ordinal)
 CROSS JOIN LATERAL (
 SELECT * FROM candidates c
 WHERE btrim(c.serial_number,$1) COLLATE "C" ~ wanted.serial AND btrim(c.model_identifier,$1) COLLATE "C"=wanted.model
 AND btrim(c.operating_system,$1) COLLATE "C" ~ wanted.os AND btrim(c.os_version,$1) COLLATE "C" ~ wanted.version
 ORDER BY c.device_channel_id LIMIT $7
 ) peer`, params...)
	if err != nil {
		return ErrUnavailable
	}
	if _, err = pgx.ForEachRow(rows, []any{&ordinal, &d.DeviceChannelID, &d.SerialNumber, &d.ModelIdentifier, &d.OperatingSystem, &d.OSVersion}, func() error {
		devices[ordinal-1] = append(devices[ordinal-1], d)
		channels = append(channels, d.DeviceChannelID)
		return s.withinBound(uint64(len(devices[ordinal-1])))
	}); err != nil {
		return ErrUnavailable
	}
	if len(channels) == 0 {
		return nil
	}
	agents := make([][]mdm.AgentDeviceIdentity, len(classes))
	var a mdm.AgentDeviceIdentity
	rows, err = snap.tx.Query(ctx, `WITH candidates AS MATERIALIZED (`+agentFacts+`
 AND btrim(o.facts#>>'{hardware,serialNumber}',$1) COLLATE "C" ~ $2
 )
 SELECT wanted.ordinal,peer.device_id,peer.serial_number,peer.model_identifier,peer.operating_system,peer.os_version
 FROM unnest($3::text[],$4::text[],$5::text[],$6::text[]) WITH ORDINALITY AS wanted(serial,model,os,version,ordinal)
 CROSS JOIN LATERAL (
 SELECT * FROM candidates c
 WHERE btrim(c.serial_number,$1) COLLATE "C" ~ wanted.serial AND btrim(c.model_identifier,$1) COLLATE "C"=wanted.model
 AND btrim(c.operating_system,$1) COLLATE "C" ~ wanted.os AND btrim(c.os_version,$1) COLLATE "C" ~ wanted.version
 ORDER BY c.device_id LIMIT $7
 ) peer`, params...)
	if err != nil {
		return ErrUnavailable
	}
	if _, err = pgx.ForEachRow(rows, []any{&ordinal, &a.DeviceID, &a.SerialNumber, &a.ModelIdentifier, &a.OperatingSystem, &a.OSVersion}, func() error {
		agents[ordinal-1] = append(agents[ordinal-1], a)
		return s.withinBound(uint64(len(agents[ordinal-1])))
	}); err != nil {
		return ErrUnavailable
	}
	bindings := map[string]uuid.UUID{}

	var channel, status string
	var bound, resolved *uuid.UUID
	var resolution *string
	// A channel has at most one stored correlation.
	rows, err = snap.tx.Query(ctx, `SELECT d.device_channel_id,c.agent_device_id,coalesce(c.status,''),r.resolution,r.agent_device_id FROM mdm_devices d LEFT JOIN mdm_agent_device_correlations c USING(device_channel_id) LEFT JOIN LATERAL (SELECT resolution,agent_device_id FROM mdm_correlation_resolutions WHERE device_channel_id=d.device_channel_id ORDER BY created_at DESC,id DESC LIMIT 1) r ON true WHERE d.device_channel_id=ANY($1::text[])`, channels)
	if err != nil {
		return ErrUnavailable
	}
	if _, err = pgx.ForEachRow(rows, []any{&channel, &bound, &status, &resolution, &resolved}, func() error {
		if resolution != nil && *resolution == "bind" && resolved != nil {
			bindings[channel] = *resolved
		} else if resolution == nil && status == mdm.CorrelationVerified && bound != nil {
			bindings[channel] = *bound
		}
		return nil
	}); err != nil {
		return ErrUnavailable
	}
	if snap.agents == nil {
		snap.agents = map[string]Agent{}
	}
	for i := range classes {
		results := mdm.CorrelateAgentDevices(devices[i], agents[i], bindings)
		counts := map[uuid.UUID]int{}
		for _, r := range results {
			if r.AgentDeviceID != uuid.Nil {
				counts[r.AgentDeviceID]++
			}
		}
		for _, r := range results {
			a := Agent{Status: r.Status}
			if r.AgentDeviceID != uuid.Nil && counts[r.AgentDeviceID] > 1 {
				a.Status = "conflict"
			} else if r.AgentDeviceID != uuid.Nil {
				id := r.AgentDeviceID.String()
				a.DeviceID = &id
			}
			snap.agents[r.DeviceChannelID] = a
		}
	}
	return nil
}

// withinBound refuses more rows for one device or class than the snapshot bound.
func (s *Service) withinBound(rows uint64) error {
	if rows > s.maximumItems {
		return ErrUnavailable
	}
	return nil
}
