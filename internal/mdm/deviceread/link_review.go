package deviceread

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// LinkRecord keeps each source's observations separate for comparison.
type LinkRecord struct {
	SerialNumber    string     `json:"serialNumber"`
	ModelIdentifier string     `json:"modelIdentifier"`
	OSVersion       string     `json:"osVersion"`
	LastContactAt   *time.Time `json:"lastContactAt"`
	EnrolledAt      time.Time  `json:"enrolledAt"`
}

// LinkClaimant identifies one active agent reporting the Mac's current facts.
type LinkClaimant struct {
	DeviceID     uuid.UUID `json:"deviceId"`
	Name         string    `json:"name"`
	LastReportAt time.Time `json:"lastReportAt"`
	LinkRecord
}

// LinkSuggestion is an unresolved Mac link and all of its matching agents.
type LinkSuggestion struct {
	EnrolmentID     uuid.UUID      `json:"enrolmentId"`
	DeviceChannelID string         `json:"deviceChannelId"`
	Status          string         `json:"status"`
	Enrolment       LinkRecord     `json:"enrolment"`
	Agents          []LinkClaimant `json:"agents"`
}

func requireLinkReviewer(ctx context.Context, tx pgx.Tx, session auth.Session) error {
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return ErrUnavailable
	}
	principal, err := auth.ObserveActorPrincipal(ctx, tx, session, now)
	if errors.Is(err, auth.ErrSessionUnavailable) {
		return ErrForbidden
	}
	if err != nil {
		return ErrUnavailable
	}
	// The group management capability is grantable. Reviewing links is
	// reserved to the built-in presets that carry it.
	if principal.CustomRoleID.Valid || !principal.Capabilities.Has(authz.DeviceGroupsManage) {
		return ErrForbidden
	}
	return nil
}

// LinkSuggestions returns a single bounded snapshot. A partial set could hide
// another claimant, so the read fails if either identity set exceeds its bound.
func (service *Service) LinkSuggestions(ctx context.Context, session auth.Session) ([]LinkSuggestion, error) {
	var result []LinkSuggestion
	err := store.WithTx(ctx, service.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if err := requireLinkReviewer(ctx, tx, session); err != nil {
			return err
		}
		devices, err := readMDMDevices(ctx, tx, service.maximumItems)
		if err != nil {
			return err
		}
		agents, err := readAgentDevices(ctx, tx, service.maximumItems)
		if err != nil {
			return err
		}
		result, err = readSuggestions(ctx, tx, devices, agents)
		return err
	})
	return result, err
}

func checkReviewedLink(ctx context.Context, tx pgx.Tx, channel string, expected, chosen *uuid.UUID) error {
	var status string
	var linked *uuid.UUID
	err := tx.QueryRow(ctx, `SELECT c.status,c.agent_device_id FROM mdm_agent_device_correlations c
 WHERE c.device_channel_id=$1 AND EXISTS (SELECT 1 FROM mdm_enrolments e
 WHERE e.device_channel_id=c.device_channel_id AND e.enrolment_type='device'
 AND (`+enrolmentStateExpression+`)='active')`, channel).Scan(&status, &linked)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrConflict
	}
	if err != nil {
		return ErrUnavailable
	}
	if *expected == uuid.Nil {
		if status != mdm.CorrelationConflict || linked != nil {
			return ErrConflict
		}
	} else if status != mdm.CorrelationHigh || !sameAgent(linked, expected) || (chosen != nil && !sameAgent(chosen, expected)) {
		return ErrConflict
	}
	return nil
}

func readSuggestions(ctx context.Context, tx pgx.Tx, devices []mdm.DeviceIdentity, agents []mdm.AgentDeviceIdentity) ([]LinkSuggestion, error) {
	candidates := mdm.CorrelationCandidates(devices, agents)
	macs := make(map[string]mdm.DeviceIdentity)
	for _, d := range devices {
		if strings.EqualFold(strings.TrimSpace(d.OperatingSystem), "macOS") && len(candidates[d.DeviceChannelID]) > 0 {
			macs[d.DeviceChannelID] = d
		}
	}
	result := []LinkSuggestion{}
	if len(macs) == 0 {
		return result, nil
	}
	rows, err := tx.Query(ctx, `SELECT e.id,c.device_channel_id,c.status,c.agent_device_id,
 GREATEST(e.last_seen_at,conn.last_connect_at),e.created_at
 FROM mdm_agent_device_correlations c
 JOIN mdm_enrolments e ON e.device_channel_id=c.device_channel_id AND e.enrolment_type='device'
 LEFT JOIN mdm_enrolment_connects conn ON conn.enrolment_id=e.id
 WHERE c.status IN ('high','conflict') AND (`+enrolmentStateExpression+`)='active'
 ORDER BY c.device_channel_id`)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	var ids []uuid.UUID
	for rows.Next() {
		var s LinkSuggestion
		var linked *uuid.UUID
		if rows.Scan(&s.EnrolmentID, &s.DeviceChannelID, &s.Status, &linked, &s.Enrolment.LastContactAt, &s.Enrolment.EnrolledAt) != nil {
			return nil, ErrUnavailable
		}
		d, ok := macs[s.DeviceChannelID]
		if !ok {
			continue
		}
		matches := candidates[s.DeviceChannelID]
		if s.Status == mdm.CorrelationHigh && (linked == nil || len(matches) != 1 || matches[0] != *linked) {
			continue
		}
		s.Enrolment.SerialNumber, s.Enrolment.ModelIdentifier, s.Enrolment.OSVersion = d.SerialNumber, d.ModelIdentifier, d.OSVersion
		ids = append(ids, matches...)
		result = append(result, s)
	}
	if err := rows.Err(); err != nil {
		return nil, ErrUnavailable
	}
	if len(ids) == 0 {
		return result, nil
	}
	claimants := make(map[uuid.UUID]LinkClaimant)
	for _, a := range agents {
		claimants[a.DeviceID] = LinkClaimant{DeviceID: a.DeviceID, LinkRecord: LinkRecord{
			SerialNumber: a.SerialNumber, ModelIdentifier: a.ModelIdentifier, OSVersion: a.OSVersion,
		}}
	}
	contacts, err := tx.Query(ctx, `SELECT e.id,e.name,CASE WHEN e.first_authoritative_activity_at IS NOT NULL THEN e.last_seen_at END,e.created_at,h.accepted_at
 FROM managed_endpoints e JOIN device_fact_heads h ON h.device_id=e.id
 WHERE e.id=ANY($1) AND e.platform='macos' AND e.status='active'`, ids)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer contacts.Close()
	for contacts.Next() {
		var id uuid.UUID
		var name string
		var seen *time.Time
		var created, reported time.Time
		if contacts.Scan(&id, &name, &seen, &created, &reported) != nil {
			return nil, ErrUnavailable
		}
		entry := claimants[id]
		entry.Name, entry.LastContactAt, entry.EnrolledAt = name, seen, created
		entry.LastReportAt = reported
		claimants[id] = entry
	}
	if err := contacts.Err(); err != nil {
		return nil, ErrUnavailable
	}
	for i := range result {
		for _, id := range candidates[result[i].DeviceChannelID] {
			if claimants[id].Name == "" {
				return nil, ErrUnavailable
			}
			result[i].Agents = append(result[i].Agents, claimants[id])
		}
	}
	return result, nil
}
