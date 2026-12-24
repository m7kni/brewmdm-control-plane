package packagerollup

import (
	"context"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// VersionSummary counts the versions on one package's devices. It covers the
// same devices as Read: the first page by name, with Truncated set beyond it.
type VersionSummary struct {
	Installed               []VersionCount `json:"installed"`
	Current                 []VersionCount `json:"current"`
	UnknownCurrentEndpoints uint64         `json:"unknownCurrentEndpoints"`
	Truncated               bool           `json:"truncated"`
}

// VersionCount is the number of devices reporting one version.
type VersionCount struct {
	Version       string `json:"version"`
	EndpointCount uint64 `json:"endpointCount"`
}

// summarizeVersions reads every listed package's devices in one query.
func (service *Service) summarizeVersions(ctx context.Context, tx pgx.Tx, kind string, items []Package) error {
	taps, tokens := make([]string, len(items)), make([]string, len(items))
	for index, item := range items {
		tap, token, err := parseIdentity(kind, item.Identity)
		if err != nil {
			return ErrUnavailable
		}
		taps[index], tokens[index] = tap, token
	}
	if service.pageItems >= uint64(math.MaxInt64) {
		return ErrUnavailable
	}
	// Check up to eight pages of devices in name order once for all titles.
	// Common titles can stop after one page plus the continuation. If the
	// prefix comes up short, read the title from its package index instead
	// of probing the rest of the fleet. Both paths match the detail order.
	// LIMIT 1 on unique keys keeps the planner from repeatedly scanning
	// all observations or every other title installed on the same device.
	rows, err := tx.Query(ctx, `WITH devices AS MATERIALIZED (
			SELECT id, name FROM managed_endpoints ORDER BY name, id LIMIT $4::bigint * 8
		)
		SELECT listed.position, ranked.id, ranked.name, ranked.facts, observation.accepted_at
		FROM unnest($2::text[], $3::text[]) WITH ORDINALITY AS listed(tap_key, token, position)
		CROSS JOIN LATERAL (
			WITH first_page AS MATERIALIZED (
				SELECT device.id, device.name, package.facts, package.observation_id
				FROM devices AS device
				CROSS JOIN LATERAL (
					SELECT facts, observation_id FROM device_homebrew_inventory_current_packages
					WHERE device_id = device.id AND kind = $1 AND tap_key = listed.tap_key AND token = listed.token
					LIMIT 1
				) AS package
				ORDER BY device.name, device.id
				LIMIT $4
			)
			SELECT * FROM first_page WHERE (SELECT count(*) FROM first_page) = $4
			UNION ALL
			(SELECT endpoint.id, endpoint.name, package.facts, package.observation_id
			 FROM device_homebrew_inventory_current_packages AS package
			 CROSS JOIN LATERAL (
				SELECT id, name FROM managed_endpoints WHERE id = package.device_id LIMIT 1
			 ) AS endpoint
			 WHERE (SELECT count(*) FROM first_page) < $4
			   AND package.kind = $1 AND package.tap_key = listed.tap_key AND package.token = listed.token
			 ORDER BY endpoint.name, endpoint.id LIMIT $4)
		) AS ranked
		CROSS JOIN LATERAL (
			SELECT accepted_at FROM homebrew_inventory_observations
			WHERE device_id = ranked.id AND observation_id = ranked.observation_id
			LIMIT 1
		) AS observation
		ORDER BY listed.position, ranked.name, ranked.id`, kind, taps, tokens, int64(service.pageItems+1)) // #nosec G115 -- bounded above.
	if err != nil {
		return fmt.Errorf("read package version summaries: %w", err)
	}
	defer rows.Close()
	devices := make([][]Device, len(items))
	unreadable := make([]bool, len(items))
	for rows.Next() {
		var position int64
		var id, name string
		var facts []byte
		var asOf time.Time
		if err := rows.Scan(&position, &id, &name, &facts, &asOf); err != nil {
			return err
		}
		index := int(position - 1)
		// One unreadable record leaves that package without a summary, as it
		// fails that package's detail read; the others are unaffected.
		device, err := decodeDevice(kind, id, name, facts, asOf)
		if err != nil {
			unreadable[index] = true
			continue
		}
		devices[index] = append(devices[index], device)
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("read package version summaries: %w", err)
	}
	for index := range items {
		if unreadable[index] || len(devices[index]) == 0 {
			continue
		}
		truncated := trimDeviceOverflow(&devices[index], service.pageItems)
		items[index].VersionSummary = summarize(devices[index], truncated)
	}
	return nil
}

func summarize(devices []Device, truncated bool) *VersionSummary {
	installed, current := map[string]uint64{}, map[string]uint64{}
	summary := &VersionSummary{Truncated: truncated}
	for _, device := range devices {
		versions := slices.Clone(device.InstalledVersions)
		slices.Sort(versions)
		for _, version := range slices.Compact(versions) {
			installed[version]++
		}
		if device.CurrentVersion == nil {
			summary.UnknownCurrentEndpoints++
		} else {
			current[*device.CurrentVersion]++
		}
	}
	summary.Installed, summary.Current = versionCounts(installed), versionCounts(current)
	return summary
}

func versionCounts(counts map[string]uint64) []VersionCount {
	result := make([]VersionCount, 0, len(counts))
	for version, devices := range counts {
		result = append(result, VersionCount{Version: version, EndpointCount: devices})
	}
	slices.SortFunc(result, func(left, right VersionCount) int { return strings.Compare(left.Version, right.Version) })
	return result
}
