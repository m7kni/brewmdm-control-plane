package posture

import (
	"context"
	"regexp"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/micromdm/plist"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
)

// SourceInstalledApplications is an acknowledged installed-app inventory reply.
const SourceInstalledApplications = "mdm-installed-applications"

var restrictedAppsRule = Rule{ID: "restricted-apps", Fact: "restricted-apps-absent", Expect: ExpectTrue, Collected: true, AuthoredOnly: true}

func authoredChecks(policy Policy) Policy {
	if policy.Platform == IOSPolicy.Platform {
		policy.Rules = append(slices.Clone(policy.Rules), restrictedAppsRule)
	}
	return policy
}

var bundleIDPattern = regexp.MustCompile(`^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*$`)

func validRestrictedBundleIDs(ids []string, selected bool, limits adminapi.PostureLimits) bool {
	if !selected {
		return ids == nil
	}
	if len(ids) == 0 || uint64(len(ids)) > limits.CheckPolicyRestrictedBundleIDs {
		return false
	}
	seen := make(map[string]bool, len(ids))
	for _, id := range ids {
		if uint64(len(id)) > limits.CheckPolicyBundleIDMaxChars || !bundleIDPattern.MatchString(id) || seen[id] {
			return false
		}
		seen[id] = true
	}
	return true
}

// RestrictedApp is one exact matching installed app, named by the device
// when its inventory contains a name. The identifier is always present.
type RestrictedApp struct {
	BundleID string `json:"bundleId"`
	Name     string `json:"name,omitempty"`
}

// Only read inventory for devices with a scoped check. An old envelope can
// survive reauthentication, but its acknowledgement does not. Do not ship
// stale payloads over the database connection just to report their age.
func readRestrictedApps(ctx context.Context, tx pgx.Tx, policies map[uuid.UUID]Policy, now time.Time, limits Limits) (map[uuid.UUID]Observation, error) {
	var ids []uuid.UUID
	bundles := map[uuid.UUID]map[string]bool{}
	for id, policy := range policies {
		for _, rule := range policy.Rules {
			if rule.ID == restrictedAppsRule.ID {
				ids = append(ids, id)
				bundles[id] = rule.restrictedBundleIDs
			}
		}
	}
	observations := map[uuid.UUID]Observation{}
	if len(ids) == 0 {
		return observations, nil
	}
	rows, err := tx.Query(ctx, `SELECT fact.enrolment_id, fact.observed_at, enrolment.enrolment_type = 'device',
  CASE WHEN fact.observed_at >= $3 THEN command.raw_payload END,
  CASE WHEN fact.observed_at >= $3 THEN fact.value END
 FROM mdm_inventory_facts fact
 JOIN mdm_enrolments enrolment ON enrolment.id = fact.enrolment_id
 JOIN mdm_commands command ON command.id = fact.command_id AND command.request_type = fact.request_type
 WHERE fact.enrolment_id = ANY($1::uuid[]) AND fact.request_type = 'InstalledApplicationList' AND fact.path = $2
 AND EXISTS (SELECT 1 FROM mdm_enrolment_queue queue
  JOIN mdm_command_results result ON result.queue_id = queue.id AND result.enrolment_id = queue.enrolment_id AND result.command_id = queue.command_id
  WHERE queue.enrolment_id = fact.enrolment_id AND queue.command_id = fact.command_id AND queue.state = 'acknowledged' AND result.status = 'Acknowledged')`, ids, inventory.InstalledApplicationsPath, now.Add(-limits.FactMaxAge))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id uuid.UUID
		var observedAt time.Time
		var deviceEnrolled bool
		var command, raw []byte
		if err := rows.Scan(&id, &observedAt, &deviceEnrolled, &command, &raw); err != nil {
			return nil, err
		}
		observations[id] = observeRestrictedApps(observedAt, raw, command, deviceEnrolled, bundles[id])
	}
	return observations, rows.Err()
}

func observeRestrictedApps(at time.Time, raw, command []byte, deviceEnrolled bool, restricted map[string]bool) Observation {
	observation := Observation{Fact: restrictedAppsRule.Fact, Source: SourceInstalledApplications, ObservedAt: at.UTC()}
	if raw == nil || len(restricted) == 0 {
		return observation
	}
	document, err := inventory.DecodeInstalledApplications(raw)
	if err != nil || document.State != "reported" {
		return observation
	}
	uncertain := false
	for _, item := range document.Items {
		id, _ := item["Identifier"].(string)
		if !restricted[id] {
			continue
		}
		if item["Installing"] == true || item["IsAppClip"] == true {
			uncertain = true
			continue
		}
		name, _ := item["Name"].(string)
		if observation.restrictedApp == nil || id < observation.restrictedApp.BundleID {
			observation.restrictedApp = &RestrictedApp{BundleID: id, Name: name}
		}
	}
	if observation.restrictedApp != nil {
		observation.Valid = true
		return observation
	}
	// Even a partial list can prove presence, but only a whole device list can
	// prove absence. User Enrollment limits the report to managed apps.
	observation.Valid = !uncertain && deviceEnrolled && fullApplicationList(command)
	observation.Value = observation.Valid
	return observation
}

func fullApplicationList(raw []byte) bool {
	var root map[string]any
	if plist.Unmarshal(raw, &root) != nil {
		return false
	}
	command, ok := root["Command"].(map[string]any)
	if !ok || command["RequestType"] != "InstalledApplicationList" {
		return false
	}
	_, filtered := command["Identifiers"]
	managed, present := command["ManagedAppsOnly"]
	return !filtered && (!present || managed == false)
}
