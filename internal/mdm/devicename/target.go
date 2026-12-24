package devicename

import (
	"context"
	"errors"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
)

const (
	// Command is Apple's Settings request type.
	Command = "Settings"
	// Item is the only Settings item used for display names.
	Item = "DeviceName"
)

// Eligible is shared by the one-time producer, availability read and ADE rule.
// Only the system device channel can be named; Apple requires supervision on
// iOS, not on macOS. The issued Settings right is required on both.
func Eligible(target schema.Target, rights int64) error {
	if (target.OS != "iOS" && target.OS != "macOS" && target.OS != "tvOS" && target.OS != "visionOS") || target.Channel != "device" || target.Scope != "system" || (target.Enrollment != "device" && target.Enrollment != "supervised") {
		return schema.ErrUnavailableOnPlatform
	}
	right, err := schema.RequiredAccessRight(Command, target)
	if err != nil {
		return err
	}
	if err := schema.CheckAccessRight(rights, right); err != nil {
		return err
	}
	for _, key := range []string{"Settings", "Settings.DeviceName", "Settings.DeviceName.Item", "Settings.DeviceName.DeviceName"} {
		if err := schema.ValidateKey(schema.FamilyCommand, Command, key, target); err != nil {
			return err
		}
	}
	return nil
}

// Fields returns a Settings dictionary. Plist encoding keeps name as data.
func Fields(name string) map[string]any {
	return commandFields([]map[string]any{nameItem(name)})
}

func nameItem(name string) map[string]any { return map[string]any{"Item": Item, "DeviceName": name} }

func commandFields(items []map[string]any) map[string]any {
	return map[string]any{"RequestType": Command, "Settings": items}
}

// DriftFields produces only the keys that differ from the current observation.
// For HostName, replace spaces with hyphens and send only a valid DNS label
// to a target that admits all keys of Apple's Mac-only HostName Settings item.
func DriftFields(target schema.Target, intended, observedName, observedHost string) map[string]any {
	var items []map[string]any
	if intended != observedName {
		items = append(items, nameItem(intended))
	}
	if target.OS == "macOS" {
		host := strings.Join(strings.Fields(intended), "-")
		if !strings.EqualFold(host, observedHost) && validHostName(host) && supportsHostName(target) {
			items = append(items, map[string]any{"Item": "HostName", "HostName": host})
		}
	}
	if len(items) == 0 {
		return nil
	}
	return commandFields(items)
}

func validHostName(name string) bool {
	limits, err := adminapi.MDMSettingsLimitsV1()
	return err == nil && name != "" && uint64(len(name)) <= limits.HostNameLabelASCIIBytes && name[0] != '-' && name[len(name)-1] != '-' &&
		!strings.ContainsFunc(name, func(c rune) bool {
			return c != '-' && (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9')
		})
}

func supportsHostName(target schema.Target) bool {
	for _, key := range []string{"Settings.HostName", "Settings.HostName.Item", "Settings.HostName.HostName"} {
		if schema.ValidateKey(schema.FamilyCommand, Command, key, target) != nil {
			return false
		}
	}
	return true
}

// Intended resolves an eligible ADE enrolment's name. A verified endpoint
// supplies a field only until the enrolment has its own decision for it.
// Clearing the tag or holder must not bring an older endpoint value back.
func Intended(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, target schema.Target, rights int64, template string) (*string, error) {
	if template == "" || !target.ADE || Eligible(target, rights) != nil {
		return nil, nil
	}
	var facts Facts
	err := tx.QueryRow(ctx, `SELECT COALESCE(d.serial_number,''), COALESCE(d.model_identifier,''),
 COALESCE(CASE WHEN native.asset_tag_edited_at IS NULL THEN details.asset_tag ELSE native.asset_tag END,''),
 COALESCE(person.display_name,person.user_name,'')
 FROM mdm_enrolments e
 JOIN mdm_devices d USING(device_channel_id)
 LEFT JOIN mdm_agent_device_correlations correlation ON correlation.device_channel_id=d.device_channel_id AND correlation.status='verified'
 LEFT JOIN managed_endpoints endpoint ON endpoint.id=correlation.agent_device_id AND endpoint.retired_at IS NULL
 LEFT JOIN device_details details ON details.device_id=endpoint.id
 LEFT JOIN mdm_enrolment_operator_details native ON native.enrolment_id=e.id
 LEFT JOIN device_directory_assignments assignment ON assignment.kind='user' AND assignment.verified AND assignment.ended_at IS NULL
   AND (assignment.target_enrolment_id=e.id OR (assignment.device_id=endpoint.id AND NOT EXISTS (
     SELECT 1 FROM device_directory_assignments prior WHERE prior.target_enrolment_id=e.id)))
 LEFT JOIN LATERAL (
   SELECT min(NULLIF(u.display_name,'')) FILTER (WHERE assignment.device_id IS NOT NULL OR u.display_name_source='scim') AS display_name,
          min(identity.user_name) AS user_name
   FROM scim_identities identity
   JOIN oidc_identities i ON i.id=identity.oidc_identity_id AND i.connection_id=identity.connection_id
     AND i.issuer=assignment.provider AND i.subject=assignment.subject_id AND i.state='active'
   JOIN oidc_connections connection ON connection.id=i.connection_id AND connection.issuer=i.issuer AND connection.state='active'
   JOIN users u ON u.id=i.user_id AND u.id=identity.user_id AND u.state='active'
   WHERE identity.oidc_issuer=assignment.provider AND identity.oidc_subject=assignment.subject_id AND identity.active
     AND (assignment.device_id IS NOT NULL OR i.id=assignment.oidc_identity_id)
   HAVING count(*)=1
 ) person ON true
 WHERE e.id=$1 AND e.enabled AND NOT e.checked_out`, enrolment).Scan(&facts.Serial, &facts.Model, &facts.AssetTag, &facts.AssignedUser)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	name, ok := Render(template, facts)
	if !ok {
		return nil, nil
	}
	return &name, nil
}
