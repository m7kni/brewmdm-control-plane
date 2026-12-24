// Package timezone holds what the one-off time zone command and the default time
// zone at enrolment share: Apple's Settings item, the names it accepts, the
// devices that take it and the restriction that makes a device refuse it.
package timezone

import (
	"bytes"
	"context"
	"fmt"
	"regexp"
	"strings"
	"time"
	_ "time/tzdata" // names validate the same on every host

	"github.com/jackc/pgx/v5"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/micromdm/plist"
	"github.com/smallstep/pkcs7"
)

const (
	// Command is Apple's Settings request type.
	Command = "Settings"
	// Item is the Settings item that sets the time zone.
	Item = "TimeZone"
)

var namePattern = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_+-]*(/[A-Za-z0-9_+-]+)*$`)

// Valid admits an IANA time zone database name the embedded database knows.
// Local is the server's own zone, never a device setting.
func Valid(name string) bool {
	limits, err := adminapi.MDMSettingsLimitsV1()
	if err != nil || uint64(len(name)) > limits.TimeZoneASCIIBytes || !namePattern.MatchString(name) || name == "Local" {
		return false
	}
	_, err = time.LoadLocation(name)
	return err == nil
}

// Eligible admits the device channel of a supervised iPhone or iPad whose
// issued rights include Settings.
func Eligible(target schema.Target, rights int64) error {
	if target.OS != "iOS" || target.Channel != "device" || target.Scope != "system" || (target.Enrollment != "device" && target.Enrollment != "supervised") {
		return schema.ErrUnavailableOnPlatform
	}
	right, err := schema.RequiredAccessRight(Command, target)
	if err != nil {
		return err
	}
	if err := schema.CheckAccessRight(rights, right); err != nil {
		return err
	}
	for _, key := range []string{"Settings", "Settings.TimeZone", "Settings.TimeZone.Item", "Settings.TimeZone.TimeZone"} {
		if err := schema.ValidateKey(schema.FamilyCommand, Command, key, target); err != nil {
			return err
		}
	}
	return nil
}

// Fields is the Settings command that sets one zone.
func Fields(name string) map[string]any {
	return map[string]any{"RequestType": Command, "Settings": []map[string]any{{"Item": Item, "TimeZone": name}}}
}

const (
	restrictionsPayload = "com.apple.applicationaccess"
	automaticKey        = "forceAutomaticDateAndTime"
)

// forcesAutomatic reports whether a stored profile turns the restriction on. A
// signed profile is read through its signature.
func forcesAutomatic(raw []byte) bool {
	var document struct {
		PayloadContent []map[string]any `plist:"PayloadContent"`
	}
	if plist.Unmarshal(raw, &document) != nil {
		signed, err := pkcs7.Parse(raw)
		if err != nil || len(signed.Content) == 0 || plist.Unmarshal(signed.Content, &document) != nil {
			return false
		}
	}
	for _, payload := range document.PayloadContent {
		if forced, _ := payload[automaticKey].(bool); forced && payload["PayloadType"] == restrictionsPayload {
			return true
		}
	}
	return false
}

// conflictNames is how many profiles the warning names before it counts them.
const conflictNames = 3

// conflictSQL reads the profiles that hold the restriction's key and are
// assigned to an iPhone or iPad, to every one, or to a group. A compiled profile
// is left out: the assignments it was compiled from are listed themselves.
const conflictSQL = `SELECT COALESCE(NULLIF(btrim(p.display_name),''),p.profile_identifier), p.raw_profile
 FROM mdm_profiles p
 WHERE p.payload_types @> ARRAY[$1::text] AND p.source<>'layer_compiled' AND position($2::bytea IN p.raw_profile)>0
 AND (EXISTS (SELECT 1 FROM mdm_profile_assignments a
     JOIN mdm_enrolments e ON e.id=a.enrolment_id JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id
     WHERE a.desired_profile_id=p.id AND a.desired_present AND e.enabled AND NOT e.checked_out AND d.platform='ios')
   OR EXISTS (SELECT 1 FROM mdm_layer_assignment_revisions r
     JOIN mdm_layer_assignments a ON a.id=r.assignment_id AND a.current_revision=r.revision
     WHERE r.profile_id=p.id AND r.state='claim'
     AND ((a.selector_kind='all-devices' AND a.selector_platform IS DISTINCT FROM 'macos') OR a.live_group_id IS NOT NULL
      OR EXISTS (SELECT 1 FROM mdm_enrolments e JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id
       WHERE e.id=a.enrolment_id AND e.enabled AND NOT e.checked_out AND d.platform='ios'))))
 ORDER BY 1, p.id`

// Conflict warns that assigned profiles force automatic date and time, which
// makes a device refuse a time zone. It is empty when none does. The profiles
// are named only when named is true, for a reader who may see them.
func Conflict(ctx context.Context, tx pgx.Tx, named bool) (string, error) {
	rows, err := tx.Query(ctx, conflictSQL, restrictionsPayload, []byte(automaticKey))
	if err != nil {
		return "", err
	}
	defer rows.Close()
	var names []string
	for rows.Next() {
		var name string
		var raw []byte
		if err := rows.Scan(&name, &raw); err != nil {
			return "", err
		}
		if forcesAutomatic(bytes.Clone(raw)) && (len(names) == 0 || names[len(names)-1] != name) {
			names = append(names, name)
		}
	}
	if err := rows.Err(); err != nil || len(names) == 0 {
		return "", err
	}
	subject := "An assigned profile forces"
	if len(names) > 1 {
		subject = fmt.Sprintf("%d assigned profiles force", len(names))
	}
	list := ""
	if named {
		shown := names[:min(len(names), conflictNames)]
		list = ": " + strings.Join(shown, ", ")
		if more := len(names) - len(shown); more > 0 {
			list += fmt.Sprintf(" and %d more", more)
		}
	}
	return subject + " automatic date and time" + list + ". An iPhone or iPad with this restriction refuses the default time zone. It finds its zone from its location instead, which needs Location Services or a cellular network.", nil
}
