package mdmcommandsuite

import (
	"os"
	"regexp"
	"testing"

	migrations "github.com/m7kni/brewmdm-control-plane/db/migrations"
)

// sqlc parses db/schema statically; a DO block or dynamic EXECUTE hides the
// audit CHECK replacement from it. The Settings step must stay plain DDL.
func TestMDMSettingsCommandsAuditCheckReplacementIsPlainDDL(t *testing.T) {
	t.Parallel()
	migration, err := migrations.Files.ReadFile("058_mdm_settings_commands.sql")
	if err != nil {
		t.Fatal(err)
	}
	fragment, err := os.ReadFile("../../../../db/schema/000000001027_mdm_settings_commands.sql")
	if err != nil {
		t.Fatal(err)
	}
	hidden := map[string]*regexp.Regexp{
		"DO block":      regexp.MustCompile(`(?im)^\s*DO\b`),
		"EXECUTE":       regexp.MustCompile(`(?i)\bEXECUTE\b`),
		"dollar quote":  regexp.MustCompile(`\$[A-Za-z_]*\$`),
		"pg_get_expr":   regexp.MustCompile(`(?i)\bpg_get_expr\b`),
		"format() call": regexp.MustCompile(`(?i)\bformat\s*\(`),
	}
	replacement := regexp.MustCompile(`(?m)^ALTER TABLE audit_events DROP CONSTRAINT (audit_events_event_type_check|audit_events_actor_subject_check|audit_events_check);\nALTER TABLE audit_events ADD CONSTRAINT (\w+) CHECK \(CASE WHEN event_type = 'mdm\.settings-command\.requested' THEN true ELSE \(`)
	for name, body := range map[string][]byte{"058": migration, "1027": fragment} {
		for what, pattern := range hidden {
			if loc := pattern.FindIndex(body); loc != nil {
				t.Errorf("%s contains %s at byte %d; express the audit CHECK replacement as plain DDL", name, what, loc[0])
			}
		}
		seen := map[string]bool{}
		for _, match := range replacement.FindAllSubmatch(body, -1) {
			if string(match[1]) != string(match[2]) {
				t.Errorf("%s drops %s but adds %s", name, match[1], match[2])
			}
			seen[string(match[1])] = true
		}
		for _, constraint := range []string{"audit_events_event_type_check", "audit_events_actor_subject_check", "audit_events_check"} {
			if !seen[constraint] {
				t.Errorf("%s lacks plain DROP/ADD replacement of %s", name, constraint)
			}
		}
	}
}
