package schema

import (
	"bytes"
	"encoding/json"
	"math"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

type macStarterDefinition struct {
	ID          string         `json:"id"`
	Title       string         `json:"title"`
	Summary     string         `json:"summary"`
	Family      string         `json:"family"`
	Schema      string         `json:"schema"`
	PayloadType string         `json:"payloadType"`
	DisplayName string         `json:"displayName,omitempty"`
	Payload     map[string]any `json:"payload"`
}

var (
	uuidLikePattern   = regexp.MustCompile(`(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`)
	domainLikePattern = regexp.MustCompile(`(?i)\b(?:[a-z0-9-]+\.)+[a-z]{2,}\b`)
)

func TestMacStartersValidateAgainstCatalogueAndCarryNoOrganisationData(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile("../../../web/src/features/mdm-configuration/starters.json") // #nosec G304 -- fixed web source under test.
	if err != nil {
		t.Fatal(err)
	}
	var starters []macStarterDefinition
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&starters); err != nil {
		t.Fatalf("decode starters.json: %v", err)
	}
	if len(starters) != 4 {
		t.Fatalf("got %d starters, want 4", len(starters))
	}

	catalogue, err := LoadBuilderCatalogue()
	if err != nil {
		t.Fatal(err)
	}
	catalogueByKey := map[string]BuilderTypeSummary{}
	for _, entry := range catalogue.Types {
		catalogueByKey[entry.Family+"\x00"+entry.Schema] = entry
	}

	macTarget := Target{OS: "macOS", OSVersion: "27.0", Platform: "macos", ModelFamily: "Mac", Channel: "device", Enrollment: "supervised", Scope: "system", SupervisionKnown: true, Supervised: true}

	byID := map[string]macStarterDefinition{}
	for _, starter := range starters {
		if starter.ID == "" || starter.Title == "" || starter.Summary == "" {
			t.Fatalf("starter %+v is missing metadata", starter)
		}
		if _, dup := byID[starter.ID]; dup {
			t.Fatalf("duplicate starter id %q", starter.ID)
		}
		byID[starter.ID] = starter

		summary, ok := catalogueByKey[starter.Family+"\x00"+starter.Schema]
		if !ok {
			t.Fatalf("starter %q (%s/%s) absent from builder catalogue", starter.ID, starter.Family, starter.Schema)
		}
		if summary.PayloadType != starter.PayloadType {
			t.Fatalf("starter %q payloadType = %q, catalogue = %q", starter.ID, starter.PayloadType, summary.PayloadType)
		}
		descriptor, found, err := LookupBuilderDescriptor(starter.Family, starter.Schema)
		if err != nil || !found {
			t.Fatalf("lookup descriptor %s/%s: found=%t err=%v", starter.Family, starter.Schema, found, err)
		}
		if !supportsMacOS(descriptor.Type.Support) {
			t.Fatalf("starter %q (%s) does not support macOS in catalogue", starter.ID, starter.PayloadType)
		}

		rootFields := map[string]BuilderField{}
		for _, field := range descriptor.Type.Fields {
			if field.Path == field.WireKey && !field.ArrayItem && field.WireKey != "ANY" {
				rootFields[field.WireKey] = field
			}
		}
		for _, field := range rootFields {
			if field.Required {
				if _, present := starter.Payload[field.WireKey]; !present {
					t.Errorf("starter %q omits required catalogue key %q", starter.ID, field.WireKey)
				}
			}
		}

		keyPaths := make([][]string, 0, len(starter.Payload))
		for key, value := range starter.Payload {
			field, known := rootFields[key]
			if !known {
				t.Errorf("starter %q uses unknown catalogue key %q", starter.ID, key)
				continue
			}
			if !supportsMacOS(field.Support) {
				t.Errorf("starter %q key %q does not support macOS", starter.ID, key)
			}
			validateStarterFieldValue(t, starter.ID, field, value)
			keyPaths = append(keyPaths, []string{key})
		}

		switch Family(starter.Family) {
		case FamilyProfile:
			if err := ValidateRawProfileKeys(starter.PayloadType, keyPaths, macTarget); err != nil {
				t.Errorf("starter %q failed profile schema validation: %v", starter.ID, err)
			}
		case FamilyDeclaration:
			if err := Validate(FamilyDeclaration, starter.PayloadType, macTarget); err != nil {
				t.Errorf("starter %q failed declaration validation: %v", starter.ID, err)
			}
			if err := ValidateDeclarationPayload(starter.PayloadType, starter.Payload, macTarget); err != nil {
				t.Errorf("starter %q failed declaration payload validation: %v", starter.ID, err)
			}
		default:
			t.Fatalf("starter %q has unexpected family %q", starter.ID, starter.Family)
		}

		assertNoOrganisationData(t, starter)
	}

	assertExactStarterValues(t, byID)
}

func supportsMacOS(rows []BuilderSupport) bool {
	for _, row := range rows {
		if row.OS == "macOS" && row.Introduced != "" && row.Introduced != "n/a" && row.Removed == "" {
			return true
		}
	}
	return false
}

func validateStarterFieldValue(t *testing.T, starterID string, field BuilderField, value any) {
	t.Helper()
	var asText string
	switch field.ValueType {
	case "boolean":
		b, ok := value.(bool)
		if !ok {
			t.Errorf("starter %q key %q = %T, want boolean", starterID, field.WireKey, value)
			return
		}
		asText = strconv.FormatBool(b)
	case "string":
		s, ok := value.(string)
		if !ok {
			t.Errorf("starter %q key %q = %T, want string", starterID, field.WireKey, value)
			return
		}
		asText = s
	case "integer":
		f, ok := value.(float64)
		if !ok || math.Trunc(f) != f {
			t.Errorf("starter %q key %q = %T (%v), want integer", starterID, field.WireKey, value, value)
			return
		}
		for _, bound := range []struct {
			raw string
			min bool
		}{{field.Minimum, true}, {field.Maximum, false}} {
			if bound.raw == "" {
				continue
			}
			limit, err := strconv.ParseFloat(bound.raw, 64)
			if err != nil {
				t.Fatalf("parse bound %q: %v", bound.raw, err)
			}
			if (bound.min && f < limit) || (!bound.min && f > limit) {
				t.Errorf("starter %q key %q = %v violates bound %s", starterID, field.WireKey, f, bound.raw)
			}
		}
		asText = strconv.FormatFloat(f, 'f', -1, 64)
	default:
		t.Errorf("starter %q key %q has unhandled valueType %q", starterID, field.WireKey, field.ValueType)
		return
	}
	if len(field.Range) > 0 && !slices.Contains(field.Range, asText) {
		t.Errorf("starter %q key %q = %q not in allowed range %v", starterID, field.WireKey, asText, field.Range)
	}
}

func assertNoOrganisationData(t *testing.T, starter macStarterDefinition) {
	t.Helper()
	forbiddenKeys := []string{"PayloadIdentifier", "Identifier", "Name", "Email", "URL", "Organisation", "Organization"}
	for _, key := range forbiddenKeys {
		if _, present := starter.Payload[key]; present {
			t.Errorf("starter %q carries organisation-specific key %q", starter.ID, key)
		}
	}
	checkText := func(fieldName, text string) {
		lower := strings.ToLower(text)
		for _, needle := range []string{"@", "http://", "https://", "example.", "com.example", "brewmdm.app", "tenant"} {
			if strings.Contains(lower, needle) {
				t.Errorf("starter %q %s contains organisation/environment marker %q: %q", starter.ID, fieldName, needle, text)
			}
		}
		if uuidLikePattern.MatchString(text) {
			t.Errorf("starter %q %s contains UUID %q", starter.ID, fieldName, text)
		}
		for _, match := range domainLikePattern.FindAllString(text, -1) {
			if !strings.HasPrefix(strings.ToLower(match), "com.apple.") {
				t.Errorf("starter %q %s contains non-Apple domain %q", starter.ID, fieldName, match)
			}
		}
	}
	checkText("title", starter.Title)
	checkText("summary", starter.Summary)
	checkText("displayName", starter.DisplayName)
	for key, value := range starter.Payload {
		if s, ok := value.(string); ok {
			checkText("payload."+key, s)
		}
	}
}

func assertExactStarterValues(t *testing.T, byID map[string]macStarterDefinition) {
	t.Helper()
	assertExactMap := func(id, payloadType string, want map[string]any) {
		starter, ok := byID[id]
		if !ok {
			t.Fatalf("missing starter %q", id)
		}
		if starter.PayloadType != payloadType {
			t.Errorf("starter %q payloadType = %q, want %q", id, starter.PayloadType, payloadType)
		}
		if len(starter.Payload) != len(want) {
			t.Errorf("starter %q payload keys = %d, want %d (%v)", id, len(starter.Payload), len(want), starter.Payload)
		}
		for k, v := range want {
			if starter.Payload[k] != v {
				t.Errorf("starter %q[%q] = %#v, want %#v", id, k, starter.Payload[k], v)
			}
		}
	}

	assertExactMap("filevault", "com.apple.MCX.FileVault2", map[string]any{
		"Enable":         "On",
		"Defer":          true,
		"UseRecoveryKey": true,
	})
	if _, set := byID["filevault"].Payload["ForceEnableInSetupAssistant"]; set {
		t.Error("filevault starter must leave ForceEnableInSetupAssistant unset")
	}

	assertExactMap("firewall", "com.apple.security.firewall", map[string]any{
		"EnableFirewall":    true,
		"EnableStealthMode": false,
		"BlockAllIncoming":  false,
	})

	assertExactMap("gatekeeper", "com.apple.systempolicy.control", map[string]any{
		"EnableAssessment":          true,
		"AllowIdentifiedDevelopers": true,
	})

	assertExactMap("passcode", "com.apple.configuration.passcode.settings", map[string]any{
		"RequirePasscode":            true,
		"MinimumLength":              float64(8),
		"MaximumInactivityInMinutes": float64(15),
	})
	for _, disallowed := range []string{
		"RequireComplexPasscode",
		"RequireAlphanumericPasscode",
		"MinimumComplexCharacters",
		"CustomRegex",
		"MaximumPasscodeAgeInDays",
		"MaximumFailedAttempts",
	} {
		if _, set := byID["passcode"].Payload[disallowed]; set {
			t.Errorf("passcode starter must not set %q", disallowed)
		}
	}
}
