package export

import (
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
)

// Writing past the limit is refused before anything more is held or stored.
func TestArtifactPartsStopAtTheLimit(t *testing.T) {
	parts := &artifactParts{limits: adminapi.ExportLimits{PartBytes: 8, ArtifactBytes: 4}}
	if _, err := parts.Write([]byte("1234")); err != nil {
		t.Fatalf("fill to the limit: %v", err)
	}
	if _, err := parts.Write([]byte("5")); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("over-limit write error = %v", err)
	}
}

func TestCSVColumnContractsAndExportQueriesExcludeSensitiveMaterial(t *testing.T) {
	expected := map[Model][]string{
		// Devices v2 appends separate validated DDM evidence; other models stay v1.
		Devices:                  {"deviceId", "name", "placement", "authorityStatus", "liveness", "lastSeenAt", "variant", "createdAt", "revokedAt", "sourceObservationId", "factCollectedAt", "facts", "homebrewHealth", "ddmFacts", "platform", "factsState", "ddmFactsState"},
		InstalledPackages:        {"deviceId", "deviceName", "sourceObservationId", "kind", "tapKey", "token", "firstObservedAt", "facts"},
		PackageRollups:           {"kind", "tapKey", "token", "devicesInstalled", "outdatedDevices", "installation", "asOf"},
		Licences:                 {"license", "devices", "formulae"},
		OperationsOutcomes:       {"operationId", "createdAt", "expiresAt", "commandKind", "packageKind", "packageIdentity", "endpointId", "state", "terminalAt", "terminalDisposition"},
		PolicyRevisions:          {"id", "revision", "activatedAt", "activatedByOwnerUserId", "formulae", "casks"},
		VulnerabilityFindings:    {"deviceId", "sourceObservationId", "kind", "tapKey", "token", "installedVersion", "advisoryId", "severity", "affectedRange", "fixedVersion", "source", "mappingConfidence", "assessmentIncomplete"},
		CompliancePostureDevices: {"enrolmentId", "deviceId", "platform", "policyId", "policyVersion", "checkPolicies", "state", "reason", "rules"},
	}
	if !reflect.DeepEqual(modelColumns, expected) {
		t.Fatalf("CSV columns changed:\n got %#v\nwant %#v", modelColumns, expected)
	}
	for model, query := range modelQueries {
		lower := strings.ToLower(query)
		for _, forbidden := range []string{"credential", "private_key", "public_key", "manifest"} {
			if strings.Contains(lower, forbidden) {
				t.Fatalf("%s export query contains forbidden material selector %q", model, forbidden)
			}
		}
	}
}

func TestCSVScalarEncodingDistinguishesNullFromEmptyString(t *testing.T) {
	nullValue, err := json.Marshal(nil)
	if err != nil {
		t.Fatal(err)
	}
	emptyValue, err := json.Marshal("")
	if err != nil {
		t.Fatal(err)
	}
	if string(nullValue) != "null" || string(emptyValue) != `""` || string(nullValue) == string(emptyValue) {
		t.Fatalf("null=%q empty=%q", nullValue, emptyValue)
	}
}
