package config_test

import (
	"fmt"
	"os"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"gopkg.in/yaml.v3"
)

// TestEnvExampleSuppliesEveryRequiredComposeVariable keeps the local reference
// stack usable from a copy of .env.example: every variable compose.yaml
// requires must have an assignment line in the example, and every setting the
// example documents (commented or not) must reach compose.yaml, because
// Compose reads .env for interpolation only and a key no service names never
// reaches the server.
func TestEnvExampleSuppliesEveryRequiredComposeVariable(t *testing.T) {
	t.Parallel()

	composeBytes, err := os.ReadFile("../../compose.yaml")
	if err != nil {
		t.Fatal(err)
	}
	exampleBytes, err := os.ReadFile("../../.env.example")
	if err != nil {
		t.Fatal(err)
	}
	compose, example := string(composeBytes), string(exampleBytes)

	required := map[string]struct{}{}
	for _, match := range regexp.MustCompile(`\$\{(BREWMDM_[A-Z0-9_]+):\?`).FindAllStringSubmatch(compose, -1) {
		required[match[1]] = struct{}{}
	}
	if len(required) == 0 {
		t.Fatal("compose.yaml requires no BREWMDM_ variable: the pattern no longer matches the file")
	}

	assigned := map[string]struct{}{}
	documented := map[string]struct{}{}
	assignment := regexp.MustCompile(`^#?\s*(BREWMDM_[A-Z0-9_]+)=`)
	for _, line := range strings.Split(example, "\n") {
		if match := assignment.FindStringSubmatch(line); match != nil {
			documented[match[1]] = struct{}{}
			if !strings.HasPrefix(line, "#") {
				assigned[match[1]] = struct{}{}
			}
		}
	}
	if len(documented) == 0 {
		t.Fatal(".env.example documents no BREWMDM_ setting: the pattern no longer matches the file")
	}

	var missing []string
	for name := range required {
		if _, ok := assigned[name]; !ok {
			missing = append(missing, name)
		}
	}
	sort.Strings(missing)
	if len(missing) > 0 {
		t.Errorf("compose.yaml requires these variables but .env.example has no %s line for them: %s",
			"NAME=", strings.Join(missing, ", "))
	}

	var unreachable []string
	for name := range documented {
		if !regexp.MustCompile(`\b` + name + `\b`).MatchString(compose) {
			unreachable = append(unreachable, name)
		}
	}
	sort.Strings(unreachable)
	if len(unreachable) > 0 {
		t.Errorf(".env.example documents these settings but compose.yaml never names them, so the server cannot see them: %s",
			strings.Join(unreachable, ", "))
	}

	for _, problem := range retiredComposeReferenceProblems(compose, example) {
		t.Error(problem)
	}
	for _, problem := range composeEnvironmentProblems(compose) {
		t.Error(problem)
	}
}

// Check the known retired names independently of the required-variable and
// reachability checks. A retired name is wrong even if both files agree.
func retiredComposeReferenceProblems(compose, example string) []string {
	var problems []string
	composeLines := strings.Split(compose, "\n")
	for _, key := range config.RetiredKeys {
		name := regexp.QuoteMeta(key)
		// Compose dotenv accepts both delimiters. Include commented examples,
		// which still offer a setting to an operator.
		assignment := regexp.MustCompile(`(?m)^[\t ]*#?[\t ]*` + name + `[\t ]*[:=]`)
		if assignment.MatchString(example) {
			problems = append(problems, ".env.example offers retired product setting "+key)
		}
		// Match a setting on its own line in the mapping or list form, not
		// a comment that tells an operator to remove it.
		entry := regexp.MustCompile(`(?m)^[\t ]*(?:-[\t ]+)?["']?` + name + `["']?[\t ]*(?:[:=]|#|$)`)
		if entry.MatchString(compose) {
			problems = append(problems, "compose.yaml assigns retired product setting "+key)
			continue
		}
		// Braced interpolation can name a retired setting in another
		// setting's value, including when it supplies a default.
		reference := regexp.MustCompile(`(?:^|[^$])\$\{` + name + `(?:\}|:?[+?-])`)
		for _, line := range composeLines {
			if !strings.HasPrefix(strings.TrimSpace(line), "#") && reference.MatchString(line) {
				problems = append(problems, "compose.yaml references retired product setting "+key)
				break
			}
		}
	}
	return problems
}

// The local stack has its own deployment inputs, not daemon settings. The
// database image and its initialisation script receive these names; the
// password aliases and the image selector are Compose interpolation only.
var composePostgresInputs = []string{
	"POSTGRES_DB", "POSTGRES_USER", "POSTGRES_PASSWORD",
	"BREWMDM_APP_PASSWORD", "BREWMDM_DELIVERY_PASSWORD",
	"BREWMDM_MDM_ASSET_PASSWORD", "BREWMDM_RECEIPT_MAINTENANCE_PASSWORD",
}

var composeInterpolationInputs = []string{
	"BREWMDM_CONTROL_PLANE_IMAGE_ID", "BREWMDM_MIGRATION_DATABASE_PASSWORD",
	"BREWMDM_APP_DATABASE_PASSWORD", "BREWMDM_MAGIC_LINK_DELIVERY_DATABASE_PASSWORD",
	"BREWMDM_MDM_ASSET_DATABASE_PASSWORD", "BREWMDM_RECEIPT_MAINTENANCE_DATABASE_PASSWORD",
}

func composeEnvironmentProblems(source string) []string {
	var stack struct {
		Services map[string]struct {
			Environment map[string]yaml.Node `yaml:"environment"`
			EnvFile     yaml.Node            `yaml:"env_file"`
		} `yaml:"services"`
	}
	if err := yaml.Unmarshal([]byte(source), &stack); err != nil || len(stack.Services) == 0 {
		return []string{"compose.yaml must declare services with explicit environment mappings"}
	}
	var problems []string
	for service, spec := range stack.Services {
		if spec.EnvFile.Kind != 0 {
			problems = append(problems, "compose.yaml "+service+" must declare inputs explicitly, not through env_file")
		}
		for key := range spec.Environment {
			if service == "postgres" && slices.Contains(composePostgresInputs, key) {
				continue
			}
			classification := "unclassified"
			if input, found := environmentInventory[key]; service == "control-plane" && found {
				classification = input.class
				if daemonComposeInput(key) && !strings.HasPrefix(input.consumer, "cmd/brewmdm-mdm-") {
					continue
				}
			}
			problems = append(problems, fmt.Sprintf("compose.yaml %s assigns %s environment input %s", service, classification, key))
		}
	}
	interpolation := regexp.MustCompile(`(?:^|[^$])\$\{(BREWMDM_[A-Z0-9_]+)(?:\}|:?[+?-])`)
	for _, line := range strings.Split(source, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		for _, match := range interpolation.FindAllStringSubmatch(line, -1) {
			key := match[1]
			if !daemonComposeInput(key) && !slices.Contains(composeInterpolationInputs, key) {
				problems = append(problems, "compose.yaml interpolates unsupported input "+key)
			}
		}
	}
	slices.Sort(problems)
	return slices.Compact(problems)
}

func daemonComposeInput(key string) bool {
	switch environmentInventory[key].class {
	case "startup", "custody", "first-owner", "telemetry", "exception":
		return true
	default:
		return false
	}
}

func TestComposeEnvironmentRejectsUnclassifiedInputs(t *testing.T) {
	t.Parallel()

	const supported = `services:
  postgres:
    environment:
      BREWMDM_APP_PASSWORD: ${BREWMDM_APP_DATABASE_PASSWORD:?required}
  control-plane:
    environment:
      BREWMDM_HTTP_ADDR: 0.0.0.0:8080
      BREWMDM_OIDC_ISSUER: ${BREWMDM_OIDC_ISSUER:?required}
      OTEL_EXPORTER_OTLP_ENDPOINT:
      BREWMDM_APPLE_BUSINESS_CUSTODY_DIR: ${BREWMDM_APPLE_BUSINESS_CUSTODY_DIR}
      BREWMDM_MDM_ASSET_ORIGIN:
      BREWMDM_MDM_DEVICE_ORIGIN:
      BREWMDM_MDM_SCEP_CA_SECRET_REFERENCE:
      BREWMDM_MDM_SCEP_CA_SECRET_VERSION:
      BREWMDM_MDM_SIGNING_BEARER_REFERENCE:
`
	if got := composeEnvironmentProblems(supported); len(got) != 0 {
		t.Fatalf("supported deployment inputs rejected: %q", got)
	}
	const extras = `      AUDIT_WORKER_PERIOD_SECONDS: 120
      BREWMDM_DEV_AUTH_ENABLED:
      BREWMDM_APP_DATABASE_PASSWORD:
`
	want := []string{
		"compose.yaml control-plane assigns unclassified environment input AUDIT_WORKER_PERIOD_SECONDS",
		"compose.yaml control-plane assigns unclassified environment input BREWMDM_APP_DATABASE_PASSWORD",
		"compose.yaml control-plane assigns historical-auth environment input BREWMDM_DEV_AUTH_ENABLED",
	}
	slices.Sort(want)
	if got := composeEnvironmentProblems(supported + extras); !slices.Equal(got, want) {
		t.Errorf("unsupported input problems = %q, want %q", got, want)
	}

	for _, key := range []string{
		"BREWMDM_MDM_ENABLED",
		"BREWMDM_MDM_PUSH_SECRET_REFERENCE",
		"BREWMDM_MDM_PUSH_SECRET_VERSION",
		"BREWMDM_MDM_TOPIC",
		"BREWMDM_MDM_SIGNATURE_SKEW_SECONDS",
		"BREWMDM_MDM_APPLE_BUSINESS_CREDENTIAL_REFERENCE",
		"BREWMDM_MDM_APPLE_BUSINESS_CREDENTIAL_VERSION",
		"BREWMDM_MDM_APPLE_BUSINESS_ENABLED",
		"BREWMDM_MDM_APPLE_BUSINESS_MDM_SERVER_ID",
	} {
		want := []string{"compose.yaml control-plane assigns retired environment input " + key}
		if got := composeEnvironmentProblems(supported + "      " + key + ":\n"); !slices.Equal(got, want) {
			t.Errorf("%s: unsupported input problems = %q, want %q", key, got, want)
		}
	}
}

func TestRetiredComposeReferenceRejectsColonAssignmentAndDefaultedReference(t *testing.T) {
	t.Parallel()

	const compose = `services:
  control-plane:
    environment:
      BREWMDM_LOG_LEVEL: ${BREWMDM_QUOTA_CADENCE_SECONDS:-info}
`
	const example = "BREWMDM_QUOTA_CADENCE_SECONDS: debug\n"
	want := []string{
		".env.example offers retired product setting BREWMDM_QUOTA_CADENCE_SECONDS",
		"compose.yaml references retired product setting BREWMDM_QUOTA_CADENCE_SECONDS",
	}
	if got := retiredComposeReferenceProblems(compose, example); !slices.Equal(got, want) {
		t.Errorf("retired reference problems = %q, want %q", got, want)
	}
}

// The public site can only distribute files below docs/. Keep the three
// downloads identical to the stack exercised by the repository checks.
func TestPublishedComposeFilesMatchReference(t *testing.T) {
	t.Parallel()
	for source, download := range map[string]string{
		"compose.yaml": "compose.yaml",
		".env.example": "env.example",
		"deploy/postgres/init/00-application-role.sh": "00-application-role.sh",
	} {
		want, err := os.ReadFile("../../" + source) //nolint:gosec // Fixed names from the table above.
		if err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile("../../docs/examples/compose/" + download) //nolint:gosec // Fixed names from the table above.
		if err != nil {
			t.Error(err)
		} else if string(got) != string(want) {
			t.Errorf("refresh docs/examples/compose/%s from %s so the published lab uses the tested inputs", download, source)
		}
	}
}
