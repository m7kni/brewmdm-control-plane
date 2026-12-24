package endpoint

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
)

func TestPreauthorizedAuthorizationClockBoundaries(t *testing.T) {
	now := time.Unix(1000, 123).UTC()
	reservation := time.Duration(deviceauthv2.DeviceAuthenticationV2PreauthorizationReservationLifetimeSeconds) * time.Second
	if !preauthorizedReservationFits(now, now.Add(reservation)) {
		t.Fatal("reservation ending exactly at authorization expiry was refused")
	}
	if preauthorizedReservationFits(now, now.Add(reservation-time.Microsecond)) {
		t.Fatal("reservation extending one microsecond beyond authorization expiry was admitted")
	}
	if !preauthorizedAuthorizationLive(now, now.Add(time.Microsecond)) {
		t.Fatal("authorization immediately before expiry was refused")
	}
	if preauthorizedAuthorizationLive(now, now) {
		t.Fatal("authorization at expiry remained live")
	}
}

func TestPreauthorizedRowLocksAreSingleTable(t *testing.T) {
	paths := []string{
		"../../db/queries/endpoint/preauthorized_enrollment_prepare_outcomes.sql",
		"../../db/queries/endpoint/claims.sql",
		"claim_proof.go",
		"completion.go",
		"consumption_challenge.go",
	}
	matches, err := filepath.Glob("preauthorized_*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range matches {
		if !strings.HasSuffix(path, "_test.go") {
			paths = append(paths, path)
		}
	}
	joinLock := regexp.MustCompile(`(?is)\bjoin\b.*\bfor\s+(update|share)\b`)
	rawString := regexp.MustCompile("(?s)`([^`]*)`")
	for _, path := range paths {
		contents, err := os.ReadFile(path) // #nosec G304 -- paths are fixed repository files plus a constrained local glob.
		if err != nil {
			t.Fatal(err)
		}
		lower := strings.ToLower(string(contents))
		if strings.Contains(lower, "for update of") {
			t.Fatalf("%s contains a joined row lock", path)
		}
		statements := strings.Split(lower, ";")
		if strings.HasSuffix(path, ".go") {
			statements = statements[:0]
			for _, match := range rawString.FindAllStringSubmatch(lower, -1) {
				statements = append(statements, match[1])
			}
		}
		for _, statement := range statements {
			if joinLock.MatchString(statement) {
				t.Fatalf("%s contains a joined row lock", path)
			}
		}
	}
	authSource, err := os.ReadFile("../auth/capability_authority.go")
	if err != nil {
		t.Fatal(err)
	}
	authText := strings.ToLower(string(authSource))
	start := strings.Index(authText, "func requireenrollmentsessionauthority")
	end := strings.Index(authText, "func freshenough")
	if start < 0 || end <= start || joinLock.MatchString(authText[start:end]) {
		t.Fatal("enrollment authority helper contains a joined row lock")
	}
}

func TestPreauthorizedSecretComparisonsAreConstantTime(t *testing.T) {
	for _, path := range []string{"claim_proof.go", "preauthorized_prepare.go", "preauthorized_claim.go"} {
		contents, err := os.ReadFile(path) // #nosec G304 -- paths are fixed repository files.
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(contents), "bytes.Equal") {
			t.Fatalf("%s contains bytes.Equal on a pre-authorised secret path", path)
		}
	}
}
