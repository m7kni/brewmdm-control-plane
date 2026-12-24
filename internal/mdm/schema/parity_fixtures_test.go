package schema_test

// BMC-0383: every supported row of docs/parity/intune-apple-parity.md is backed by a placeholder
// fixture under testdata/parity that is run through the server's own code. This file runs the
// profile fixtures through profiles.Validator (the validator behind POST /api/v1/mdm/profiles and the
// profile intent routes) after serialising them to an unsigned plist. Declaration fixtures run in
// internal/mdm/declarative against validateSave, and command fixtures in internal/mdm/activationlock
// against policyEligible; both read the same fixture files. This file also owns the coverage check
// and the private-marker scanner.

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/micromdm/plist"
)

const (
	parityFixtureDir  = "testdata/parity"
	parityDenylist    = "testdata/parity/_scan/private-markers.json"
	parityMatrix      = "../../../docs/parity/intune-apple-parity.md"
	parityExtraMarker = "BREWMDM_PARITY_PRIVATE_MARKERS"
)

// parityPending lists the matrix rows for features that BrewMDM does not support yet, so they carry
// no fixture here; the coverage test fails if one stops being a gap row.
var parityPending = map[string]string{
	"SC-21": "pending-BMC-0382",
	"P-12":  "pending-BMC-0382",
	"P-13":  "pending-BMC-0382",
	"T-01":  "pending-BMC-0382",
}

// parityNotPayload lists the supported rows that are neither a profile nor a declaration. Each is
// delivered by a route with its own validator and its own suite; none has a tenant payload shape to
// convert, so a profile or declaration fixture would assert nothing about them.
var parityNotPayload = map[string]string{
	"SC-19": "Settings command producer: TestMDMSettingsCommandsSupervisedItems and TestMDMSettingsCommandsSharedIPadAnalytics",
	"F-01":  "R-GROUP rule groups over device facts",
	"A-03":  "R-APP signed package install",
	"A-04":  "R-BREW cask policy",
	"A-05":  "R-BREW cask policy",
}

type parityTarget struct {
	OS               string `json:"os"`
	OSVersion        string `json:"osVersion"`
	Channel          string `json:"channel"`
	Enrollment       string `json:"enrollment"`
	Scope            string `json:"scope"`
	Platform         string `json:"platform"`
	ModelFamily      string `json:"modelFamily"`
	SupervisionKnown bool   `json:"supervisionKnown"`
	Supervised       bool   `json:"supervised"`
	ADE              bool   `json:"ade"`
}

func (target parityTarget) schemaTarget() schema.Target {
	return schema.Target{OS: target.OS, OSVersion: target.OSVersion, Channel: target.Channel, Enrollment: target.Enrollment, Scope: target.Scope,
		Platform: target.Platform, ModelFamily: target.ModelFamily, SupervisionKnown: target.SupervisionKnown, Supervised: target.Supervised, ADE: target.ADE}
}

type parityPayload struct {
	Type    string         `json:"type"`
	Content map[string]any `json:"content"`
}

type parityDeclaration struct {
	Class   string         `json:"class"`
	Type    string         `json:"type"`
	Payload map[string]any `json:"payload"`
}

type parityCommand struct {
	RequestType  string   `json:"requestType"`
	Keys         []string `json:"keys"`
	AccessRights []string `json:"accessRights"`
}

type parityFixture struct {
	ID          string             `json:"id"`
	Rows        []string           `json:"rows"`
	Description string             `json:"description"`
	Kind        string             `json:"kind"`
	Target      parityTarget       `json:"target"`
	Payloads    []parityPayload    `json:"payloads"`
	Declaration *parityDeclaration `json:"declaration"`
	Command     *parityCommand     `json:"command"`
	Expect      string             `json:"expect"`
	// Error is the exact text of the error the server code under test returns. SchemaError is only
	// set for profile refusals: the schema call profiles.Validator delegates to is asserted
	// separately and the row says so.
	Error       string `json:"error"`
	SchemaError string `json:"schemaError"`
	// Control marks a negative control (a refusal that is not a gap); Gap records the matrix gap.
	Control bool   `json:"control"`
	Gap     string `json:"gap"`
}

func loadParityFixtures(t *testing.T) []parityFixture {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join(parityFixtureDir, "*.json"))
	if err != nil || len(paths) == 0 {
		t.Fatalf("no parity fixtures under %s (err=%v)", parityFixtureDir, err)
	}
	sort.Strings(paths)
	seen := map[string]bool{}
	fixtures := make([]parityFixture, 0, len(paths))
	for _, path := range paths {
		raw, err := os.ReadFile(path) // #nosec G304 -- paths come from a glob of the test-owned fixture directory.
		if err != nil {
			t.Fatal(err)
		}
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.UseNumber()
		decoder.DisallowUnknownFields()
		var fixture parityFixture
		if err := decoder.Decode(&fixture); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		if want := strings.TrimSuffix(filepath.Base(path), ".json"); fixture.ID != want {
			t.Fatalf("%s: id %q must equal the file name", path, fixture.ID)
		}
		if seen[fixture.ID] || len(fixture.Rows) == 0 || (fixture.Expect != "accept" && fixture.Expect != "refuse") {
			t.Fatalf("%s: duplicate id, no rows or bad expect %q", path, fixture.Expect)
		}
		if fixture.Kind != "profile" && fixture.Kind != "declaration" && fixture.Kind != "command" {
			t.Fatalf("%s: unknown fixture kind %q", path, fixture.Kind)
		}
		if fixture.Expect == "refuse" && (fixture.Error == "" || (fixture.Gap == "") == !fixture.Control || (fixture.Kind == "profile") != (fixture.SchemaError != "")) {
			t.Fatalf("%s: an expected refusal needs its exact error, either a gap or control=true, and a schemaError exactly when it is a profile", path)
		}
		if fixture.Expect == "accept" && (fixture.Error != "" || fixture.SchemaError != "" || fixture.Control || fixture.Gap != "") {
			t.Fatalf("%s: an accepted fixture carries refusal fields", path)
		}
		seen[fixture.ID] = true
		fixtures = append(fixtures, fixture)
	}
	return fixtures
}

// parityValue converts a decoded fixture value into what the server's own decoders produce:
// integers stay integers, {"$data"} is bytes, {"$date"} a time and {"$uuid"} a derived identifier.
func parityValue(value any) (any, error) {
	switch typed := value.(type) {
	case map[string]any:
		if len(typed) == 1 {
			for key, inner := range typed {
				text, _ := inner.(string)
				switch key {
				case "$data":
					return base64.StdEncoding.DecodeString(text)
				case "$date":
					parsed, err := time.Parse(time.RFC3339, text)
					return parsed, err
				case "$uuid":
					return uuid.NewSHA1(uuid.NameSpaceOID, []byte("brewmdm-parity/"+text)).String(), nil
				}
			}
		}
		out := make(map[string]any, len(typed))
		for key, inner := range typed {
			converted, err := parityValue(inner)
			if err != nil {
				return nil, err
			}
			out[key] = converted
		}
		return out, nil
	case []any:
		out := make([]any, 0, len(typed))
		for _, inner := range typed {
			converted, err := parityValue(inner)
			if err != nil {
				return nil, err
			}
			out = append(out, converted)
		}
		return out, nil
	case json.Number:
		if integer, err := typed.Int64(); err == nil {
			return integer, nil
		}
		return typed.Float64()
	default:
		return value, nil
	}
}

// parityKeyPaths flattens one payload exactly as profiles.rawProfileKeyPaths does: every dictionary
// key at every depth, arrays transparent, the payload envelope keys skipped at the top.
func parityKeyPaths(value any) [][]string {
	paths := make([][]string, 0)
	var visit func(any, []string)
	visit = func(current any, prefix []string) {
		switch typed := current.(type) {
		case map[string]any:
			for key, child := range typed {
				if len(prefix) == 0 && schema.IsProfileEnvelopeKey(key) {
					continue
				}
				path := append(append([]string(nil), prefix...), key)
				paths = append(paths, path)
				visit(child, path)
			}
		case []any:
			for _, child := range typed {
				visit(child, prefix)
			}
		}
	}
	visit(value, nil)
	sort.Slice(paths, func(i, j int) bool { return strings.Join(paths[i], "\x00") < strings.Join(paths[j], "\x00") })
	return paths
}

func parityProfileBytes(t *testing.T, fixture parityFixture) []byte {
	t.Helper()
	content := make([]any, 0, len(fixture.Payloads))
	for index, payload := range fixture.Payloads {
		converted, err := parityValue(payload.Content)
		if err != nil {
			t.Fatal(err)
		}
		body, ok := converted.(map[string]any)
		if !ok || body == nil || payload.Type == "" {
			t.Fatalf("%s: payload %d has no content or type", fixture.ID, index)
		}
		body["PayloadType"] = payload.Type
		body["PayloadVersion"] = 1
		body["PayloadIdentifier"] = fmt.Sprintf("com.example.parity.%s.payload%d", fixture.ID, index)
		body["PayloadUUID"] = uuid.NewSHA1(uuid.NameSpaceOID, []byte(fmt.Sprintf("brewmdm-parity/%s/%d", fixture.ID, index))).String()
		body["PayloadDisplayName"] = "Parity payload"
		content = append(content, body)
	}
	raw, err := plist.Marshal(map[string]any{
		"PayloadType": "Configuration", "PayloadVersion": 1, "PayloadIdentifier": "com.example.parity." + fixture.ID,
		"PayloadUUID": uuid.NewSHA1(uuid.NameSpaceOID, []byte("brewmdm-parity/"+fixture.ID)).String(), "PayloadDisplayName": "Parity " + fixture.ID,
		"PayloadContent": content,
	})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestParityFixturesThroughServerValidators(t *testing.T) {
	validator, err := profiles.NewValidator(1 << 20)
	if err != nil {
		t.Fatal(err)
	}
	ran := 0
	for _, fixture := range loadParityFixtures(t) {
		if fixture.Kind != "profile" {
			// Declarations run against declarative.validateSave and commands against
			// activationlock.policyEligible, in those packages.
			continue
		}
		ran++
		t.Run(fixture.ID, func(t *testing.T) {
			target := fixture.Target.schemaTarget()
			if err := schema.ValidateTarget(target); err != nil {
				t.Fatalf("fixture target is not a valid MDM target: %v", err)
			}
			runParityProfile(t, validator, fixture, target)
		})
	}
	if ran == 0 {
		t.Fatal("no profile fixtures ran")
	}
}

func runParityProfile(t *testing.T, validator *profiles.Validator, fixture parityFixture, target schema.Target) {
	raw := parityProfileBytes(t, fixture)
	// profiles.Validator names a refused key through a typed error that matches ErrInvalidProfile
	// (fixture.Error is its exact text). The schema call it delegates to is asserted separately,
	// and the fixture records that reason as schemaError.
	var schemaErr error
	for _, payload := range fixture.Payloads {
		converted, err := parityValue(payload.Content)
		if err != nil {
			t.Fatal(err)
		}
		if schemaErr = schema.ValidateRawProfileKeys(payload.Type, parityKeyPaths(converted), target); schemaErr != nil {
			break
		}
	}
	profile, err := validator.Validate(raw, target)
	if fixture.Expect == "refuse" {
		if !errors.Is(err, profiles.ErrInvalidProfile) || err.Error() != fixture.Error {
			t.Fatalf("Validate() error = %v, want exactly %q", err, fixture.Error)
		}
		if schemaErr == nil || schemaErr.Error() != fixture.SchemaError {
			t.Fatalf("schema refusal = %v, want exactly %q", schemaErr, fixture.SchemaError)
		}
		return
	}
	if err != nil || schemaErr != nil {
		t.Fatalf("server validation refused the fixture: validator=%v schema=%v", err, schemaErr)
	}
	// Serialisation: the stored bytes are the uploaded bytes, and they identify the same payloads.
	if !bytes.Equal(profile.Raw, raw) || profile.RawSHA256 != sha256.Sum256(raw) || profile.Target != target {
		t.Fatal("accepted profile does not carry the serialised bytes, digest and target")
	}
	wantTypes := make([]string, 0, len(fixture.Payloads))
	for _, payload := range fixture.Payloads {
		wantTypes = append(wantTypes, payload.Type)
	}
	if strings.Join(profile.PayloadTypes, ",") != strings.Join(wantTypes, ",") {
		t.Fatalf("PayloadTypes = %v, want %v", profile.PayloadTypes, wantTypes)
	}
	if inspected, err := validator.Inspect(raw); err != nil || strings.Join(inspected, ",") != strings.Join(wantTypes, ",") {
		t.Fatalf("Inspect() = %v, %v", inspected, err)
	}
}

// parityMatrixRows reads the first column and the disposition of every table row of the matrix.
func parityMatrixRows(t *testing.T) map[string]string {
	t.Helper()
	raw, err := os.ReadFile(parityMatrix)
	if err != nil {
		t.Fatal(err)
	}
	idPattern := regexp.MustCompile(`^[A-Z]{1,2}-\d{2}$`)
	rows := map[string]string{}
	for _, line := range strings.Split(string(raw), "\n") {
		if !strings.HasPrefix(line, "|") {
			continue
		}
		cells := strings.Split(strings.Trim(line, "| "), "|")
		first := strings.TrimSpace(cells[0])
		if !idPattern.MatchString(first) {
			continue
		}
		for _, cell := range cells[1:] {
			switch strings.TrimSpace(cell) {
			case "supported", "gap", "excluded":
				rows[first] = strings.TrimSpace(cell)
			}
		}
	}
	return rows
}

// parityRowTypes names the payload types, declaration types or command request types each matrix
// row is about, so a fixture cannot be filed under a row it does not exercise.
var parityRowTypes = map[string][]string{
	"SC-01": {"com.apple.TCC.configuration-profile-policy"}, "P-01": {"com.apple.TCC.configuration-profile-policy"},
	"SC-02": {"com.apple.associated-domains"},
	"SC-03": {"com.apple.MCX.FileVault2", "com.apple.security.FDERecoveryKeyEscrow", "com.apple.MCX"},
	"SC-04": {"com.apple.security.firewall"}, "SC-05": {"com.apple.systempolicy.control"},
	"SC-06": {"com.apple.servicemanagement"}, "P-02": {"com.apple.servicemanagement"},
	"SC-07": {"com.apple.notificationsettings"}, "P-03": {"com.apple.notificationsettings"},
	"SC-08": {"com.apple.extensiblesso", "com.apple.configuration.extensible-sso"},
	"SC-09": {"com.apple.system-extension-policy"}, "P-04": {"com.apple.system-extension-policy"},
	"SC-10": {"com.apple.applicationaccess"}, "SC-11": {"com.apple.app.lock"},
	"SC-12": {"com.apple.configuration.passcode.settings"}, "SC-13": {"com.apple.configuration.safari.settings"},
	"SC-14": {"com.apple.configuration.softwareupdate.settings"}, "SC-15": {"com.apple.configuration.external-intelligence.settings"},
	"SC-18": {"Settings"},
	"P-05":  {"com.apple.webcontent-filter"}, "P-06": {"com.apple.screensaver"}, "P-07": {"com.apple.MCX"},
	"P-08": {"com.apple.vpn.managed"}, "P-09": {"com.apple.wifi.managed"}, "P-10": {"com.apple.google-oauth"},
	"P-11": {"com.apple.wifi.managed"},
	"T-04": {"com.apple.security.root", "com.apple.configuration.security.certificate"},
	"T-05": {"com.apple.airprint", "com.apple.homescreenlayout", "com.apple.extensiblesso"},
	"T-06": {"com.apple.eas.account", "com.apple.configuration.account.exchange"},
	"T-07": {"com.apple.mobiledevice.passwordpolicy", "com.apple.applicationaccess"},
}

// parityFixtureTypes lists the types a fixture exercises, whatever its kind.
func parityFixtureTypes(fixture parityFixture) []string {
	var types []string
	for _, payload := range fixture.Payloads {
		types = append(types, payload.Type)
	}
	if fixture.Declaration != nil {
		types = append(types, fixture.Declaration.Type)
	}
	if fixture.Command != nil {
		types = append(types, fixture.Command.RequestType)
	}
	return types
}

func TestParityFixturesCoverEverySupportedMatrixRow(t *testing.T) {
	rows := parityMatrixRows(t)
	supported := 0
	for _, disposition := range rows {
		if disposition == "supported" {
			supported++
		}
	}
	if supported != 35 {
		t.Fatalf("matrix lists %d supported rows, this test was written for 35; extend the fixtures and the lists above", supported)
	}
	covered := map[string]bool{}
	accepted := map[string]bool{}
	for _, fixture := range loadParityFixtures(t) {
		types := parityFixtureTypes(fixture)
		if len(types) == 0 {
			t.Errorf("%s exercises no payload, declaration or command", fixture.ID)
		}
		for _, row := range fixture.Rows {
			allowed, known := parityRowTypes[row]
			if !known {
				t.Errorf("%s: row %s has no declared domain", fixture.ID, row)
			}
			for _, kind := range types {
				if !slices.Contains(allowed, kind) {
					t.Errorf("%s: type %q does not belong to row %s (%v)", fixture.ID, kind, row, allowed)
				}
			}
			covered[row] = true
			if fixture.Expect == "accept" {
				accepted[row] = true
			}
		}
	}
	for row, disposition := range rows {
		if disposition != "supported" {
			continue
		}
		if reason, ok := parityNotPayload[row]; ok {
			if covered[row] {
				t.Errorf("%s is declared not-a-payload (%s) yet has a fixture", row, reason)
			}
			continue
		}
		if !accepted[row] {
			t.Errorf("supported row %s has no accepted fixture", row)
		}
	}
	for row := range covered {
		if _, ok := rows[row]; !ok {
			t.Errorf("fixture names %s, which is not a matrix row", row)
		}
	}
	for row, pending := range parityPending {
		if rows[row] != "gap" {
			t.Errorf("%s is listed %s but is no longer a gap row (%q)", row, pending, rows[row])
		}
		if covered[row] {
			t.Errorf("%s is %s and must not carry a fixture yet", row, pending)
		}
	}
}

// ---- private-marker scanner (AC3) ----

type parityAllow struct {
	Match  string `json:"match"`
	Unless string `json:"unless"`
}

type parityPattern struct {
	Name  string        `json:"name"`
	Regex string        `json:"regex"`
	Allow []parityAllow `json:"allow"`
}

type parityDenylistFile struct {
	Version  int             `json:"version"`
	Note     string          `json:"note"`
	Patterns []parityPattern `json:"patterns"`
}

type parityAllowRule struct {
	match, unless *regexp.Regexp
}

type parityMarker struct {
	name  string
	match *regexp.Regexp
	allow []parityAllowRule
}

// loadParityMarkers builds the marker list at test time: the committed generic patterns, all
// case-insensitive, plus any literal markers a caller keeps outside the repository (one per line,
// matched case-insensitively).
func loadParityMarkers(t *testing.T, denylistPath, extraPath string) []parityMarker {
	t.Helper()
	raw, err := os.ReadFile(denylistPath) // #nosec G304 -- fixed test-owned denylist path or a temp copy in a test.
	if err != nil {
		t.Fatal(err)
	}
	var file parityDenylistFile
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&file); err != nil || file.Version != 2 || len(file.Patterns) == 0 {
		t.Fatalf("%s: unusable denylist (version=%d patterns=%d err=%v)", denylistPath, file.Version, len(file.Patterns), err)
	}
	markers := make([]parityMarker, 0, len(file.Patterns))
	for _, pattern := range file.Patterns {
		marker := parityMarker{name: pattern.Name, match: regexp.MustCompile(`(?i)` + pattern.Regex)}
		for _, allow := range pattern.Allow {
			rule := parityAllowRule{match: regexp.MustCompile(`(?i)` + allow.Match)}
			if allow.Unless != "" {
				rule.unless = regexp.MustCompile(`(?i)` + allow.Unless)
			}
			marker.allow = append(marker.allow, rule)
		}
		markers = append(markers, marker)
	}
	if extraPath != "" {
		extra, err := os.ReadFile(extraPath) // #nosec G304 G703 -- operator-supplied private marker file, read only in tests.
		if err != nil {
			t.Fatalf("%s is set but unreadable: %v", parityExtraMarker, err)
		}
		for _, line := range strings.Split(string(extra), "\n") {
			if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "#") {
				markers = append(markers, parityMarker{name: "private literal", match: regexp.MustCompile(`(?i)` + regexp.QuoteMeta(line))})
			}
		}
	}
	return markers
}

func (marker parityMarker) flags(text string) []string {
	var tokens []string
tokens:
	for _, token := range marker.match.FindAllString(text, -1) {
		for _, allow := range marker.allow {
			if allow.match.MatchString(token) && (allow.unless == nil || !allow.unless.MatchString(token)) {
				continue tokens
			}
		}
		tokens = append(tokens, token)
	}
	return tokens
}

// parityDecodedData collects the bytes behind every {"$data": "<base64>"} value in a fixture, which a
// text scan of the file cannot see.
func parityDecodedData(value any) []string {
	var decoded []string
	switch typed := value.(type) {
	case map[string]any:
		if text, ok := typed["$data"].(string); ok && len(typed) == 1 {
			if raw, err := base64.StdEncoding.DecodeString(text); err == nil {
				decoded = append(decoded, string(raw))
			} else {
				decoded = append(decoded, "undecodable $data: "+text)
			}
		}
		for _, inner := range typed {
			decoded = append(decoded, parityDecodedData(inner)...)
		}
	case []any:
		for _, inner := range typed {
			decoded = append(decoded, parityDecodedData(inner)...)
		}
	}
	return decoded
}

// scanParityDirectory reports every marker token found in every file under dir, subdirectories
// included, and in the decoded bytes of every $data value. skip is the one path (relative to dir,
// slash-separated) that holds the denylist itself.
func scanParityDirectory(t *testing.T, dir, skip string, markers []parityMarker) []string {
	t.Helper()
	var violations []string
	err := filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		relative, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		relative = filepath.ToSlash(relative)
		if relative == skip {
			return nil
		}
		raw, err := os.ReadFile(path) // #nosec G304 G122 -- test-owned directory walk; symlinks are not followed by WalkDir and the tree is repository content.
		if err != nil {
			return err
		}
		texts := map[string]string{relative: string(raw)}
		var document any
		if json.Unmarshal(raw, &document) == nil {
			for index, decoded := range parityDecodedData(document) {
				texts[fmt.Sprintf("%s (decoded $data #%d)", relative, index)] = decoded
			}
		}
		for label, text := range texts {
			for _, marker := range markers {
				for _, token := range marker.flags(text) {
					violations = append(violations, fmt.Sprintf("%s: %s: %q", label, marker.name, token))
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(violations)
	return slices.Compact(violations)
}

func TestParityFixturesCarryNoPrivateMarkers(t *testing.T) {
	markers := loadParityMarkers(t, parityDenylist, os.Getenv(parityExtraMarker))
	if violations := scanParityDirectory(t, parityFixtureDir, "_scan/private-markers.json", markers); len(violations) > 0 {
		t.Fatalf("parity fixtures carry private-looking markers:\n%s", strings.Join(violations, "\n"))
	}
}

func TestParityMarkerScannerFlagsSeededMarkers(t *testing.T) {
	markers := loadParityMarkers(t, parityDenylist, "")
	encode := func(text string) string {
		return `{"PayloadContent": {"$data": "` + base64.StdEncoding.EncodeToString([]byte(text)) + `"}}`
	}
	for _, test := range []struct {
		name  string
		files map[string]string
		want  bool
	}{
		// invented stand-ins; none of these is a real tenant name
		{"reverse DNS under a country label", map[string]string{"a.json": `{"BundleID": "zz.placeholderco.helpdesk"}`}, true},
		{"reverse DNS mixed case", map[string]string{"a.json": `{"BundleID": "Nl.VendorX.Support"}`}, true},
		{"reverse DNS under an unlisted label", map[string]string{"a.json": `{"BundleID": "zz.vendorx.product"}`}, true},
		{"uppercase hostname", map[string]string{"a.json": `{"Host": "BUILD01.VENDORX.COM"}`}, true},
		{"uppercase reverse DNS", map[string]string{"a.json": `{"BundleID": "COM.VENDORX.APP"}`}, true},
		{"internal hostname", map[string]string{"a.json": `{"Host": "gateway.CORP"}`}, true},
		{"prefix trick com.example", map[string]string{"a.json": `{"Host": "com.example.x.tenant.com"}`}, true},
		{"prefix trick com.example net", map[string]string{"a.json": `{"BundleID": "com.example.parity.vendorx.net"}`}, true},
		{"prefix trick com.apple", map[string]string{"a.json": `{"BundleID": "com.apple.x.tenant.com"}`}, true},
		{"prefix trick example host", map[string]string{"a.json": `{"Host": "host.example.com.vendorx.net"}`}, true},
		{"uppercase uuid", map[string]string{"a.json": `{"PayloadUUID": "5C1E9A3E-2B7F-4F0E-9D58-0A1B2C3D4E5F"}`}, true},
		{"uppercase email", map[string]string{"a.json": `{"EmailAddress": "SOMEONE@VENDORX.COM"}`}, true},
		{"email on a prefix trick", map[string]string{"a.json": `{"EmailAddress": "someone@example.test.vendorx.com"}`}, true},
		{"ipv4", map[string]string{"a.json": `{"IPAddress": "10.20.30.40"}`}, true},
		{"subdirectory", map[string]string{"sub/deeper/a.json": `{"BundleID": "zz.placeholderco.helpdesk"}`}, true},
		{"non json file", map[string]string{"notes.txt": `contact build01.vendorx.com`}, true},
		{"decoded data", map[string]string{"a.json": encode("zz.placeholderco.helpdesk")}, true},
		{"decoded data host", map[string]string{"a.json": encode("-----BEGIN CERTIFICATE----- CN=build01.vendorx.com")}, true},
		{"apple domain", map[string]string{"a.json": `{"PayloadType": "com.apple.security.firewall"}`}, false},
		{"example domains", map[string]string{"a.json": `{"BundleID": "com.example.parity.application", "Host": "mail.example.test", "Other": "PARITY.EXAMPLE.TEST", "Url": "https://parity.example.test/url"}`}, false},
		{"example email", map[string]string{"a.json": `{"EmailAddress": "user@example.test", "Upper": "USER@EXAMPLE.TEST"}`}, false},
		{"documentation address", map[string]string{"a.json": `{"IPAddress": "192.0.2.10"}`}, false},
		{"command key path", map[string]string{"a.json": `{"keys": ["Settings.MDMOptions.Item"]}`}, false},
		{"benign decoded data", map[string]string{"a.json": encode("example-placeholder")}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			for name, content := range test.files {
				path := filepath.Join(dir, filepath.FromSlash(name))
				if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			violations := scanParityDirectory(t, dir, "", markers)
			if got := len(violations) > 0; got != test.want {
				t.Fatalf("flagged = %v, want %v: %v", got, test.want, violations)
			}
		})
	}
	t.Run("denylist file is the only skipped path", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.Mkdir(filepath.Join(dir, "_scan"), 0o700); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"_scan/private-markers.json", "_scan/other.json"} {
			if err := os.WriteFile(filepath.Join(dir, filepath.FromSlash(name)), []byte(`{"BundleID": "zz.placeholderco.helpdesk"}`), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		violations := scanParityDirectory(t, dir, "_scan/private-markers.json", markers)
		if len(violations) == 0 || strings.Contains(strings.Join(violations, "\n"), "private-markers.json") || !strings.Contains(strings.Join(violations, "\n"), "other.json") {
			t.Fatalf("violations = %v", violations)
		}
	})
	t.Run("run-time private literal", func(t *testing.T) {
		dir := t.TempDir()
		extra := filepath.Join(dir, "extra.txt")
		if err := os.WriteFile(extra, []byte("# private markers, never committed\nTenantLiteralXyz\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		fixtures := filepath.Join(dir, "fixtures")
		if err := os.Mkdir(fixtures, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(fixtures, "seed.json"), []byte(`{"name": "the tenantliteralxyz thing"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if len(scanParityDirectory(t, fixtures, "", loadParityMarkers(t, parityDenylist, extra))) == 0 {
			t.Fatal("a literal supplied at run time was not flagged")
		}
		if len(scanParityDirectory(t, fixtures, "", loadParityMarkers(t, parityDenylist, ""))) != 0 {
			t.Fatal("the literal must only be flagged when supplied")
		}
	})
}
