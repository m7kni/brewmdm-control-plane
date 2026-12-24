package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

func TestRecursiveAnchorsRemainNavigable(t *testing.T) {
	const source = "payloadkeys: &keys\n  - key: Parent\n    subkeys: *keys\n"
	var document yaml.Node
	if err := yaml.Unmarshal([]byte(source), &document); err != nil {
		t.Fatalf("parse recursive anchor: %v", err)
	}
	payloadKeys := mapping(document.Content[0], "payloadkeys")
	if payloadKeys == nil || payloadKeys.Kind != yaml.SequenceNode {
		t.Fatalf("payloadkeys = %#v", payloadKeys)
	}
	got := collectKeys(family{name: "command"}, "Recursive", "", payloadKeys, nil, map[*yaml.Node]bool{})
	if len(got) != 1 || got[0].path != "Parent" {
		t.Fatalf("recursive anchor traversal = %#v", got)
	}
}

func TestRenderIsDeterministic(t *testing.T) {
	items := []item{{family: families[0], name: "Example", support: []support{{os: "macOS", introduced: "14.0"}}}}
	bits := map[string]int64{"AllowInspection": 1}
	first, err := render("0123456789012345678901234567890123456789", items, bits)
	if err != nil {
		t.Fatal(err)
	}
	second, err := render("0123456789012345678901234567890123456789", items, bits)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first, second) {
		t.Fatal("render output changed for identical input")
	}
}

func TestPPPCEditorDescriptorRequiresGeneratedPayloadAndPreservesMetadata(t *testing.T) {
	if _, err := renderPPPCEditor("fixture-revision", nil); err == nil {
		t.Fatal("missing PPPC schema produced an empty usable descriptor")
	}
	items := []item{{family: families[2], name: "com.apple.TCC.configuration-profile-policy", path: "Services.Fixture.Entry.Authorization", wireName: "Authorization", valueType: "<string>", presence: "required", content: "Fixture help", rangeList: []string{"Allow", "Deny"}, defaultValue: "Deny", arrayItem: "Entry", support: []support{{os: "macOS", introduced: "15.0"}}}}
	first, err := renderPPPCEditor("fixture-revision", items)
	if err != nil {
		t.Fatal(err)
	}
	second, err := renderPPPCEditor("fixture-revision", items)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first, second) {
		t.Fatal("PPPC descriptor is nondeterministic")
	}
	for _, want := range []string{`AppleRevision: "fixture-revision"`, `Path: "Services.Fixture.Entry.Authorization"`, `WireKey: "Authorization"`, `Help: "Fixture help"`, `Required: true`, `Default: "Deny"`, `Range: []string{"Allow", "Deny"}`, `ArrayItem: "Entry"`, `Introduced: "15.0"`} {
		if !bytes.Contains(first, []byte(want)) {
			t.Fatalf("descriptor dropped metadata %s", want)
		}
	}
}

func TestPPPCEditorFixtureExpandsYAMLAnchorsAndInheritedTargetMetadata(t *testing.T) {
	const source = `identity: &identity
  - key: Authorization
    type: <string>
    presence: required
    default: Deny
    rangelist: [Allow, Deny]
    content: Fixture authorization help
    supportedOS:
      macOS:
        introduced: '15.0'
entries: &entries
  - key: IdentityDict
    type: <dictionary>
    subkeys: *identity
payloadkeys:
  - key: Services
    type: <dictionary>
    presence: required
    supportedOS:
      macOS:
        introduced: '14.0'
        devicechannel: true
        userchannel: false
    subkeys:
      - key: FixtureOne
        type: <array>
        subkeytype: Identity
        subkeys: *entries
      - key: FixtureTwo
        type: <array>
        subkeytype: Identity
        subkeys: *entries
`
	var document yaml.Node
	if err := yaml.Unmarshal([]byte(source), &document); err != nil {
		t.Fatal(err)
	}
	items := collectKeys(families[2], pppcPayloadType, "", mapping(document.Content[0], "payloadkeys"), nil, map[*yaml.Node]bool{})
	fixture, err := renderPPPCEditorFixture("fixture-revision", items)
	if err != nil {
		t.Fatal(err)
	}
	var decoded struct {
		Fields []struct {
			Path      string
			Required  bool
			Default   string
			Range     []string
			ArrayItem string
			Support   []struct {
				OS            string
				Introduced    string
				DeviceChannel *bool
				UserChannel   *bool
			}
		}
	}
	if err := json.Unmarshal(fixture, &decoded); err != nil {
		t.Fatal(err)
	}
	if len(decoded.Fields) != 7 {
		t.Fatalf("expanded fields=%d want=7", len(decoded.Fields))
	}
	for _, name := range []string{"FixtureOne", "FixtureTwo"} {
		found := false
		for _, field := range decoded.Fields {
			if field.Path != "Services."+name+".IdentityDict.Authorization" {
				continue
			}
			found = true
			if !field.Required || field.Default != "Deny" || len(field.Range) != 2 || len(field.Support) != 1 {
				t.Fatalf("incomplete anchored field=%#v", field)
			}
			rule := field.Support[0]
			if rule.OS != "macOS" || rule.Introduced != "15.0" || rule.DeviceChannel == nil || !*rule.DeviceChannel || rule.UserChannel == nil || *rule.UserChannel {
				t.Fatalf("lost inherited metadata=%#v", rule)
			}
		}
		if !found {
			t.Fatalf("anchor was not expanded for %s", name)
		}
	}
	if _, err := renderPPPCEditorFixture("fixture-revision", nil); err == nil {
		t.Fatal("empty fixture succeeded")
	}
}

func TestPPPCEditorSpecializesSharedIdentityFieldsByService(t *testing.T) {
	for _, test := range []struct {
		service       string
		authorization []string
	}{
		{"Accessibility", []string{"Allow", "Deny"}},
		{"AppleEvents", []string{"Allow", "Deny"}},
		{"Camera", []string{"Deny"}},
		{"Microphone", []string{"Deny"}},
		{"ListenEvent", []string{"Deny", "AllowStandardUserToSetSystemService"}},
		{"ScreenCapture", []string{"Deny", "AllowStandardUserToSetSystemService"}},
	} {
		t.Run(test.service, func(t *testing.T) {
			prefix := "Services." + test.service + ".IdentityDict."
			var items []item
			for _, key := range []string{"Identifier", "AEReceiverIdentifier", "AEReceiverIdentifierType", "AEReceiverCodeRequirement", "Authorization"} {
				items = append(items, item{family: families[2], name: pppcPayloadType, path: prefix + key, wireName: key, presence: "optional"})
			}
			items[len(items)-1].rangeList = []string{"Allow", "Deny", "AllowStandardUserToSetSystemService"}
			fields, err := pppcEditorFields(items)
			if err != nil {
				t.Fatal(err)
			}
			got := make(map[string]item)
			for _, field := range fields {
				got[field.wireName] = field
			}
			for _, key := range []string{"AEReceiverIdentifier", "AEReceiverIdentifierType", "AEReceiverCodeRequirement"} {
				field, found := got[key]
				if test.service == "AppleEvents" {
					if !found || field.presence != "required" {
						t.Errorf("AppleEvents receiver %s missing or optional: %#v", key, field)
					}
				} else if found {
					t.Errorf("%s exposes inapplicable receiver %s", test.service, key)
				}
			}
			if !reflect.DeepEqual(got["Authorization"].rangeList, test.authorization) {
				t.Errorf("Authorization range = %v, want %v", got["Authorization"].rangeList, test.authorization)
			}
			if got["Identifier"].presence != "optional" {
				t.Fatal("unrelated identity metadata changed")
			}
			if items[1].presence != "optional" || !reflect.DeepEqual(items[len(items)-1].rangeList, []string{"Allow", "Deny", "AllowStandardUserToSetSystemService"}) {
				t.Fatal("descriptor specialization mutated the shared schema")
			}
		})
	}
}

func TestCollectAccessRightBitsReadsAppleProfileDefinition(t *testing.T) {
	const source = "" +
		"payloadkeys:\n" +
		"- key: AccessRights\n" +
		"  content: |-\n" +
		"    Logical OR of the following bit flags:\n" +
		"\n" +
		"    - `1`: Allow inspection of installed configuration profiles.\n" +
		"    - `2`: Allow installation and removal of configuration profiles.\n" +
		"    - `4`: Allow device lock and passcode removal.\n" +
		"    - `8`: Allow device erase.\n" +
		"    - `16`: Allow query of device information (device capacity, serial number).\n" +
		"    - `32`: Allow query of network information (phone/SIM numbers, MAC addresses).\n" +
		"    - `64`: Allow inspection of installed provisioning profiles.\n" +
		"    - `128`: Allow installation and removal of provisioning profiles.\n" +
		"    - `256`: Allow inspection of installed applications.\n" +
		"    - `512`: Allow restriction-related queries.\n" +
		"    - `1024`: Allow security-related queries.\n" +
		"    - `2048`: Allow manipulation of settings.\n" +
		"    - `4096`: Allow app management.\n"
	got, err := collectAccessRightBits(map[string][]byte{accessRightsSchema: []byte(source)})
	if err != nil {
		t.Fatalf("collectAccessRightBits() error = %v", err)
	}
	want := map[string]int64{
		"AllowInspection":                      1,
		"AllowInstallationRemoval":             2,
		"AllowPasscodeRemovalAndLock":          4,
		"AllowDeviceErase":                     8,
		"AllowQueryDeviceInformation":          16,
		"AllowQueryNetworkInformation":         32,
		"AllowProvisioningInspection":          64,
		"AllowProvisioningInstallationRemoval": 128,
		"AllowQueryApplications":               256,
		"AllowQueryRestrictions":               512,
		"AllowQuerySecurity":                   1024,
		"AllowSettings":                        2048,
		"AllowAppInstallation":                 4096,
	}
	if len(got) != len(want) {
		t.Fatalf("collectAccessRightBits() returned %d entries, want %d: %#v", len(got), len(want), got)
	}
	for name, value := range want {
		if got[name] != value {
			t.Errorf("collectAccessRightBits()[%q] = %d, want %d", name, got[name], value)
		}
	}
}

func TestCollectAccessRightBitsRejectsUnknownAppleDefinition(t *testing.T) {
	const source = "payloadkeys:\n- key: AccessRights\n  content: |-\n    - `1`: Allow a newly invented right.\n"
	if _, err := collectAccessRightBits(map[string][]byte{accessRightsSchema: []byte(source)}); err == nil {
		t.Fatal("collectAccessRightBits() accepted an unknown Apple access-right definition")
	}
}

func TestSchemaSourceRequiresExactCleanRevision(t *testing.T) {
	root, revision := newSchemaCheckout(t)
	file := filepath.Join(root, "schema.yaml")

	resolved, cleanup, err := schemaSource(root, revision)
	if err != nil || resolved.root != root {
		t.Fatalf("schemaSource(clean exact revision) = %v, %v", resolved, err)
	}
	cleanup()
	if _, _, err := schemaSource(root, strings.Repeat("0", 40)); err == nil {
		t.Fatal("schemaSource accepted a mismatched local revision")
	}
	if err := os.WriteFile(file, []byte("payload:\n  changed: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := schemaSource(root, revision); err == nil {
		t.Fatal("schemaSource accepted a dirty local checkout")
	}
}

func TestSchemaSourceReusesCachedRevision(t *testing.T) {
	path, revision := cacheSchemaCheckout(t)
	resolved, cleanup, err := schemaSource("", revision)
	if err != nil || resolved.root != path {
		t.Fatalf("schemaSource(offline cached revision) = %v, %v; want %q", resolved, err, path)
	}
	cleanup()
	if head := strings.TrimSpace(runGit(t, path, "rev-parse", "HEAD")); head != revision {
		t.Fatalf("cached HEAD after cleanup = %q; want %q", head, revision)
	}
}

func TestSchemaSourceRefusesDirtyCache(t *testing.T) {
	path, revision := cacheSchemaCheckout(t)
	file := filepath.Join(path, "schema.yaml")
	const dirty = "payload:\n  changed: true\n"
	if err := os.WriteFile(file, []byte(dirty), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := schemaSource("", revision); err == nil || !strings.Contains(err.Error(), path) || !strings.Contains(err.Error(), "must be clean") {
		t.Errorf("schemaSource(dirty cache) error = %v; want a dirty-checkout error naming %s", err, path)
	}
	// #nosec G304 -- file is the synthetic schema in this test's private cache.
	if got, err := os.ReadFile(file); err != nil || string(got) != dirty {
		t.Fatalf("dirty cache file after refusal = %q, %v; want unchanged contents", got, err)
	}
}

func TestSchemaSourceRefusesSparseCache(t *testing.T) {
	path, revision := cacheSchemaCheckout(t)
	runGit(t, path, "sparse-checkout", "set", "mdm/commands")
	missing := filepath.Join(path, "mdm/profiles/fixture.yaml")
	if _, err := os.Stat(missing); !os.IsNotExist(err) {
		t.Fatalf("sparse fixture stat = %v; want missing input", err)
	}
	if _, _, err := schemaSource("", revision); err == nil || !strings.Contains(err.Error(), path) || !strings.Contains(err.Error(), "missing pinned schema input") {
		t.Errorf("schemaSource(sparse cache) error = %v; want missing-input error naming %s", err, path)
	}
	if _, err := os.Stat(missing); !os.IsNotExist(err) {
		t.Fatalf("sparse fixture was changed: stat = %v", err)
	}
	if got := runGit(t, path, "status", "--porcelain"); got != "" {
		t.Fatalf("sparse fixture status changed: %q", got)
	}
}

func TestSchemaSourceRefusesIgnoredInput(t *testing.T) {
	path, revision := cacheSchemaCheckout(t)
	const relative = "mdm/profiles/extra.yaml"
	if err := os.WriteFile(filepath.Join(path, ".git/info/exclude"), []byte(relative+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(path, relative)
	const extra = "payload: {}\n"
	if err := os.WriteFile(file, []byte(extra), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := runGit(t, path, "status", "--porcelain"); got != "" {
		t.Fatalf("ignored fixture is not Git-clean: %q", got)
	}
	if _, _, err := schemaSource("", revision); err == nil || !strings.Contains(err.Error(), path) || !strings.Contains(err.Error(), relative) {
		t.Errorf("schemaSource(ignored input) error = %v; want an error naming %s and %s", err, path, relative)
	}
	// #nosec G304 -- file is the synthetic schema in this test's private cache.
	if got, err := os.ReadFile(file); err != nil || string(got) != extra {
		t.Fatalf("ignored cache file after refusal = %q, %v; want unchanged contents", got, err)
	}
}

func TestSchemaSourceRefusesNormalisedWorktreeBytes(t *testing.T) {
	path, revision := cacheSchemaCheckout(t)
	const relative = "mdm/profiles/fixture.yaml"
	file := filepath.Join(path, relative)
	runGit(t, path, "config", "core.autocrlf", "true")
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	runGit(t, path, "checkout", "--", relative)
	if got := runGit(t, path, "status", "--porcelain"); got != "" {
		t.Fatalf("CRLF fixture is not Git-clean: %q", got)
	}
	if _, _, err := schemaSource("", revision); err == nil || !strings.Contains(err.Error(), relative+" differs from the pinned blob") {
		t.Fatalf("schemaSource(CRLF cache) error = %v; want a blob mismatch", err)
	}
	// #nosec G304 -- file is the synthetic schema in this test's private cache.
	if got, err := os.ReadFile(file); err != nil || string(got) != "payload: {}\r\n" {
		t.Fatalf("CRLF input after refusal = %q, %v; want preserved CRLF", got, err)
	}
}

func TestSchemaSourceFallsBackOnUnwritableCacheMiss(t *testing.T) {
	cachePath, revision := cacheSchemaCheckout(t)
	parent := filepath.Dir(cachePath)
	upstream := filepath.Join(t.TempDir(), "upstream")
	if err := os.Rename(cachePath, upstream); err != nil {
		t.Fatal(err)
	}
	origin := url.URL{Scheme: "file", Path: filepath.ToSlash(upstream)}
	runGit(t, upstream, "config", "--global", "url."+origin.String()+".insteadOf", "https://github.com/apple/device-management.git")
	t.Setenv("TMPDIR", t.TempDir())
	checkout, cleanup, err := cachedSchemaSource(parent, revision, func(dir, pattern string) (string, error) {
		return "", &os.PathError{Op: "mkdir", Path: filepath.Join(dir, pattern), Err: os.ErrPermission}
	})
	if err != nil {
		t.Fatalf("schema source with an unwritable cache parent: %v", err)
	}
	defer cleanup()
	if filepath.Dir(checkout.root) != os.TempDir() || string(checkout.inputs["mdm/profiles/fixture.yaml"]) != "payload: {}\n" {
		t.Fatalf("fallback did not read the pinned fixture via the system temporary directory: %s", checkout.root)
	}
	if _, err := os.Stat(cachePath); !os.IsNotExist(err) {
		t.Errorf("fallback modified the cache: stat = %v", err)
	}
	cleanup()
	if _, err := os.Stat(checkout.root); !os.IsNotExist(err) {
		t.Fatalf("fallback checkout was not removed: stat = %v", err)
	}
}

func newSchemaCheckout(t *testing.T) (string, string) {
	t.Helper()
	root := t.TempDir()
	runGit(t, root, "init")
	for _, path := range []string{"schema.yaml", "mdm/commands/fixture.yaml", "mdm/profiles/fixture.yaml"} {
		file := filepath.Join(root, path)
		if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte("payload: {}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	runGit(t, root, "add", "--", "schema.yaml", "mdm")
	runGit(t, root, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "commit", "-qm", "schema fixture")
	return root, strings.TrimSpace(runGit(t, root, "rev-parse", "HEAD"))
}

func cacheSchemaCheckout(t *testing.T) (string, string) {
	t.Helper()
	scratch := t.TempDir()
	t.Setenv("HOME", scratch)
	t.Setenv("XDG_CACHE_HOME", scratch)
	t.Setenv("XDG_CONFIG_HOME", scratch)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	t.Setenv("GIT_ALLOW_PROTOCOL", "file")
	root, revision := newSchemaCheckout(t)
	cache, err := os.UserCacheDir()
	if err != nil {
		t.Fatal(err)
	}
	parent := filepath.Join(cache, "brewmdm", "apple-device-management")
	if err := os.MkdirAll(parent, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(parent, revision)
	if err := os.Rename(root, path); err != nil {
		t.Fatal(err)
	}
	return path, revision
}

func TestKeySupportInheritsAndOverridesPayload(t *testing.T) {
	parent := []support{{os: "macOS", introduced: "14.0", deviceChannel: boolPointer(true), accessRight: "AllowInspection"}}
	got := mergeSupport(parent, []support{{os: "macOS", userChannel: boolPointer(false)}})
	if len(got) != 1 || got[0].introduced != "14.0" || got[0].accessRight != "AllowInspection" || got[0].deviceChannel == nil || !*got[0].deviceChannel || got[0].userChannel == nil || *got[0].userChannel {
		t.Fatalf("merged support = %#v", got)
	}
}

func TestRenderEmitsConcretePayloadFields(t *testing.T) {
	const source = "payloadkeys:\n  - key: Enabled\n    type: <boolean>\n    presence: required\n  - key: Labels\n    type: <array>\n    presence: optional\n    subkeys:\n      - key: Item\n        type: <string>\n"
	var document yaml.Node
	if err := yaml.Unmarshal([]byte(source), &document); err != nil {
		t.Fatal(err)
	}
	items := []item{{family: families[0], name: "Example", keys: mapping(document.Content[0], "payloadkeys")}}
	output, err := render("0123456789012345678901234567890123456789", items, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`type CommandExample struct`,
		`Enabled\s+bool\s+` + "`" + `json:"Enabled"` + "`",
		`Labels\s+\[\]string\s+` + "`" + `json:"Labels,omitempty"` + "`",
	} {
		if !regexp.MustCompile(want).Match(output) {
			t.Errorf("generated output does not match %q", want)
		}
	}
}

func TestRenderHandlesRecursiveAnchor(t *testing.T) {
	const source = "payloadkeys: &keys\n  - key: Parent\n    type: <dictionary>\n    subkeys: *keys\n"
	var document yaml.Node
	if err := yaml.Unmarshal([]byte(source), &document); err != nil {
		t.Fatal(err)
	}
	items := []item{{family: families[0], name: "Recursive", keys: mapping(document.Content[0], "payloadkeys")}}
	output, err := render("0123456789012345678901234567890123456789", items, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(output, []byte("Parent map[string]any")) {
		t.Fatalf("recursive field was not represented safely:\n%s", output)
	}
}

func TestCollectCoversEveryFamily(t *testing.T) {
	root := t.TempDir()
	for _, current := range families {
		directory := filepath.Join(root, current.directory)
		// #nosec G301 -- this test fixture intentionally mirrors repository directory permissions.
		if err := os.MkdirAll(directory, 0o755); err != nil {
			t.Fatal(err)
		}
		content := "payload:\n  requesttype: Example\n  supportedOS:\n    macOS:\n      introduced: '14.0'\npayloadkeys:\n  - key: Value\n    type: <string>\n"
		// #nosec G306 -- this non-secret schema fixture intentionally mirrors repository file permissions.
		if err := os.WriteFile(filepath.Join(directory, "example.yaml"), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	inputs, err := readSchemaInputs(root)
	if err != nil {
		t.Fatal(err)
	}
	items, err := collect(inputs)
	if err != nil {
		t.Fatal(err)
	}
	for _, current := range families {
		found := false
		for _, candidate := range items {
			if candidate.family.name == current.name && candidate.path == "" {
				found = true
			}
		}
		if !found {
			t.Errorf("%s family was not collected", current.name)
		}
	}
}

// TestSysextGeneratorCLI exercises the real command and compiles its output to
// compare the generated Go descriptor with the generated browser fixture.
func TestSysextGeneratorCLI(t *testing.T) {
	root := t.TempDir()
	for _, current := range families {
		if err := os.MkdirAll(filepath.Join(root, current.directory), 0o750); err != nil {
			t.Fatal(err)
		}
	}
	write := func(path, content string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var rights strings.Builder
	rights.WriteString("payloadkeys:\n- key: AccessRights\n  content: |-\n")
	descriptions := make([]string, 0, len(accessRightDescriptionNames))
	for description := range accessRightDescriptionNames {
		descriptions = append(descriptions, description)
	}
	sort.Strings(descriptions)
	for index, description := range descriptions {
		fmt.Fprintf(&rights, "    - `%d`: %s.\n", 1<<index, description)
	}
	write(filepath.Join(root, "mdm/profiles/com.apple.mdm.yaml"), rights.String())
	write(filepath.Join(root, "mdm/profiles/com.apple.TCC.configuration-profile-policy.yaml"), "payload:\n  payloadtype: com.apple.TCC.configuration-profile-policy\npayloadkeys:\n- key: Services\n  type: <dictionary>\n  presence: required\n")
	const source = `payload:
  payloadtype: com.apple.system-extension-policy
  supportedOS:
    macOS:
      introduced: '10.15'
      devicechannel: true
      userchannel: false
payloadkeys:
- key: AllowUserOverrides
  type: <boolean>
  presence: optional
  default: true
  content: Fixture override help
- key: AllowedSystemExtensionTypes
  type: <dictionary>
  presence: optional
  subkeys:
  - key: ANY
    type: <array>
    subkeytype: AllowedSystemExtensionTypesItems
    subkeys:
    - key: AllowedSystemExtensionTypesItems
      type: <string>
      presence: required
      rangelist: [DriverExtension, NetworkExtension, EndpointSecurityExtension]
      supportedOS:
        macOS:
          introduced: '15.0'
`
	sourcePath := filepath.Join(root, "mdm/profiles/com.apple.system-extension-policy.yaml")
	write(sourcePath, source)
	runGit(t, root, "init", "-q")
	runGit(t, root, "add", "--", "mdm")
	runGit(t, root, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "commit", "-qm", "schema fixture")
	revision := strings.TrimSpace(runGit(t, root, "rev-parse", "HEAD"))
	output := t.TempDir()
	core, pppc, pppcFixture := filepath.Join(output, "types.go"), filepath.Join(output, "pppc.go"), filepath.Join(output, "pppc.json")
	descriptor, fixture := filepath.Join(output, "sysext.go"), filepath.Join(output, "sysext.json")
	run := func(extra ...string) ([]byte, error) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		defer cancel()
		// Fixed tool/program; all data paths are owned t.TempDir outputs. The
		// optional arguments are bounded to the two named output flags/paths,
		// never arbitrary subprocess arguments or a shell command.
		if len(extra) > 4 || len(extra)%2 != 0 {
			t.Fatal("unexpected generator output arguments")
		}
		for index := 0; index < len(extra); index += 2 {
			if (extra[index] != "-sysext-editor-output" || extra[index+1] != descriptor) &&
				(extra[index] != "-sysext-editor-fixture-output" || extra[index+1] != fixture) {
				t.Fatal("generator output argument escaped the fixture")
			}
		}
		command := exec.CommandContext(ctx, "go", "run", ".")
		command.Args = append(command.Args, "-source", root, "-revision", revision, "-output", core, "-editor-output", pppc, "-editor-fixture-output", pppcFixture)
		command.Args = append(command.Args, extra...)
		return command.CombinedOutput()
	}
	if log, err := run(); err != nil {
		t.Fatalf("existing PPPC command: %v\n%s", err, log)
	}
	read := func(name string) []byte {
		t.Helper()
		data, err := fs.ReadFile(os.DirFS(output), name)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	originalPPPC, originalFixture, originalCore := read("pppc.go"), read("pppc.json"), read("types.go")
	flags := []string{"-sysext-editor-output", descriptor, "-sysext-editor-fixture-output", fixture}
	if log, err := run(flags...); err != nil {
		t.Fatalf("system-extensions command must generate both outputs: %v\n%s", err, log)
	}
	firstDescriptor, firstFixture := read("sysext.go"), read("sysext.json")
	if log, err := run(flags...); err != nil {
		t.Fatalf("repeat generation: %v\n%s", err, log)
	}
	if !bytes.Equal(firstDescriptor, read("sysext.go")) || !bytes.Equal(firstFixture, read("sysext.json")) {
		t.Fatal("system-extensions outputs are nondeterministic")
	}
	if !bytes.Equal(originalPPPC, read("pppc.go")) || !bytes.Equal(originalFixture, read("pppc.json")) || !bytes.Equal(originalCore, read("types.go")) {
		t.Fatal("dedicated system-extensions output changed existing generated artifacts")
	}
	var decoded struct {
		AppleRevision, PayloadType string
		Fields                     []struct {
			Path, WireKey, ValueType, Default, ArrayItem, Help string
			Required                                           bool
			Range                                              []string
			Support                                            []struct {
				OS, Introduced             string
				DeviceChannel, UserChannel *bool
			}
		}
	}
	if err := json.Unmarshal(firstFixture, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.AppleRevision != revision || decoded.PayloadType != "com.apple.system-extension-policy" || len(decoded.Fields) != 4 {
		t.Fatalf("wrong descriptor identity or nesting: %#v", decoded)
	}
	paths := make([]string, 0, len(decoded.Fields))
	for _, field := range decoded.Fields {
		paths = append(paths, field.Path)
	}
	if !reflect.DeepEqual(paths, []string{"AllowUserOverrides", "AllowedSystemExtensionTypes", "AllowedSystemExtensionTypes.ANY", "AllowedSystemExtensionTypes.ANY.AllowedSystemExtensionTypesItems"}) {
		t.Fatalf("lost or reordered nested paths: %v", paths)
	}
	for _, field := range decoded.Fields {
		if field.Path == "AllowUserOverrides" && (field.Default != "true" || field.ValueType != "boolean" || field.Help != "Fixture override help") {
			t.Fatalf("lost boolean metadata: %#v", field)
		}
		if field.Path == "AllowedSystemExtensionTypes.ANY" && (field.ArrayItem != "AllowedSystemExtensionTypesItems" || field.ValueType != "array") {
			t.Fatalf("lost dictionary/array nesting: %#v", field)
		}
		if field.Path == "AllowedSystemExtensionTypes.ANY.AllowedSystemExtensionTypesItems" {
			if !field.Required || !reflect.DeepEqual(field.Range, []string{"DriverExtension", "NetworkExtension", "EndpointSecurityExtension"}) || len(field.Support) != 1 || field.Support[0].Introduced != "15.0" || field.Support[0].DeviceChannel == nil || !*field.Support[0].DeviceChannel || field.Support[0].UserChannel == nil || *field.Support[0].UserChannel {
				t.Fatalf("lost item range or inherited availability: %#v", field)
			}
		}
	}
	// Compile against the real supporting schema code, not a permissive double.
	schemaSource := os.DirFS("../../internal/mdm/schema")
	for _, name := range []string{"schema.go"} {
		data, err := fs.ReadFile(schemaSource, name)
		if err != nil {
			t.Fatal(err)
		}
		write(filepath.Join(output, name), string(data))
	}
	write(filepath.Join(output, "go.mod"), "module descriptorfixture\n\ngo 1.25\n")
	write(filepath.Join(output, "agreement_test.go"), `package schema
import ("encoding/json"; "os"; "reflect"; "testing")
func TestAgreement(t *testing.T) {
 actual, err := json.Marshal(GeneratedSystemExtensionsEditorDescriptor); if err != nil { t.Fatal(err) }
 fixture, err := os.ReadFile("sysext.json"); if err != nil { t.Fatal(err) }
 var a,b any
 if err := json.Unmarshal(actual, &a); err != nil { t.Fatal(err) }
 if err := json.Unmarshal(fixture, &b); err != nil { t.Fatal(err) }
 if !reflect.DeepEqual(a,b) { t.Fatalf("compiled descriptor disagrees with fixture: %s", actual) }
}
`)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, "go", "test", "-count=1", ".")
	command.Dir = output
	if log, err := command.CombinedOutput(); err != nil {
		t.Fatalf("compiled descriptor/fixture agreement: %v\n%s", err, log)
	}
	if err := os.Remove(sourcePath); err != nil {
		t.Fatal(err)
	}
	runGit(t, root, "add", "--", "mdm/profiles/com.apple.system-extension-policy.yaml")
	runGit(t, root, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "commit", "-qm", "missing system-extensions payload")
	revision = strings.TrimSpace(runGit(t, root, "rev-parse", "HEAD"))
	for _, missingFlags := range [][]string{{"-sysext-editor-output", descriptor}, {"-sysext-editor-fixture-output", fixture}} {
		if log, err := run(missingFlags...); err == nil || !bytes.Contains(log, []byte("system-extensions editor descriptor requires the pinned payload keys")) {
			t.Fatalf("missing payload must refuse %v: %v\n%s", missingFlags, err, log)
		}
	}
}

func TestSystemExtensionsTypeRangeFromPinnedProse(t *testing.T) {
	items := []item{
		{family: families[2], name: systemExtensionsPayloadType, path: "AllowedSystemExtensionTypes", content: "The allowed extension types are `FixtureOne`, `FixtureTwo`, and `FixtureThree`."},
		{family: families[2], name: systemExtensionsPayloadType, path: "AllowedSystemExtensionTypes.ANY.TypesItems", valueType: "<string>"},
	}
	fields, err := systemExtensionsEditorFields(items)
	if err != nil || !reflect.DeepEqual(fields[1].rangeList, []string{"FixtureOne", "FixtureTwo", "FixtureThree"}) {
		t.Fatalf("prose enum=%#v err=%v", fields, err)
	}
	items[0].content = "No enum contract"
	if _, err := systemExtensionsEditorFields(items); err == nil {
		t.Fatal("missing enum prose silently produced unrestricted type values")
	}
}

func boolPointer(value bool) *bool { return &value }

func runGit(t *testing.T, directory string, arguments ...string) string {
	t.Helper()
	// #nosec G204 -- the helper receives only test-authored paths and arguments.
	command := exec.Command("git", append([]string{"-C", directory}, arguments...)...)
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v: %s", arguments, err, output)
	}
	return string(output)
}

func TestPublicSiriKeysInValidationAndWireTypes(t *testing.T) {
	const source = `payload:
  declarationtype: com.apple.configuration.siri.settings
payloadkeys:
- key: AllowAutomaticNotes
  type: <boolean>
- key: Enabled
  type: <boolean>
- key: AllowLiveRewind
  type: <boolean>
`
	items, err := collect(map[string][]byte{"declarative/declarations/configurations/siri.settings.yaml": []byte(source)})
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 2 || items[1].path != "Enabled" {
		t.Fatalf("public Siri rows = %+v", items)
	}
	got, err := render("fixture-revision", items, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(got, []byte("Enabled")) || bytes.Contains(got, []byte("AllowAutomaticNotes")) || bytes.Contains(got, []byte("AllowLiveRewind")) {
		t.Fatal("Siri wire types must contain only public keys")
	}
}
