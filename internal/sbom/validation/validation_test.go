package validation

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestVendoredAssetsAreCompleteAndChecked(t *testing.T) {
	if err := VerifyVendoredAssets(); err != nil {
		t.Fatal(err)
	}
}

func TestCycloneDXStructure(t *testing.T) {
	valid := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.7","$schema":"http://cyclonedx.org/schema/bom-1.7.schema.json"}`)
	if err := ValidateCycloneDX(valid); err != nil {
		t.Fatal(err)
	}
	if err := ValidateCycloneDX([]byte(`{"bomFormat":"CycloneDX","bomFormat":"other","specVersion":"1.7","$schema":"http://cyclonedx.org/schema/bom-1.7.schema.json"}`)); err == nil {
		t.Fatal("accepted duplicate member")
	}
	if err := ValidateCycloneDX(append(valid, []byte(` {}`)...)); err == nil {
		t.Fatal("accepted trailing JSON value")
	}
	if err := ValidateCycloneDX([]byte(`{"bomFormat":"CycloneDX","specVersion":"1.7","$schema":"http://cyclonedx.org/schema/bom-1.7.schema.json","signature":{}}`)); err == nil {
		t.Fatal("accepted forbidden signature")
	}
}

func TestSPDXRequiresExactGlobalContextAndSemanticAdapter(t *testing.T) {
	doc := []byte(`{"@context":"https://spdx.org/rdf/3.0.1/spdx-context.jsonld","@graph":[{"@id":"_:creationInfo","type":"CreationInfo","specVersion":"3.0.1","createdBy":["urn:uuid:11111111-1111-4111-8111-111111111111"],"created":"2026-08-12T22:01:03Z"}]}`)
	if err := ValidateSPDXStructure(doc); err != nil {
		t.Fatal(err)
	}
	if err := ValidateSPDX(context.Background(), doc, nil); !errors.Is(err, ErrSemanticValidatorUnavailable) {
		t.Fatalf("missing adapter error = %v", err)
	}
	if err := ValidateSPDX(context.Background(), doc, fakeAdapter{identity: ToolIdentity{Name: "Apache Jena SHACL and SPDX Java Library", Version: "current", SHA256: spdxToolDigest}}); !errors.Is(err, ErrSemanticValidatorUnavailable) {
		t.Fatalf("mutable version error = %v", err)
	}
	if err := ValidateSPDX(context.Background(), doc, fakeAdapter{identity: ToolIdentity{Name: "Apache Jena SHACL and SPDX Java Library", Version: jenaVersion + "+" + spdxToolVersion, SHA256: spdxToolDigest}}); err != nil {
		t.Fatal(err)
	}
}

func TestJenaReportRejectsNonconformanceWithViolation(t *testing.T) {
	report := []byte(`@prefix sh: <http://www.w3.org/ns/shacl#> .
[] a sh:ValidationReport ;
   sh:conforms false ;
   sh:result [ a sh:ValidationResult ;
               sh:focusNode <urn:uuid:invalid-package> ;
               sh:resultPath <https://spdx.org/rdf/3.0.1/terms/Core/creationInfo> ;
               sh:resultMessage "creationInfo is required" ] .`)

	err := verifyJenaReport(report)
	if err == nil {
		t.Fatal("accepted a nonconformant Jena SHACL report")
	}
	for _, evidence := range []string{"sh:conforms false", "sh:ValidationResult", "creationInfo is required"} {
		if !strings.Contains(err.Error(), evidence) {
			t.Fatalf("violation error %q does not report %q", err, evidence)
		}
	}
}

func TestJenaReportRequiresExplicitConformance(t *testing.T) {
	for name, report := range map[string]string{
		"empty output":        "",
		"no result":           `@prefix sh: <http://www.w3.org/ns/shacl#> . [] a sh:ValidationReport ; sh:conforms false .`,
		"no conformance":      `@prefix sh: <http://www.w3.org/ns/shacl#> . [] a sh:ValidationReport .`,
		"no report":           `@prefix sh: <http://www.w3.org/ns/shacl#> . [] sh:conforms true .`,
		"multiple true flags": `@prefix sh: <http://www.w3.org/ns/shacl#> . [] a sh:ValidationReport ; sh:conforms true, true .`,
	} {
		t.Run(name, func(t *testing.T) {
			if err := verifyJenaReport([]byte(report)); err == nil {
				t.Fatal("accepted an incomplete Jena report")
			}
		})
	}
	if err := verifyJenaReport([]byte(`@prefix sh: <http://www.w3.org/ns/shacl#> . [] a sh:ValidationReport ; sh:conforms true .`)); err != nil {
		t.Fatalf("conformant report: %v", err)
	}
}

func TestAllVendoredSPDXClassShapesReceiveExplicitTargets(t *testing.T) {
	model, err := vendored.ReadFile("vendor/spdx/3.0.1/spdx-model.ttl")
	if err != nil {
		t.Fatal(err)
	}
	effective, err := activateSPDXNodeShapes(model)
	if err != nil {
		t.Fatal(err)
	}
	if got := bytes.Count(effective, []byte(" sh:targetClass ")); got != spdxNodeShapeCount {
		t.Fatalf("explicit class targets = %d, want %d", got, spdxNodeShapeCount)
	}
}

func TestExecutableAdaptersFailClosedWhenToolsAreAbsent(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing")
	spdx := NewExecutableSPDXAdapter(missing, missing, missing)
	if _, err := spdx.Identity(context.Background()); !errors.Is(err, ErrSemanticValidatorUnavailable) {
		t.Fatalf("SPDX identity error = %v", err)
	}
}

func TestExecutableAdaptersRunProvisionedTools(t *testing.T) {
	jdkHome, jenaHome, toolsJava := provisionedToolPaths(t)
	spdx := NewExecutableSPDXAdapter(
		filepath.Join(jdkHome, "bin", "java"),
		filepath.Join(jenaHome, "bin", "shacl"),
		toolsJava,
	)
	ctx := context.Background()

	identity, err := spdx.Identity(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if identity.Version == "" || identity.SHA256 == "" {
		t.Fatalf("incomplete identity: %#v", identity)
	}

	for _, fixture := range []string{"device.spdx.jsonld", "fleet.spdx.jsonld"} {
		document, err := os.ReadFile(filepath.Join("testdata", fixture)) //nolint:gosec // fixture is selected from this fixed literal list
		if err != nil {
			t.Fatal(err)
		}
		if err := ValidateSPDX(ctx, document, spdx); err != nil {
			t.Fatalf("%s: %v", fixture, err)
		}
		t.Logf("Apache Jena 6.1.0 accepted %s with sh:conforms true", fixture)
	}
	invalid, err := os.ReadFile(filepath.Join("testdata", "invalid.spdx.jsonld"))
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateSPDXStructure(invalid); err != nil {
		t.Fatalf("invalid fixture must reach the semantic gate: %v", err)
	}
	err = ValidateSPDX(ctx, invalid, spdx)
	if err == nil || !strings.Contains(err.Error(), "jena SHACL violation report") ||
		!strings.Contains(err.Error(), "sh:ValidationResult") ||
		!strings.Contains(err.Error(), "ns1:createdBy") ||
		!strings.Contains(err.Error(), "urn:uuid:99999999-9999-4999-8999-999999999999") ||
		strings.Contains(err.Error(), "jena SHACL execution failed") {
		t.Fatalf("invalid fixture error = %v, want reported SHACL violation", err)
	}
	t.Logf("Apache Jena 6.1.0 rejected the structurally valid applicable fixture: %v", err)
}

func TestSPDXFixturesAreCanonicalJSONObjects(t *testing.T) {
	for _, fixture := range []string{"device.spdx.jsonld", "fleet.spdx.jsonld", "invalid.spdx.jsonld"} {
		document, err := os.ReadFile(filepath.Join("testdata", fixture)) //nolint:gosec // fixture is selected from this fixed literal list
		if err != nil {
			t.Fatal(err)
		}
		var value any
		if err := json.Unmarshal(document, &value); err != nil {
			t.Fatal(err)
		}
		canonical, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(bytes.TrimSpace(document), canonical) {
			t.Fatalf("%s is not canonical JSON", fixture)
		}
	}
}

func provisionedToolPaths(t *testing.T) (string, string, string) {
	t.Helper()
	paths := []string{
		os.Getenv("BREWMDM_TEST_JAVA_HOME"),
		os.Getenv("BREWMDM_TEST_JENA_HOME"),
		os.Getenv("BREWMDM_TEST_SPDX_TOOLS_JAR"),
	}
	for _, path := range paths {
		if path == "" {
			t.Skip("locked validators are not provisioned")
		}
	}
	return paths[0], paths[1], paths[2]
}

type fakeAdapter struct {
	identity ToolIdentity
	err      error
}

func (a fakeAdapter) Identity(context.Context) (ToolIdentity, error)         { return a.identity, a.err }
func (a fakeAdapter) Validate(context.Context, []byte, []byte, []byte) error { return a.err }

// A validator identity is matched positionally against the head of its output,
// so any stream that can carry unrelated text must be excluded from it.
// tools-java logs to standard error, and on a network without egress its
// attempt to fetch the SPDX licence list prints several kilobytes of
// UnknownHostException stack trace there before succeeding on the cached list.
// Merging that stream put the trace in front of the version line and made the
// whole control plane refuse to start on the isolated staging network, while
// CI - which has egress - stayed green.
func TestCommandStdoutExcludesStandardErrorSoIdentityCannotBeCorrupted(t *testing.T) {
	// Written non-executable and run through the shell: the script is data,
	// not a program, so it needs no execute bit.
	script := filepath.Join(t.TempDir(), "noisy.sh")
	if err := os.WriteFile(script, []byte("echo 'ERROR unrelated log line' >&2\necho 'SPDX Tool Version: 2.0.4; rest'\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	stdout, err := commandStdout(context.Background(), "/bin/sh", []string{script}, nil, "")
	if err != nil {
		t.Fatalf("commandStdout: %v", err)
	}
	if !strings.HasPrefix(strings.TrimSpace(string(stdout)), "SPDX Tool Version: 2.0.4;") {
		t.Fatalf("stdout must carry the value alone, got %q", string(stdout))
	}

	combined, err := commandOutput(context.Background(), "/bin/sh", []string{script}, nil, "")
	if err != nil {
		t.Fatalf("commandOutput: %v", err)
	}
	if !strings.Contains(string(combined), "unrelated log line") {
		t.Fatal("commandOutput must still merge standard error; the two helpers differ deliberately")
	}
	if strings.HasPrefix(strings.TrimSpace(string(combined)), "SPDX Tool Version:") {
		t.Fatal("this test no longer reproduces the corruption it pins")
	}
}

func TestJenaVersionIdentityAcceptsOneExactStream(t *testing.T) {
	expected := "Apache Jena SHACL version " + jenaVersion + "\n"

	for name, streams := range map[string]struct {
		stdout []byte
		stderr []byte
	}{
		"stdout": {stdout: []byte(expected)},
		"stderr": {stderr: []byte(expected)},
	} {
		t.Run(name, func(t *testing.T) {
			if !jenaVersionIdentityMatches(streams.stdout, streams.stderr) {
				t.Fatalf("exact version on %s was rejected", name)
			}
		})
	}

	for name, streams := range map[string]struct {
		stdout []byte
		stderr []byte
	}{
		"both streams": {
			stdout: []byte(expected),
			stderr: []byte(expected),
		},
		"diagnostic contamination": {
			stderr: []byte("warning: diagnostic\n" + expected),
		},
		"wrong version": {
			stderr: []byte("Apache Jena SHACL version 6.0.0\n"),
		},
	} {
		t.Run(name, func(t *testing.T) {
			if jenaVersionIdentityMatches(streams.stdout, streams.stderr) {
				t.Fatalf("%s was accepted", name)
			}
		})
	}
}

func TestExecutableSPDXAdapterKeepsRIOTWarningsOutOfTheDataGraph(t *testing.T) {
	toolchain := t.TempDir()
	java := filepath.Join(toolchain, "java.sh")
	jenaExecutable := filepath.Join(toolchain, "jena", "bin", "shacl")
	if err := os.MkdirAll(filepath.Dir(jenaExecutable), 0o700); err != nil {
		t.Fatal(err)
	}
	// The stand-in follows the three Java invocations made by Validate.  Its
	// SHACL branch rejects a RIOT warning if it reaches the composed data graph.
	// Before the stdout/stderr split, RIOT's warning is merged into turtle and
	// this test fails at that later parser boundary.
	script := `#!/bin/sh
case "$*" in
  *"riotcmd.riot"*)
    echo 'RIOT WARNING: unrelated diagnostic' >&2
    echo '@prefix ex: <https://example.invalid/> . ex:document ex:valid true .'
    ;;
  *"shacl.shacl validate"*)
    data=''
    previous=''
    for argument in "$@"; do
      if [ "$previous" = '--data' ]; then data="$argument"; fi
      previous="$argument"
    done
    if grep -F 'RIOT WARNING: unrelated diagnostic' "$data" >/dev/null; then
      echo 'RIOT diagnostic contaminated data graph' >&2
      exit 1
    fi
    echo '@prefix sh: <http://www.w3.org/ns/shacl#> . [] a sh:ValidationReport ; sh:conforms true .'
    ;;
  *"Verify"*) echo 'This SPDX Document is valid.' ;;
  *) echo "unexpected invocation: $*" >&2; exit 1 ;;
esac
`
	if err := os.WriteFile(java, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(java, 0o700); err != nil { // #nosec G302 -- test-owned executable in a private temporary directory.
		t.Fatal(err)
	}
	document, err := os.ReadFile(filepath.Join("testdata", "device.spdx.jsonld"))
	if err != nil {
		t.Fatal(err)
	}
	contextBytes, err := vendored.ReadFile("vendor/spdx/3.0.1/spdx-context.jsonld")
	if err != nil {
		t.Fatal(err)
	}
	modelBytes, err := vendored.ReadFile("vendor/spdx/3.0.1/spdx-model.ttl")
	if err != nil {
		t.Fatal(err)
	}

	adapter := NewExecutableSPDXAdapter(java, jenaExecutable, filepath.Join(toolchain, "tools-java.jar"))
	if err := adapter.Validate(context.Background(), document, contextBytes, modelBytes); err != nil {
		t.Fatalf("Validate() = %v; RIOT stderr must not enter the data graph", err)
	}
}

func TestExecutableSPDXAdapterSurfacesRIOTStandardErrorOnFailure(t *testing.T) {
	toolchain := t.TempDir()
	java := filepath.Join(toolchain, "java.sh")
	jenaExecutable := filepath.Join(toolchain, "jena", "bin", "shacl")
	if err := os.MkdirAll(filepath.Dir(jenaExecutable), 0o700); err != nil {
		t.Fatal(err)
	}
	script := `#!/bin/sh
case "$*" in
  *"Verify"*) echo 'This SPDX Document is valid.' ;;
  *"riotcmd.riot"*) echo 'RIOT warning: invalid source location' >&2; exit 1 ;;
  *) echo "unexpected invocation: $*" >&2; exit 1 ;;
esac
`
	if err := os.WriteFile(java, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(java, 0o700); err != nil { // #nosec G302 -- test-owned executable in a private temporary directory.
		t.Fatal(err)
	}
	document, err := os.ReadFile(filepath.Join("testdata", "device.spdx.jsonld"))
	if err != nil {
		t.Fatal(err)
	}
	contextBytes, err := vendored.ReadFile("vendor/spdx/3.0.1/spdx-context.jsonld")
	if err != nil {
		t.Fatal(err)
	}
	modelBytes, err := vendored.ReadFile("vendor/spdx/3.0.1/spdx-model.ttl")
	if err != nil {
		t.Fatal(err)
	}

	adapter := NewExecutableSPDXAdapter(java, jenaExecutable, filepath.Join(toolchain, "tools-java.jar"))
	err = adapter.Validate(context.Background(), document, contextBytes, modelBytes)
	if err == nil || !strings.Contains(err.Error(), "RIOT warning: invalid source location") {
		t.Fatalf("Validate() error = %v, want retained RIOT stderr", err)
	}
}

// The locked validator contract forbids a network fallback at validation time.
// A validator whose result depends on reachability is not immutable, so the
// licence-list fetch is disabled outright rather than merely tolerated.
func TestSPDXInvocationsDisableTheLicenceListNetworkFetch(t *testing.T) {
	properties := offlineSPDXProperties()
	if len(properties) == 0 {
		t.Fatal("tools-java must be invoked with the offline licence-list property")
	}
	var found bool
	for _, property := range properties {
		if property == "-Dorg.spdx.useJARLicenseInfoOnly=true" {
			found = true
		}
	}
	if !found {
		t.Fatalf("offline licence-list property missing, got %v", properties)
	}
}
