package validation

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
)

const (
	jenaVersion               = "6.1.0"
	jenaSHACLExecutableDigest = "be5b114463caeb51d9835722255f904f98cc739bb28a346107deb96814074546"
	jenaSHACLJARDigest        = "d03e61141624b45ea601c4bf10dc65f9b17c9637cbf534425e88edecb74c2f9b"
	jenaRiotExecutableDigest  = "f017b02e84ae0c0fb2781bf066905cad6d8226e31ebbbfbe04467640eef1b6a0"
	spdxToolJARDigest         = "415e0d656dd47ea4091ac8bbb9f4357b458221db167eac46be3eb028979711b0"
	temurinLinuxARM64Digest   = "2287dbbde677356c8a199b57f530960b04a3470d94dc9093a551fea78de049ed"
	temurinLinuxAMD64Digest   = "90d0a6d25da103678013f193db078b90ed8aeb27b66ebe78e0149616c9c1b811"
	temurinOSXARM64Digest     = "0045ae168ee132bbf469a26fb17dac6d1dee431c9b7826474f3b6ee574a997c9"
	spdxNodeShapeCount        = 52
)

var (
	jenaConformsTrue  = regexp.MustCompile(`(?m)\b(?:sh:|<http://www\.w3\.org/ns/shacl#)conforms>?\s+true\b`)
	jenaConformsFalse = regexp.MustCompile(`(?m)\b(?:sh:|<http://www\.w3\.org/ns/shacl#)conforms>?\s+false\b`)
	jenaMultipleTrue  = regexp.MustCompile(`(?m)\b(?:sh:|<http://www\.w3\.org/ns/shacl#)conforms>?\s+true\s*,`)
	jenaReport        = regexp.MustCompile(`(?m)\b(?:sh:|<http://www\.w3\.org/ns/shacl#)ValidationReport>?\b`)
	jenaResult        = regexp.MustCompile(`(?m)\b(?:sh:|<http://www\.w3\.org/ns/shacl#)ValidationResult>?\b`)
	spdxNodeShape     = regexp.MustCompile(`(?m)^(<[^>]+>|(?:ns[1-6]|spdx):[A-Za-z][A-Za-z0-9_]*) a owl:Class,\n\s+sh:NodeShape ;`)
)

// ExecutableSPDXAdapter performs all three frozen SPDX checks: tools-java's
// JSON Schema and object-model verification, then Jena's SHACL validation.
// All executable paths are explicit; the adapter never searches PATH.
type ExecutableSPDXAdapter struct {
	javaExecutable string
	jenaExecutable string
	toolsJavaJAR   string
}

// NewExecutableSPDXAdapter constructs the production SPDX adapter from
// separately provisioned, content-addressed executables.
func NewExecutableSPDXAdapter(javaExecutable, jenaExecutable, toolsJavaJAR string) *ExecutableSPDXAdapter {
	return &ExecutableSPDXAdapter{javaExecutable: javaExecutable, jenaExecutable: jenaExecutable, toolsJavaJAR: toolsJavaJAR}
}

func (adapter *ExecutableSPDXAdapter) Identity(ctx context.Context) (ToolIdentity, error) {
	if err := runnableFile(adapter.javaExecutable); err != nil {
		return ToolIdentity{}, unavailable("Java", err)
	}
	if digest, err := sha256File(adapter.javaExecutable); err != nil || !temurinJavaDigest(digest) {
		return ToolIdentity{}, unavailable("Java executable digest", err)
	}
	if err := runnableFile(adapter.jenaExecutable); err != nil {
		return ToolIdentity{}, unavailable("Jena SHACL", err)
	}
	if err := regularFile(adapter.toolsJavaJAR); err != nil {
		return ToolIdentity{}, unavailable("SPDX tools-java", err)
	}

	jenaHome := filepath.Dir(filepath.Dir(adapter.jenaExecutable))
	jenaJAR := filepath.Join(jenaHome, "lib", "jena-shacl-"+jenaVersion+".jar")
	jenaRiot := filepath.Join(jenaHome, "bin", "riot")
	if digest, err := sha256File(adapter.jenaExecutable); err != nil || digest != jenaSHACLExecutableDigest {
		return ToolIdentity{}, unavailable("Jena SHACL executable digest", err)
	}
	if digest, err := sha256File(jenaJAR); err != nil || digest != jenaSHACLJARDigest {
		return ToolIdentity{}, unavailable("Jena SHACL JAR digest", err)
	}
	if digest, err := sha256File(jenaRiot); err != nil || digest != jenaRiotExecutableDigest {
		return ToolIdentity{}, unavailable("Jena RIOT executable digest", err)
	}
	// Apache Jena writes this exact identity to stderr in the locked release.
	// Accept the exact value from either stream, but only when the other stream
	// is empty, so diagnostics can never be mistaken for identity evidence.
	jenaStdout, jenaStderr, err := commandStdoutWithStderr(ctx, adapter.javaExecutable, []string{"-cp", filepath.Join(jenaHome, "lib", "*"), "shacl.shacl", "--version"}, nil, "")
	if err != nil || !jenaVersionIdentityMatches(jenaStdout, jenaStderr) {
		return ToolIdentity{}, unavailable("Jena SHACL identity", err)
	}
	// Standard output only.  tools-java writes its version line to stdout but
	// logs to stderr, and a combined stream would put log text in front of the
	// value being prefix-matched.
	spdxOutput, err := commandStdout(ctx, adapter.javaExecutable, append(offlineSPDXProperties(), "-jar", adapter.toolsJavaJAR, "Version"), nil, "")
	if err != nil || !strings.HasPrefix(strings.TrimSpace(string(spdxOutput)), "SPDX Tool Version: "+spdxToolVersion+";") {
		return ToolIdentity{}, unavailable("SPDX tools-java identity", err)
	}
	digest, err := sha256File(adapter.toolsJavaJAR)
	if err != nil || digest != spdxToolJARDigest {
		return ToolIdentity{}, unavailable("SPDX tools-java digest", err)
	}
	return ToolIdentity{Name: "Apache Jena SHACL and SPDX Java Library", Version: jenaVersion + "+" + spdxToolVersion, SHA256: spdxToolDigest}, nil
}

func (adapter *ExecutableSPDXAdapter) Validate(ctx context.Context, document, contextBytes, modelBytes []byte) error {
	directory, err := os.MkdirTemp("", "brewmdm-spdx-validation-")
	if err != nil {
		return fmt.Errorf("create SPDX validation directory: %w", err)
	}
	defer func() { _ = os.RemoveAll(directory) }()
	offlineDocument, err := embedJSONLDContext(document, contextBytes)
	if err != nil {
		return fmt.Errorf("prepare offline SPDX JSON-LD: %w", err)
	}
	effectiveShapes, err := activateSPDXNodeShapes(modelBytes)
	if err != nil {
		return fmt.Errorf("activate SPDX SHACL targets: %w", err)
	}
	for name, contents := range map[string][]byte{
		"document.jsonld":         document,
		"offline-document.jsonld": offlineDocument,
		"spdx-context.jsonld":     contextBytes,
		"spdx-model.ttl":          effectiveShapes,
	} {
		if err := os.WriteFile(filepath.Join(directory, name), contents, 0o600); err != nil {
			return fmt.Errorf("write offline SPDX input %s: %w", name, err)
		}
	}

	// tools-java's success sentinel is parsed, so stderr cannot share its stream.
	toolsOutput, toolsStderr, err := commandStdoutWithStderr(ctx, adapter.javaExecutable, append(offlineSPDXProperties(), "-jar", adapter.toolsJavaJAR, "Verify", filepath.Join(directory, "document.jsonld"), "JSONLD"), nil, "")
	if err != nil {
		return fmt.Errorf("SPDX JSON Schema/object-model validation failed: %w: %s", err, strings.TrimSpace(string(toolsStderr)))
	}
	if !toolsJavaVerified(toolsOutput) {
		return fmt.Errorf("SPDX JSON Schema/object-model validation did not report success: %s", strings.TrimSpace(string(toolsOutput)))
	}

	jenaHome := filepath.Dir(filepath.Dir(adapter.jenaExecutable))
	// RIOT's turtle is parsed into the graph, while stderr is a diagnostic stream.
	// Keep them separate so a warning cannot become RDF; preserve the diagnostic
	// for a failed RIOT invocation.
	dataTurtle, riotStderr, err := commandStdoutWithStderr(ctx, adapter.javaExecutable, []string{"-cp", filepath.Join(jenaHome, "lib", "*"), "riotcmd.riot", "--output", "turtle", filepath.Join(directory, "offline-document.jsonld")}, nil, directory)
	if err != nil {
		return fmt.Errorf("jena RIOT did not load the SPDX data graph: %w: %s", err, strings.TrimSpace(string(riotStderr)))
	}
	if len(bytes.TrimSpace(dataTurtle)) == 0 {
		return errors.New("jena RIOT did not load any SPDX data graph triples")
	}
	dataWithOntology := append(append(append([]byte(nil), modelBytes...), '\n'), dataTurtle...)
	if err := os.WriteFile(filepath.Join(directory, "data-with-ontology.ttl"), dataWithOntology, 0o600); err != nil {
		return fmt.Errorf("write SPDX semantic data graph: %w", err)
	}
	// The SHACL report is searched for an exact validation shape, so it too is a
	// parsed value and excludes diagnostics.
	report, reportStderr, err := commandStdoutWithStderr(ctx, adapter.javaExecutable, []string{"-cp", filepath.Join(jenaHome, "lib", "*"), "shacl.shacl", "validate", "--shapes", filepath.Join(directory, "spdx-model.ttl"), "--data", filepath.Join(directory, "data-with-ontology.ttl")}, nil, directory)
	if err != nil {
		return fmt.Errorf("jena SHACL execution failed: %w: %s", err, strings.TrimSpace(string(reportStderr)))
	}
	return verifyJenaReport(report)
}

func verifyJenaReport(report []byte) error {
	if len(jenaReport.FindAll(report, -1)) == 1 && len(jenaConformsTrue.FindAll(report, -1)) == 1 && !jenaConformsFalse.Match(report) && !jenaMultipleTrue.Match(report) {
		return nil
	}
	text := strings.TrimSpace(string(report))
	if jenaConformsFalse.Match(report) && jenaResult.Match(report) {
		return fmt.Errorf("jena SHACL violation report (sh:conforms false, sh:ValidationResult): %s", text)
	}
	return fmt.Errorf("jena SHACL did not emit one explicit conformant report: %s", text)
}

func toolsJavaVerified(output []byte) bool {
	trimmed := strings.TrimSpace(string(output))
	return trimmed == "This SPDX Document is valid."
}

func jenaVersionIdentityMatches(stdout, stderr []byte) bool {
	expected := "Apache Jena SHACL version " + jenaVersion
	stdoutValue := strings.TrimSpace(string(stdout))
	stderrValue := strings.TrimSpace(string(stderr))
	return (stdoutValue == expected && stderrValue == "") ||
		(stderrValue == expected && stdoutValue == "")
}

func embedJSONLDContext(document, contextBytes []byte) ([]byte, error) {
	var value map[string]any
	if err := json.Unmarshal(document, &value); err != nil {
		return nil, err
	}
	var wrapper map[string]any
	if err := json.Unmarshal(contextBytes, &wrapper); err != nil {
		return nil, err
	}
	contextValue, ok := wrapper["@context"]
	if !ok {
		return nil, errors.New("vendored SPDX context has no @context")
	}
	value["@context"] = contextValue
	return json.Marshal(value)
}

func activateSPDXNodeShapes(model []byte) ([]byte, error) {
	matches := spdxNodeShape.FindAllSubmatch(model, -1)
	if len(matches) != spdxNodeShapeCount {
		return nil, fmt.Errorf("found %d class node shapes, want %d", len(matches), spdxNodeShapeCount)
	}
	result := append(append([]byte(nil), model...), '\n')
	for _, match := range matches {
		shape := match[1]
		result = append(result, shape...)
		result = append(result, " sh:targetClass "...)
		result = append(result, shape...)
		result = append(result, " .\n"...)
	}
	return result, nil
}

// offlineSPDXProperties keeps tools-java entirely offline.  Left to itself it
// fetches the current SPDX licence list from https://spdx.org on every
// invocation, and on a network without egress that attempt throws
// UnknownHostException, prints several kilobytes of stack trace to stderr, and
// only then falls back to the licence list cached inside the JAR.  The locked
// validator contract forbids a network fallback at validation time, and a
// validator whose result depends on reachability is not immutable, so the
// fetch is disabled rather than merely tolerated.  This is the property
// tools-java itself names in that warning.
func offlineSPDXProperties() []string {
	return []string{"-Dorg.spdx.useJARLicenseInfoOnly=true"}
}

// commandStdout captures standard output alone, for values that are parsed
// positionally.  commandOutput merges stderr, which is correct when the whole
// stream is searched but wrong when a prefix is matched.
func commandStdout(ctx context.Context, executable string, arguments []string, environment []string, directory string) ([]byte, error) {
	stdout, _, err := commandStdoutWithStderr(ctx, executable, arguments, environment, directory)
	return stdout, err
}

// commandStdoutWithStderr keeps a parsed stdout value separate from diagnostics.
// Callers include stderr only in a failure, never in the parsed value.
func commandStdoutWithStderr(ctx context.Context, executable string, arguments []string, environment []string, directory string) ([]byte, []byte, error) {
	if ctx == nil {
		return nil, nil, errors.New("nil validation context")
	}
	command := exec.CommandContext(ctx, executable, arguments...) //nolint:gosec // executable is an explicit path verified against its locked digest before validation
	if environment != nil {
		command.Env = environment
	}
	if directory != "" {
		command.Dir = directory
	}
	var stdout, stderr bytes.Buffer
	command.Stdout = &stdout
	command.Stderr = &stderr
	err := command.Run()
	return stdout.Bytes(), stderr.Bytes(), err
}

func commandOutput(ctx context.Context, executable string, arguments []string, environment []string, directory string) ([]byte, error) {
	if ctx == nil {
		return nil, errors.New("nil validation context")
	}
	command := exec.CommandContext(ctx, executable, arguments...) //nolint:gosec // executable is an explicit path verified against its locked digest before validation
	if environment != nil {
		command.Env = environment
	}
	if directory != "" {
		command.Dir = directory
	}
	return command.CombinedOutput()
}

func regularFile(name string) error {
	if name == "" {
		return errors.New("empty path")
	}
	info, err := os.Stat(name)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return errors.New("not a regular file")
	}
	return nil
}

func runnableFile(name string) error {
	if err := regularFile(name); err != nil {
		return err
	}
	info, _ := os.Stat(name)
	if info.Mode()&0o111 == 0 {
		return errors.New("not executable")
	}
	return nil
}

func sha256File(name string) (string, error) {
	contents, err := os.ReadFile(name) //nolint:gosec // the explicit configured artifact path is the value whose locked digest is being verified
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(contents)
	return hex.EncodeToString(digest[:]), nil
}

func temurinJavaDigest(digest string) bool {
	return digest == temurinLinuxARM64Digest || digest == temurinLinuxAMD64Digest || digest == temurinOSXARM64Digest
}

func unavailable(tool string, err error) error {
	if err == nil {
		err = errors.New("identity mismatch")
	}
	return fmt.Errorf("%w: %s: %w", ErrSemanticValidatorUnavailable, tool, err)
}
