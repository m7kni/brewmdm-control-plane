// Package validation contains offline SBOM validation gates.
package validation

import (
	"bytes"
	"context"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/mail"
	"net/netip"
	"net/url"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"unicode"

	"github.com/dlclark/regexp2/v2"
	jsonschema "github.com/santhosh-tekuri/jsonschema/v6"
)

const (
	cycloneDXSchema = "http://cyclonedx.org/schema/bom-1.7.schema.json"
	spdxSchema      = "https://spdx.org/schema/3.0.1/spdx-json-schema.json"
	spdxContext     = "https://spdx.org/rdf/3.0.1/spdx-context.jsonld"
	spdxToolVersion = "2.0.4"
	spdxToolDigest  = "0402775f1cad1f81ac6456b39de4e8b1011003b585a2f61ea526b46ba3999ef0"
)

//go:embed vendor/**
var vendored embed.FS

// preparation holds the checks and compiled schemas that depend only on the
// vendored files. Each runs once, when it is first needed. The files are part of
// the binary, so a failure cannot heal: it is kept and refuses every document.
//
// A compiled Schema and its regexp2 matchers are safe to share. Schema.Validate
// keeps its state in a validator that it makes for each call, and a regexp2
// Regexp is read-only after Compile and takes its runner from a sync.Pool.
type preparation struct {
	assets          func() error
	cycloneDX, spdx func() (*jsonschema.Schema, error)
}

func prepare(files fs.ReadFileFS) *preparation {
	return &preparation{
		assets: sync.OnceValue(func() error { return verifyAssets(files) }),
		cycloneDX: sync.OnceValues(func() (*jsonschema.Schema, error) {
			return compileSchema(files, cycloneDXSchema, map[string]string{
				cycloneDXSchema: "vendor/cyclonedx/1.7/bom-1.7.schema.json",
				"http://cyclonedx.org/schema/cryptography-defs.schema.json": "vendor/cyclonedx/1.7/cryptography-defs.schema.json",
				"http://cyclonedx.org/schema/jsf-0.82.schema.json":          "vendor/cyclonedx/1.7/jsf-0.82.schema.json",
				"http://cyclonedx.org/schema/spdx.schema.json":              "vendor/cyclonedx/1.7/spdx.schema.json",
			}, cycloneDXFormats()...)
		}),
		spdx: sync.OnceValues(func() (*jsonschema.Schema, error) {
			return compileSchema(files, spdxSchema, map[string]string{spdxSchema: "vendor/spdx/3.0.1/spdx-json-schema.json"})
		}),
	}
}

var prepared = prepare(vendored)

// ErrSemanticValidatorUnavailable is returned when the separately provisioned
// SPDX semantic validator cannot be proved to be the locked tool. Callers must
// fail the export rather than treating structural validation as semantic success.
var ErrSemanticValidatorUnavailable = errors.New("locked SPDX semantic validator unavailable")

// ToolIdentity is immutable identity evidence supplied by an external adapter.
type ToolIdentity struct {
	Name, Version, SHA256 string
}

// SPDXSemanticAdapter runs the retained tools-java structural/object-model checks
// and the Jena SHACL semantic layer over only the supplied document and vendored
// inputs. Implementations must not resolve network data.
type SPDXSemanticAdapter interface {
	Identity(context.Context) (ToolIdentity, error)
	Validate(context.Context, []byte, []byte, []byte) error
}

// VerifyVendoredAssets checks every required offline input against SHA256SUMS.
// The inputs are embedded in the binary, so the check runs once.
func VerifyVendoredAssets() error { return prepared.assets() }

func verifyAssets(files fs.ReadFileFS) error {
	b, err := files.ReadFile("vendor/SHA256SUMS")
	if err != nil {
		return fmt.Errorf("read vendored checksum manifest: %w", err)
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	expected := map[string]bool{
		"cyclonedx/1.7/bom-1.7.schema.json": true, "cyclonedx/1.7/cryptography-defs.schema.json": true,
		"cyclonedx/1.7/jsf-0.82.schema.json": true, "cyclonedx/1.7/spdx.schema.json": true,
		"spdx/3.0.1/spdx-json-schema.json": true, "spdx/3.0.1/spdx-context.jsonld": true, "spdx/3.0.1/spdx-model.ttl": true,
	}
	seen := make(map[string]bool, len(expected))
	paths := make([]string, 0, len(lines))
	for _, line := range lines {
		fields := strings.Fields(line)
		if len(fields) != 2 || len(fields[0]) != 64 || !expected[fields[1]] {
			return fmt.Errorf("invalid vendored checksum entry %q", line)
		}
		if seen[fields[1]] {
			return fmt.Errorf("duplicate vendored checksum entry %q", fields[1])
		}
		paths = append(paths, fields[1])
		contents, err := files.ReadFile(path.Join("vendor", fields[1]))
		if err != nil {
			return fmt.Errorf("read vendored %s: %w", fields[1], err)
		}
		digest := sha256.Sum256(contents)
		if hex.EncodeToString(digest[:]) != fields[0] {
			return fmt.Errorf("vendored checksum mismatch for %s", fields[1])
		}
		seen[fields[1]] = true
	}
	if !sort.StringsAreSorted(paths) {
		return errors.New("vendored checksum manifest is not sorted by path")
	}
	if len(seen) != len(expected) {
		return errors.New("vendored checksum manifest is incomplete")
	}
	return nil
}

// ValidateCycloneDX checks a document against the vendored CycloneDX 1.7 schema, formats included,
// and BrewMDM's own rules. It works offline and never contacts the document's $schema URL.
func ValidateCycloneDX(document []byte) error {
	return prepared.validateCycloneDX(document)
}

func (p *preparation) validateCycloneDX(document []byte) error {
	if err := p.assets(); err != nil {
		return err
	}
	obj, err := strictJSONObject(document)
	if err != nil {
		return fmt.Errorf("CycloneDX JSON: %w", err)
	}
	if exactString(obj, "bomFormat") != "CycloneDX" || exactString(obj, "specVersion") != "1.7" || exactString(obj, "$schema") != cycloneDXSchema {
		return errors.New("not a CycloneDX 1.7 BOM")
	}
	if _, signed := obj["signature"]; signed {
		return errors.New("CycloneDX BOM signature is forbidden")
	}
	return validateSchema(document, p.cycloneDX)
}

// ValidateSPDXStructure performs the offline JSON and global-context checks. It is
// intentionally not semantic validation; use ValidateSPDX with the locked adapter.
func ValidateSPDXStructure(document []byte) error {
	return prepared.validateSPDX(document)
}

func (p *preparation) validateSPDX(document []byte) error {
	if err := p.assets(); err != nil {
		return err
	}
	obj, err := strictJSONObject(document)
	if err != nil {
		return fmt.Errorf("SPDX JSON-LD: %w", err)
	}
	if exactString(obj, "@context") != spdxContext {
		return errors.New("SPDX document must use exactly the 3.0.1 global context")
	}
	return validateSchema(document, p.spdx)
}

// cycloneDXFormats covers the two formats the CycloneDX 1.7 schema names that the schema library
// does not check as strictly as needed: it has no "idn-email" at all, and its "iri-reference"
// accepts characters that RFC 3987 excludes.
func cycloneDXFormats() []*jsonschema.Format {
	return []*jsonschema.Format{
		{Name: "idn-email", Validate: validateIDNEmail},
		{Name: "iri-reference", Validate: validateIRIReference},
	}
}

func validateIDNEmail(value any) error {
	text, ok := value.(string)
	if !ok {
		return nil
	}
	// The address alone: net/mail also reads a display name and angle brackets.
	address, err := mail.ParseAddress(text)
	if err != nil || address.Address != text {
		return errors.New("not an email address")
	}
	domain := text[strings.LastIndexByte(text, '@')+1:]
	if strings.HasPrefix(domain, "[") {
		return nil // an address literal
	}
	for _, label := range strings.Split(domain, ".") {
		if strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") || strings.Contains(label, "_") {
			return errors.New("not an email domain")
		}
	}
	return nil
}

func validateIRIReference(value any) error {
	text, ok := value.(string)
	if !ok {
		return nil
	}
	excluded := func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r) || strings.ContainsRune("<>\"{}|^`\\", r)
	}
	if strings.IndexFunc(text, excluded) >= 0 {
		return errors.New("character not allowed in an IRI")
	}
	if strings.Count(text, "#") > 1 {
		return errors.New("IRI with two fragments")
	}
	parsed, err := url.Parse(text)
	if err != nil {
		return err
	}
	// net/url does not check an IPv6 host.
	if host := parsed.Hostname(); strings.Contains(host, ":") {
		literal, _, _ := strings.Cut(host, "%")
		if address, err := netip.ParseAddr(literal); err != nil || !address.Is6() || !strings.HasPrefix(parsed.Host, "[") {
			return errors.New("invalid IPv6 host")
		}
	}
	switch parsed.Scheme {
	case "ftp", "http", "https", "ws", "wss":
		if host := parsed.Hostname(); host == "" || strings.Contains(host, "..") {
			return errors.New("URL without a usable host")
		}
	}
	if port := parsed.Port(); port != "" {
		if _, err := strconv.ParseUint(port, 10, 16); err != nil {
			return errors.New("URL port out of range")
		}
	}
	if _, rest, found := strings.Cut(text, "//"); found {
		authority := rest
		if end := strings.IndexAny(rest, "/?#"); end >= 0 {
			authority = rest[:end]
		}
		if strings.Count(authority, "@") > 1 {
			return errors.New("URL with two user separators")
		}
	}
	return nil
}

func compileSchema(files fs.ReadFileFS, root string, resources map[string]string, formats ...*jsonschema.Format) (*jsonschema.Schema, error) {
	compiler := jsonschema.NewCompiler()
	compiler.DefaultDraft(jsonschema.Draft7)
	compiler.UseRegexpEngine(compileECMAScriptRegexp)
	for _, format := range formats {
		compiler.RegisterFormat(format)
	}
	for location, embeddedPath := range resources {
		raw, err := files.ReadFile(embeddedPath)
		if err != nil {
			return nil, fmt.Errorf("read vendored schema %s: %w", embeddedPath, err)
		}
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.UseNumber()
		var value any
		if err := decoder.Decode(&value); err != nil {
			return nil, fmt.Errorf("decode vendored schema %s: %w", embeddedPath, err)
		}
		if err := compiler.AddResource(location, value); err != nil {
			return nil, fmt.Errorf("register vendored schema %s: %w", embeddedPath, err)
		}
	}
	schema, err := compiler.Compile(root)
	if err != nil {
		return nil, fmt.Errorf("compile vendored schema: %w", err)
	}
	return schema, nil
}

func validateSchema(document []byte, compiled func() (*jsonschema.Schema, error)) error {
	schema, err := compiled()
	if err != nil {
		return err
	}
	decoder := json.NewDecoder(bytes.NewReader(document))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return err
	}
	if err := schema.Validate(value); err != nil {
		return fmt.Errorf("published schema validation: %w", err)
	}
	return nil
}

type ecmaRegexp regexp2.Regexp

func (expression *ecmaRegexp) MatchString(value string) bool {
	matched, err := (*regexp2.Regexp)(expression).MatchString(value)
	return err == nil && matched
}

func (expression *ecmaRegexp) String() string { return (*regexp2.Regexp)(expression).String() }

func compileECMAScriptRegexp(value string) (jsonschema.Regexp, error) {
	compiled, err := regexp2.Compile(value, regexp2.ECMAScript)
	return (*ecmaRegexp)(compiled), err
}

// ValidateSPDX runs structural validation and the required semantic conformance
// adapter. A missing or mismatched adapter is always a closed failure.
func ValidateSPDX(ctx context.Context, document []byte, adapter SPDXSemanticAdapter) error {
	if err := ValidateSPDXStructure(document); err != nil {
		return err
	}
	if adapter == nil {
		return ErrSemanticValidatorUnavailable
	}
	id, err := adapter.Identity(ctx)
	if err != nil {
		return fmt.Errorf("%w: identity: %w", ErrSemanticValidatorUnavailable, err)
	}
	if id.Name != "Apache Jena SHACL and SPDX Java Library" || id.Version != jenaVersion+"+"+spdxToolVersion || strings.ToLower(strings.TrimPrefix(id.SHA256, "sha256:")) != spdxToolDigest {
		return fmt.Errorf("%w: expected Apache Jena %s and SPDX Java Library %s with locked distribution digests", ErrSemanticValidatorUnavailable, jenaVersion, spdxToolVersion)
	}
	contextBytes, _ := vendored.ReadFile("vendor/spdx/3.0.1/spdx-context.jsonld")
	modelBytes, _ := vendored.ReadFile("vendor/spdx/3.0.1/spdx-model.ttl")
	if err := adapter.Validate(ctx, document, contextBytes, modelBytes); err != nil {
		return fmt.Errorf("SPDX semantic validation: %w", err)
	}
	return nil
}

func exactString(obj map[string]json.RawMessage, member string) string {
	var v string
	if json.Unmarshal(obj[member], &v) != nil {
		return ""
	}
	return v
}

func strictJSONObject(b []byte) (map[string]json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	if err := rejectDuplicateMembers(dec); err != nil {
		return nil, err
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		if err == nil {
			return nil, errors.New("trailing JSON value")
		}
		return nil, fmt.Errorf("trailing JSON: %w", err)
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(b, &obj); err != nil {
		return nil, err
	}
	if obj == nil {
		return nil, errors.New("top-level JSON value is not an object")
	}
	return obj, nil
}

func rejectDuplicateMembers(dec *json.Decoder) error {
	token, err := dec.Token()
	if err != nil {
		return err
	}
	switch v := token.(type) {
	case json.Delim:
		switch v {
		case '{':
			seen := map[string]bool{}
			for dec.More() {
				key, err := dec.Token()
				if err != nil {
					return err
				}
				name, ok := key.(string)
				if !ok || seen[name] {
					return fmt.Errorf("duplicate or invalid object member %q", name)
				}
				seen[name] = true
				if err := rejectDuplicateMembers(dec); err != nil {
					return err
				}
			}
			_, err = dec.Token()
			return err
		case '[':
			for dec.More() {
				if err := rejectDuplicateMembers(dec); err != nil {
					return err
				}
			}
			_, err = dec.Token()
			return err
		}
	}
	return nil
}
