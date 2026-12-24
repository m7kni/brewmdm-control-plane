package validation

import (
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
)

// Compiling a published schema takes well over 100,000 allocations, and
// checking one of these small documents takes far fewer than this.
const maximumRepeatAllocations = 60_000

// An export must not pay again for schemas and checksums that cannot change
// while the process runs.
func TestRepeatedValidationDoesNotRepeatTheSetup(t *testing.T) {
	fleet, err := os.ReadFile(filepath.Join("testdata", "fleet.spdx.jsonld"))
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name     string
		validate func([]byte) error
		document []byte
	}{
		{"CycloneDX", ValidateCycloneDX, []byte(`{"bomFormat":"CycloneDX","specVersion":"1.7","$schema":"http://cyclonedx.org/schema/bom-1.7.schema.json"}`)},
		{"SPDX", ValidateSPDXStructure, fleet},
	} {
		t.Run(test.name, func(t *testing.T) {
			var failed error
			// AllocsPerRun calls the function once before it starts to count.
			allocations := testing.AllocsPerRun(3, func() {
				if err := test.validate(test.document); err != nil {
					failed = err
				}
			})
			if failed != nil {
				t.Fatal(failed)
			}
			t.Logf("%.0f allocations for each repeat", allocations)
			if allocations > maximumRepeatAllocations {
				t.Fatalf("a repeated validation made %.0f allocations, want at most %d: the setup ran again", allocations, maximumRepeatAllocations)
			}
		})
	}
}

// countingFiles counts the reads of each vendored file.
type countingFiles struct {
	fs.ReadFileFS
	mu    sync.Mutex
	reads map[string]int
}

func (f *countingFiles) ReadFile(name string) ([]byte, error) {
	f.mu.Lock()
	f.reads[name]++
	f.mu.Unlock()
	return f.ReadFileFS.ReadFile(name)
}

// Exports run at the same time. Released together on a fresh setup, they must
// share one checksum pass and one compile of each schema, and each must still
// get the verdict for its own document.
func TestConcurrentValidationsShareOneSetup(t *testing.T) {
	files := &countingFiles{ReadFileFS: vendored, reads: map[string]int{}}
	p := prepare(files)
	const cycloneDX = `{"bomFormat":"CycloneDX","specVersion":"1.7","$schema":"http://cyclonedx.org/schema/bom-1.7.schema.json","serialNumber":"SERIAL"}`
	const spdx = `{"@context":"https://spdx.org/rdf/3.0.1/spdx-context.jsonld","@graph":[{"@id":"_:creationInfo","type":"CreationInfo","specVersion":"3.0.1","createdBy":["urn:uuid:11111111-1111-4111-8111-111111111111"],"created":"CREATED"}]}`
	// The refused documents break only a pattern, so the shared matchers decide.
	cases := []struct {
		name     string
		validate func([]byte) error
		document string
		refused  bool
	}{
		{"CycloneDX", p.validateCycloneDX, strings.Replace(cycloneDX, "SERIAL", "urn:uuid:11111111-1111-4111-8111-111111111111", 1), false},
		{"CycloneDX with a bad serial number", p.validateCycloneDX, cycloneDX, true},
		{"SPDX", p.validateSPDX, strings.Replace(spdx, "CREATED", "2026-08-12T22:01:03Z", 1), false},
		{"SPDX with a bad date", p.validateSPDX, spdx, true},
	}
	start := make(chan struct{})
	var group sync.WaitGroup
	for range 8 {
		for _, test := range cases {
			group.Go(func() {
				<-start
				for range 3 {
					err := test.validate([]byte(test.document))
					if test.refused && (err == nil || !strings.HasPrefix(err.Error(), "published schema validation: ")) {
						t.Errorf("%s: error = %v, want a schema refusal", test.name, err)
					}
					if !test.refused && err != nil {
						t.Errorf("%s: %v", test.name, err)
					}
				}
			})
		}
	}
	close(start)
	group.Wait()

	// One read for the checksum, and one more for each file that is a schema.
	want := map[string]int{
		"vendor/SHA256SUMS":                                  1,
		"vendor/cyclonedx/1.7/bom-1.7.schema.json":           2,
		"vendor/cyclonedx/1.7/cryptography-defs.schema.json": 2,
		"vendor/cyclonedx/1.7/jsf-0.82.schema.json":          2,
		"vendor/cyclonedx/1.7/spdx.schema.json":              2,
		"vendor/spdx/3.0.1/spdx-json-schema.json":            2,
		"vendor/spdx/3.0.1/spdx-context.jsonld":              1,
		"vendor/spdx/3.0.1/spdx-model.ttl":                   1,
	}
	if !maps.Equal(files.reads, want) {
		t.Fatalf("reads = %v, want %v", files.reads, want)
	}
}

// A setup that failed must refuse every later document too, not only the first.
func TestFailedSetupRefusesEveryDocument(t *testing.T) {
	document := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.7","$schema":"http://cyclonedx.org/schema/bom-1.7.schema.json"}`)
	altered := func(t *testing.T, name string, content []byte) *preparation {
		t.Helper()
		files := fstest.MapFS{}
		if err := fs.WalkDir(vendored, "vendor", func(path string, entry fs.DirEntry, err error) error {
			if err != nil || entry.IsDir() {
				return err
			}
			data, err := vendored.ReadFile(path)
			files[path] = &fstest.MapFile{Data: data}
			return err
		}); err != nil {
			t.Fatal(err)
		}
		files[name] = &fstest.MapFile{Data: content}
		return prepare(files)
	}
	const schema = "vendor/cyclonedx/1.7/bom-1.7.schema.json"
	t.Run("checksum", func(t *testing.T) {
		p := altered(t, schema, []byte(`{}`))
		for attempt := range 3 {
			if err := p.validateCycloneDX(document); err == nil || !strings.Contains(err.Error(), "vendored checksum mismatch") {
				t.Fatalf("attempt %d: error = %v, want the checksum refusal", attempt+1, err)
			}
		}
	})
	t.Run("compile", func(t *testing.T) {
		p := altered(t, schema, []byte(`{"type":1}`))
		// Let the checksum pass, so that the compile is what fails.
		p.assets = func() error { return nil }
		for attempt := range 3 {
			if err := p.validateCycloneDX(document); err == nil || !strings.Contains(err.Error(), "vendored schema") {
				t.Fatalf("attempt %d: error = %v, want the compile refusal", attempt+1, err)
			}
		}
	})
}

func BenchmarkStructuralValidation(b *testing.B) {
	fleet, err := os.ReadFile(filepath.Join("testdata", "fleet.spdx.jsonld"))
	if err != nil {
		b.Fatal(err)
	}
	for _, test := range []struct {
		name     string
		validate func([]byte) error
		document []byte
	}{
		{"CycloneDX", ValidateCycloneDX, []byte(`{"bomFormat":"CycloneDX","specVersion":"1.7","$schema":"http://cyclonedx.org/schema/bom-1.7.schema.json"}`)},
		{"SPDX", ValidateSPDXStructure, fleet},
	} {
		b.Run(test.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if err := test.validate(test.document); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
