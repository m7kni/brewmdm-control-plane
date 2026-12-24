package embedded

import (
	"bytes"
	"errors"
	"os"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/availabilityindex"
)

func TestEmbeddedRegistryIsACanonicalListOfUpstreamPackages(t *testing.T) {
	limits, err := availabilityindex.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	registry, err := Registry()
	if err != nil {
		t.Fatal(err)
	}
	// Two inputs, one for each feed. Upstream has carried several thousand of each for years, so a
	// smaller list is a broken refresh.
	manifest := registry.Manifest()
	kinds := map[availabilityindex.Kind]int{}
	for _, entry := range registry.Entries() {
		kinds[entry.Kind]++
	}
	if len(manifest.InputDigests) != 2 || kinds[availabilityindex.KindFormula] < 5000 || kinds[availabilityindex.KindCask] < 5000 {
		t.Fatalf("shipped registry has %d inputs and entries %v", len(manifest.InputDigests), kinds)
	}
	again, err := availabilityindex.Encode(availabilityindex.Source{
		BuiltAt: manifest.BuiltAt, SourceAsOf: manifest.SourceAsOf, GeneratorVersion: manifest.GeneratorVersion,
		InputDigests: manifest.InputDigests, Entries: registry.Entries(),
	}, limits)
	if err != nil {
		t.Fatal(err)
	}
	payload := Payload()
	if !bytes.Equal(again, payload) {
		t.Fatal("embedded registry differs from its recipe output; run just availability-index-refresh")
	}
	t.Run("unknown manifest field", func(t *testing.T) {
		// Change only the manifest. Leave the entry section and its digest intact.
		malformed := bytes.Replace(payload, []byte(`{`), []byte(`{"extra":1,`), 1)
		if parsed, err := availabilityindex.Parse(malformed, limits); parsed != nil || !errors.Is(err, availabilityindex.ErrInvalid) {
			t.Fatalf("parse with an unknown manifest field: got registry=%t, err=%v; want ErrInvalid and no registry", parsed != nil, err)
		}
	})
	sidecar, err := os.ReadFile("registry.v1.sha256")
	if err != nil {
		t.Fatal(err)
	}
	if string(sidecar) != registry.Digest()+"\n" {
		t.Fatalf("sidecar %q, payload digest %s", sidecar, registry.Digest())
	}
	answer, err := registry.Lookup(availabilityindex.KindFormula, "git", availabilityindex.CellMacOSArm64, manifest.BuiltAt)
	if err != nil || answer.Status != availabilityindex.StatusBottle || answer.Freshness.State != availabilityindex.StateCurrent {
		t.Fatalf("answer = %+v, %v", answer, err)
	}
}
