package declarative

import (
	"encoding/json"
	"math/rand/v2"
	"testing"
)

func TestBuildManifestIsDeterministicAcrossShuffledInputs(t *testing.T) {
	t.Parallel()
	snapshot := Snapshot{
		Activations:    []Item{{Identifier: "activation-b", ServerToken: "2"}, {Identifier: "activation-a", ServerToken: "1"}},
		Configurations: []Item{{Identifier: "configuration-b", ServerToken: "4"}, {Identifier: "configuration-a", ServerToken: "3"}},
		Assets:         []Item{{Identifier: "asset-b", ServerToken: "6"}, {Identifier: "asset-a", ServerToken: "5"}},
		Management:     []Item{{Identifier: "management-b", ServerToken: "8"}, {Identifier: "management-a", ServerToken: "7"}},
	}
	want, err := json.Marshal(BuildManifest(snapshot))
	if err != nil {
		t.Fatalf("marshal baseline manifest: %v", err)
	}

	rng := rand.New(rand.NewPCG(1, 2)) // #nosec G404 -- deterministic shuffling is required by this test.
	for iteration := range 100 {
		shuffled := Snapshot{
			Activations:    append([]Item(nil), snapshot.Activations...),
			Configurations: append([]Item(nil), snapshot.Configurations...),
			Assets:         append([]Item(nil), snapshot.Assets...),
			Management:     append([]Item(nil), snapshot.Management...),
		}
		rng.Shuffle(len(shuffled.Activations), func(left, right int) {
			shuffled.Activations[left], shuffled.Activations[right] = shuffled.Activations[right], shuffled.Activations[left]
		})
		rng.Shuffle(len(shuffled.Configurations), func(left, right int) {
			shuffled.Configurations[left], shuffled.Configurations[right] = shuffled.Configurations[right], shuffled.Configurations[left]
		})
		rng.Shuffle(len(shuffled.Assets), func(left, right int) {
			shuffled.Assets[left], shuffled.Assets[right] = shuffled.Assets[right], shuffled.Assets[left]
		})
		rng.Shuffle(len(shuffled.Management), func(left, right int) {
			shuffled.Management[left], shuffled.Management[right] = shuffled.Management[right], shuffled.Management[left]
		})

		got, err := json.Marshal(BuildManifest(shuffled))
		if err != nil {
			t.Fatalf("marshal manifest at iteration %d: %v", iteration, err)
		}
		if string(got) != string(want) {
			t.Fatalf("manifest at iteration %d = %s, want %s", iteration, got, want)
		}
	}
}

func TestBuildManifestEmitsNonNilEmptyArrays(t *testing.T) {
	t.Parallel()
	manifest := BuildManifest(Snapshot{})
	for name, items := range map[string][]Item{
		"activations":    manifest.Declarations.Activations,
		"configurations": manifest.Declarations.Configurations,
		"assets":         manifest.Declarations.Assets,
		"management":     manifest.Declarations.Management,
	} {
		if items == nil {
			t.Errorf("%s = nil, want non-nil empty slice", name)
		}
	}
}
