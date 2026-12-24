package appinstall

import (
	"crypto/sha256"
	"errors"
	"math"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
)

func TestSequenceStepIsTheVendorsPackageIdentifier(t *testing.T) {
	t.Parallel()
	for identifier, want := range map[string]string{
		"sh.brew.homebrew": StepHomebrew,
		"app.brewmdm.agent.production.homebrew-preparation": StepPreparation,
		".homebrew-preparation":                             StepAgent,
		"sh.brew.homebrew.extra":                            StepAgent,
		"app.brewmdm.agent.production":                      StepAgent,
	} {
		if got := SequenceStep(identifier); got != want {
			t.Errorf("SequenceStep(%q) = %s, want %s", identifier, got, want)
		}
	}
}

// Homebrew waits for the preparation package and is refused without one; the
// agent waits only for a Homebrew that was asked for.
func TestGateOrdersEachStepAfterTheOneBeforeIt(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		step, prerequisite string
		proceed            bool
		reason             string
		err                error
	}{
		{StepHomebrew, SequenceNotRequested, false, "", ErrHomebrewNeedsPreparation},
		{StepHomebrew, SequenceHeld, false, SequenceWaitingForPreparation, nil},
		{StepHomebrew, SequenceSent, false, SequenceWaitingForPreparation, nil},
		{StepHomebrew, SequenceFailed, false, SequencePreparationFailed, nil},
		{StepHomebrew, SequenceInstalled, true, "", nil},
		{StepAgent, SequenceNotRequested, true, "", nil},
		{StepAgent, SequenceHeld, false, SequenceWaitingForHomebrew, nil},
		{StepAgent, SequenceSent, false, SequenceWaitingForHomebrew, nil},
		{StepAgent, SequenceFailed, false, SequenceHomebrewFailed, nil},
		{StepAgent, SequenceInstalled, true, "", nil},
		{StepPreparation, SequenceNotRequested, true, "", nil},
	} {
		proceed, reason, err := decideGate(test.step, test.prerequisite)
		if proceed != test.proceed || reason != test.reason || !errors.Is(err, test.err) {
			t.Errorf("%s after %s = %v, %q, %v; want %v, %q, %v", test.step, test.prerequisite, proceed, reason, err, test.proceed, test.reason, test.err)
		}
	}
}

func TestHomebrewDeliveryMatchesOnlyThePinnedOfficialRelease(t *testing.T) {
	t.Parallel()
	digest := sha256.Sum256([]byte("synthetic installer"))
	pin := runtimesettings.HomebrewPin{Version: "1.2.3", SHA256: digest, Size: 40}
	pinned := func() Input {
		return Input{BundleIdentifier: HomebrewPackageIdentifier, ExpectedVersion: "1.2.3", Package: Package{
			URL: "https://github.com/Homebrew/brew/releases/download/1.2.3/Homebrew.pkg", SHA256: digest, Size: 40, ChunkSize: 40, Chunks: [][32]byte{digest},
		}}
	}
	if !matchesHomebrewPin(pinned(), pin) {
		t.Fatal("the pinned official release did not match its own pin")
	}
	for name, change := range map[string]func(*Input){
		"operator URL":      func(in *Input) { in.Package.URL = "https://mirror.example.test/Homebrew.pkg" },
		"other release URL": func(in *Input) { in.Package.URL = HomebrewInstallerURL("1.2.4") },
		"other version":     func(in *Input) { in.ExpectedVersion = "1.2.4" },
		"other digest":      func(in *Input) { in.Package.SHA256[0] ^= 1 },
		"other size":        func(in *Input) { in.Package.Size, in.Package.ChunkSize = 41, 41 },
		"no chunk":          func(in *Input) { in.Package.ChunkSize, in.Package.Chunks = 0, nil },
		"partial chunks":    func(in *Input) { in.Package.ChunkSize, in.Package.Chunks = 20, [][32]byte{digest, digest} },
		"other chunk":       func(in *Input) { in.Package.Chunks = [][32]byte{sha256.Sum256(nil)} },
	} {
		input := pinned()
		change(&input)
		if matchesHomebrewPin(input, pin) {
			t.Errorf("%s matched the pin", name)
		}
	}
	if matchesHomebrewPin(pinned(), runtimesettings.HomebrewPin{}) {
		t.Fatal("an unset pin matched")
	}
}

func TestPinInputsRequireWholeFileChunkVerification(t *testing.T) {
	t.Parallel()
	enrolment := uuid.NewString()
	digest := sha256.Sum256([]byte("synthetic whole-file pin"))

	brew, ok := HomebrewPinInput(enrolment, runtimesettings.HomebrewPin{Version: "7.0.21", SHA256: digest, Size: 128})
	if !ok || brew.BundleIdentifier != HomebrewPackageIdentifier || brew.Package.URL != HomebrewInstallerURL("7.0.21") || brew.Package.ChunkSize != 128 || len(brew.Package.Chunks) != 1 || brew.Package.Chunks[0] != digest {
		t.Fatalf("HomebrewPinInput = %+v, %v", brew, ok)
	}
	if _, ok := HomebrewPinInput("not-a-uuid", runtimesettings.HomebrewPin{Version: "7.0.21", SHA256: digest, Size: 128}); ok {
		t.Fatal("HomebrewPinInput accepted a non-canonical enrolment ID")
	}
	if _, ok := HomebrewPinInput(enrolment, runtimesettings.HomebrewPin{Version: "7.0.21", SHA256: digest, Size: int64(math.MaxInt32) + 1}); ok {
		t.Fatal("HomebrewPinInput accepted a size beyond SQL integer chunk_size")
	}

	prep, ok := FreshMacPackageInput(enrolment, runtimesettings.FreshMacPackagePin{
		BundleIdentifier: "app.brewmdm.agent.production.homebrew-preparation",
		Version:          "1.2.3",
		SHA256:           digest,
		Size:             64,
		URL:              "https://packages.example.test/prep-1.2.3.pkg",
	})
	if !ok || SequenceStep(prep.BundleIdentifier) != StepPreparation || prep.Package.ChunkSize != 64 || len(prep.Package.Chunks) != 1 || prep.Package.Chunks[0] != digest {
		t.Fatalf("FreshMacPackageInput = %+v, %v", prep, ok)
	}
	if _, ok := FreshMacPackageInput(enrolment, runtimesettings.FreshMacPackagePin{
		BundleIdentifier: "app.brewmdm.agent.production",
		Version:          "1.2.3",
		SHA256:           [32]byte{},
		Size:             64,
		URL:              "https://packages.example.test/agent-1.2.3.pkg",
	}); ok {
		t.Fatal("FreshMacPackageInput accepted an all-zero digest")
	}
}
