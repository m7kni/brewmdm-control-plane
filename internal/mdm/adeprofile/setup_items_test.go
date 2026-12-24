package adeprofile

import (
	"errors"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adesync"
)

func keys(items []SetupItem) []string {
	out := make([]string, 0, len(items))
	for _, item := range items {
		out = append(out, item.Key)
	}
	return out
}

// The console can word only the panes listed here, so the list must hold every
// pane the definition service knows, each once and with words of its own. The
// service keeps its lists private: they are read from its source.
func TestEveryServicePaneIsWorded(t *testing.T) {
	source, err := os.ReadFile("../adesync/service.go")
	if err != nil {
		t.Fatal(err)
	}
	var want []string
	for _, list := range []string{"sharedSkip", "macSkip", "iosSkip"} {
		match := regexp.MustCompile("var " + list + ` = strings\.Fields\("([^"]+)"\)`).FindSubmatch(source)
		if match == nil {
			t.Fatalf("the definition service no longer declares %s this way; read its panes another way", list)
		}
		want = append(want, strings.Fields(string(match[1]))...)
	}
	got := keys(setupItems)
	slices.Sort(want)
	// Platform lists may share a key, but it must be worded only once.
	want = slices.Compact(want)
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Fatalf("worded panes = %v, want %v", got, want)
	}
	for _, item := range setupItems {
		if item.Label == "" || item.Description == "" {
			t.Errorf("%s has no words", item.Key)
		}
	}
}

func TestOfferedPanesFollowPlatformAndRelease(t *testing.T) {
	validator, err := newValidator("https://devices.example.test")
	if err != nil {
		t.Fatal(err)
	}
	panes := func(platform string, major, minor int) []string {
		t.Helper()
		items, err := offered(t.Context(), validator, adesync.Target{Platform: platform, Major: major, Minor: minor})
		if err != nil {
			t.Fatal(err)
		}
		return keys(items)
	}
	for _, tc := range []struct {
		name          string
		panes         []string
		with, without []string
	}{
		{"macOS 27", panes("macos", 27, 0), []string{"FileVault", "Keyboard", "LiquidGlass", "Siri", "TapToSetup"}, []string{"SIMSetup"}},
		{"macOS 26.1", panes("macos", 26, 1), []string{"UpdateCompleted"}, []string{"LiquidGlass"}},
		{"macOS 26.0", panes("macos", 26, 0), []string{"SoftwareUpdate"}, []string{"UpdateCompleted", "LiquidGlass"}},
		{"macOS 15.4", panes("macos", 15, 4), []string{"TapToSetup"}, nil},
		{"macOS 15.3", panes("macos", 15, 3), []string{"FileVault"}, []string{"SoftwareUpdate", "TapToSetup"}},
		{"macOS 15.0", panes("macos", 15, 0), []string{"Keyboard"}, nil},
		{"macOS 14.9", panes("macos", 14, 9), nil, []string{"Keyboard"}},
		{"iOS 26", panes("ios", 26, 0), []string{"SIMSetup", "Multitasking"}, []string{"FileVault", "DeviceFeaturesTour", "TapToSetup"}},
		{"iPadOS 18.3", panes("ipados", 18, 3), []string{"Keyboard"}, []string{"SafetyAndHandling", "Multitasking", "TapToSetup"}},
	} {
		for _, key := range tc.with {
			if !slices.Contains(tc.panes, key) {
				t.Errorf("%s does not offer %s", tc.name, key)
			}
		}
		for _, key := range tc.without {
			if slices.Contains(tc.panes, key) {
				t.Errorf("%s offers %s", tc.name, key)
			}
		}
	}
	for _, target := range []adesync.Target{{Platform: "tvos", Major: 18}, {Platform: "macos"}, {Platform: "macos", Major: 99}} {
		if _, err := offered(t.Context(), validator, target); !errors.Is(err, ErrInvalid) {
			t.Errorf("%v = %v, want ErrInvalid", target, err)
		}
	}
}

func TestAProfileThatCannotBeRemovedMustBeSupervised(t *testing.T) {
	validator, err := newValidator("https://devices.example.test")
	if err != nil {
		t.Fatal(err)
	}
	target := adesync.Target{Platform: "macos", Major: 27}
	for _, tc := range []struct {
		supervised, removable bool
		want                  error
	}{
		{true, true, nil}, {true, false, nil}, {false, true, nil}, {false, false, ErrNonRemovableUnsupervised},
	} {
		err := validate(t.Context(), validator, target, ade.ProfileDefinition{ProfileName: "Fixture", IsSupervised: tc.supervised, IsMDMRemovable: tc.removable})
		if !errors.Is(err, tc.want) {
			t.Errorf("supervised=%v removable=%v: %v, want %v", tc.supervised, tc.removable, err, tc.want)
		}
	}
	if err := validate(t.Context(), validator, target, ade.ProfileDefinition{ProfileName: "Fixture", IsSupervised: true, URL: "https://elsewhere.example.test/enroll"}); !errors.Is(err, ErrInvalid) {
		t.Errorf("a foreign enrolment URL = %v, want ErrInvalid", err)
	}
}
