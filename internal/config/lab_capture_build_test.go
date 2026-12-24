package config_test

import (
	"context"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/capture"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

// #1694: the ordinary build never arms capture from its environment. Each key
// is refused by name, so a deployment that still renders one learns that the
// image cannot honour it, and no value reaches the diagnostic.
func TestOrdinaryBuildRefusesEveryCaptureKey(t *testing.T) {
	const secretLooking = "synthetic-capture-value-1694"
	directory := t.TempDir()
	if err := os.Chmod(directory, 0700); err != nil { // #nosec G302 -- private test directory.
		t.Fatal(err)
	}
	if loaded, err := config.Load(mapLookup(captureConfiguration())); err != nil || !loaded.MDM.Capture.Until.IsZero() {
		t.Fatalf("ordinary build without capture keys = %+v, %v; want it to start with capture off", loaded.MDM, err)
	}
	for _, tc := range []struct{ key, value string }{
		{"BREWMDM_MDM_CAPTURE_UNTIL", time.Now().Add(30 * time.Minute).Format(time.RFC3339)},
		{"BREWMDM_MDM_CAPTURE_DIR", directory},
		{"BREWMDM_MDM_CAPTURE_ENROLMENT_ID", "33333333-3333-4333-8333-333333333333"},
		{"BREWMDM_MDM_CAPTURE_UNTIL", time.Now().Add(-time.Hour).Format(time.RFC3339)},
		{"BREWMDM_MDM_CAPTURE_DIR", secretLooking},
	} {
		// With MDM off the refusal still names the lab build: enabling MDM would
		// not make the key work.
		disabled := validConfiguration()
		disabled["BREWMDM_MDM_ENABLED"] = "false"
		for name, values := range map[string]map[string]string{"MDM on": captureConfiguration(), "MDM off": disabled, "MDM unset": validConfiguration()} {
			values[tc.key] = tc.value
			loaded, err := config.Load(mapLookup(values))
			if err == nil {
				t.Fatalf("%s: %s accepted by the ordinary build; MDM = %+v", name, tc.key, loaded.MDM)
			}
			if !strings.Contains(err.Error(), tc.key+" is operative only in a lab capture build") {
				t.Errorf("%s: %s refusal %q does not name the key and the lab build", name, tc.key, err)
			}
			if strings.Contains(err.Error(), tc.value) {
				t.Errorf("%s: %s refusal leaks the supplied value", name, tc.key)
			}
		}
	}
}

// Operational startup may check whether a lab-only key was supplied, but
// must not hand the ordinary build's lookup to the capture settings loader.
func TestOrdinaryOperationalLoadOnlyChecksCaptureKeyPresence(t *testing.T) {
	t.Parallel()
	values := captureConfiguration()
	reads := map[string]int{
		"BREWMDM_MDM_CAPTURE_DIR":          0,
		"BREWMDM_MDM_CAPTURE_ENROLMENT_ID": 0,
		"BREWMDM_MDM_CAPTURE_UNTIL":        0,
	}
	loaded, err := config.LoadOperational(func(key string) (string, bool) {
		if _, captureKey := reads[key]; captureKey {
			reads[key]++
			return "", false
		}
		value, ok := values[key]
		return value, ok
	})
	if err != nil {
		t.Fatalf("load ordinary operational config: %v", err)
	}
	if loaded.MDM == nil || loaded.MDM.Capture != (capture.Settings{}) {
		t.Fatal("ordinary operational config must leave capture off with MDM enabled")
	}
	for key, got := range reads {
		if got != 1 {
			t.Errorf("ordinary operational config looked up %s %d times; want one presence check", key, got)
		}
	}
}

// Capture still refuses deployment without device infrastructure.
func TestLabBuildCaptureKeyStillNeedsMDM(t *testing.T) {
	t.Parallel()
	for _, key := range []string{"BREWMDM_MDM_CAPTURE_UNTIL", "BREWMDM_MDM_CAPTURE_DIR", "BREWMDM_MDM_CAPTURE_ENROLMENT_ID"} {
		values := validConfiguration()
		values["BREWMDM_PUBLIC_ORIGIN"] = "https://localhost"
		values[key] = "configured"
		if _, err := config.LoadAsLabBuild(mapLookup(values)); err == nil || !strings.Contains(err.Error(), key+" requires MDM host infrastructure") {
			t.Errorf("%s with MDM off in a lab build: %v, want the missing infrastructure refusal", key, err)
		}
	}
}

// A lab build still honours the capture keys: the stage evidence mechanism is
// unchanged for the image built for it.
func TestLabBuildStillArmsCaptureFromItsEnvironment(t *testing.T) {
	previous := capture.BuildSourceSHA
	capture.BuildSourceSHA = strings.Repeat("a", 40)
	t.Cleanup(func() { capture.BuildSourceSHA = previous })
	directory := t.TempDir()
	if err := os.Chmod(directory, 0700); err != nil { // #nosec G302 -- private test directory.
		t.Fatal(err)
	}
	values := captureConfiguration()
	values["BREWMDM_PUBLIC_ORIGIN"] = "https://localhost"
	values["BREWMDM_MDM_CAPTURE_UNTIL"] = time.Now().Add(30 * time.Minute).Format(time.RFC3339)
	values["BREWMDM_MDM_CAPTURE_DIR"] = directory
	loaded, err := config.LoadAsLabBuild(mapLookup(values))
	if err != nil || loaded.MDM.Capture.Until.IsZero() {
		t.Fatalf("lab build capture = %+v, %v; want armed", loaded.MDM, err)
	}
}

// The stage evidence build cannot serve a production deployment, with or
// without a capture armed; the ordinary build and the other environments start.
func TestLabBuildRefusesProduction(t *testing.T) {
	t.Parallel()
	for _, environment := range []string{"development", "test", "production"} {
		values := validConfiguration()
		values["BREWMDM_PUBLIC_ORIGIN"] = "https://localhost"
		values["BREWMDM_DEPLOYMENT_ENVIRONMENT"] = environment
		if environment == "production" {
			// The configuration itself is one the ordinary build accepts.
			if _, err := config.Load(mapLookup(values)); err != nil {
				t.Fatalf("ordinary build refused the production fixture: %v", err)
			}
		}
		_, err := config.LoadAsLabBuild(mapLookup(values))
		if environment != "production" {
			if err != nil {
				t.Errorf("%s: lab build refused: %v", environment, err)
			}
			continue
		}
		key, cause, ok := config.FailureDetails(err)
		if !ok || key != "BREWMDM_DEPLOYMENT_ENVIRONMENT" || cause != obs.CauseConfigProduction {
			t.Errorf("production: lab build failure = %q %q %v (%v), want BREWMDM_DEPLOYMENT_ENVIRONMENT refused", key, cause, ok, err)
		}
	}
}

func TestOperationalLabCaptureRefusesProductionIndicators(t *testing.T) {
	t.Parallel()
	const deviceOrigin = "https://devices.example.test"
	for _, tc := range []struct {
		name, environment, origin, refusedKey string
	}{
		{"stage tailnet", "test", "https://[fd7a:115c:a1e0::1]", ""},
		{"local development", "development", "https://localhost", ""},
		{"production environment", "production", "https://localhost", "BREWMDM_DEPLOYMENT_ENVIRONMENT"},
		{"public console origin", "test", "https://control.example.test", "BREWMDM_PUBLIC_ORIGIN"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			values := captureConfiguration()
			values["BREWMDM_DEPLOYMENT_ENVIRONMENT"] = tc.environment
			values["BREWMDM_PUBLIC_ORIGIN"] = tc.origin
			values["BREWMDM_MDM_DEVICE_ORIGIN"] = deviceOrigin
			values["BREWMDM_LOG_LEVEL"] = "warn"
			values["BREWMDM_TRACE_SAMPLE_RATIO"] = "0.25"

			ordinary, err := config.LoadOperational(mapLookup(values))
			if err != nil {
				t.Fatalf("load ordinary operational config: %v", err)
			}
			if ordinary.MDM == nil || ordinary.MDM.DeviceOrigin != deviceOrigin || ordinary.MDM.Capture != (capture.Settings{}) || ordinary.LogLevel != slog.LevelWarn || ordinary.TraceSampleRatio != 0.25 {
				t.Fatal("ordinary operational config must keep the device origin and telemetry without arming capture")
			}

			lab, err := config.LoadOperationalAsLabBuild(mapLookup(values))
			if tc.refusedKey == "" {
				if err != nil {
					t.Fatalf("load disarmed lab operational config: %v", err)
				}
				if lab.MDM == nil || lab.MDM.DeviceOrigin != deviceOrigin || lab.MDM.Capture != (capture.Settings{}) || lab.LogLevel != ordinary.LogLevel || lab.TraceSampleRatio != ordinary.TraceSampleRatio {
					t.Fatal("disarmed lab operational config must keep the device origin and telemetry without arming capture")
				}
				return
			}
			key, cause, ok := config.FailureDetails(err)
			if !ok || string(key) != tc.refusedKey || cause != obs.CauseConfigProduction || strings.Contains(err.Error(), tc.origin) {
				t.Fatalf("lab failure = %q %q %v; want %s production refusal without the origin value", key, cause, ok, tc.refusedKey)
			}
			// Production indicators take precedence over parsing the capture request.
			values["BREWMDM_MDM_CAPTURE_UNTIL"] = "synthetic-invalid-window"
			_, err = config.LoadOperationalAsLabBuild(mapLookup(values))
			key, cause, ok = config.FailureDetails(err)
			if !ok || string(key) != tc.refusedKey || cause != obs.CauseConfigProduction {
				t.Fatalf("lab failure with capture request = %q %q %v; want %s production refusal", key, cause, ok, tc.refusedKey)
			}
		})
	}
}

const (
	labCaptureArgument  = "ARG BREWMDM_LAB_CAPTURE=false"
	labCaptureCondition = `if [ "${BREWMDM_LAB_CAPTURE}" = "true" ]; then tags="${tags},labcapture"; fi && \`
)

// labCaptureImageProblems returns every way the Dockerfile could build a lab
// image other than by the one argument, off by default, and the one condition.
func labCaptureImageProblems(dockerfile string) []string {
	var problems []string
	arguments, conditions := 0, 0
	for _, line := range strings.Split(dockerfile, "\n") {
		trimmed := strings.TrimSpace(line)
		lower := strings.ToLower(trimmed)
		switch {
		case strings.HasPrefix(trimmed, "#"):
		case trimmed == labCaptureArgument:
			arguments++
		case trimmed == labCaptureCondition:
			conditions++
		case strings.Contains(lower, "labcapture"), strings.Contains(lower, "lab_capture"):
			problems = append(problems, "unexpected lab capture line: "+trimmed)
		}
	}
	if arguments != 1 || conditions != 1 {
		problems = append(problems, fmt.Sprintf("want one %q and one %q, found %d and %d", labCaptureArgument, labCaptureCondition, arguments, conditions))
	}
	return problems
}

// The shipped image is the ordinary build: the Dockerfile adds the labcapture
// tag only when the build argument is exactly true, and nothing in this
// repository's workflows or recipes sets the argument.
func TestDockerfileBuildsTheOrdinaryImageByDefault(t *testing.T) {
	t.Parallel()
	repo := openDocumentationRepository(t)
	source, err := fs.ReadFile(repo, "Dockerfile")
	if err != nil {
		t.Fatal(err)
	}
	dockerfile := string(source)
	if problems := labCaptureImageProblems(dockerfile); len(problems) > 0 {
		t.Fatal(strings.Join(problems, "\n"))
	}
	for name, mutated := range map[string]string{
		"on by default":        strings.Replace(dockerfile, labCaptureArgument, "ARG BREWMDM_LAB_CAPTURE=true", 1),
		"second argument":      dockerfile + "\nARG BREWMDM_LAB_CAPTURE=true\n",
		"repeated argument":    dockerfile + "\n" + labCaptureArgument + "\n",
		"condition inverted":   strings.Replace(dockerfile, `"${BREWMDM_LAB_CAPTURE}" = "true"`, `"${BREWMDM_LAB_CAPTURE}" != "true"`, 1),
		"condition on any set": strings.Replace(dockerfile, `"${BREWMDM_LAB_CAPTURE}" = "true"`, `-n "${BREWMDM_LAB_CAPTURE}"`, 1),
		"tag unconditional":    strings.Replace(dockerfile, "tags=http2legacy,console_bundle", "tags=http2legacy,console_bundle,labcapture", 1),
		"environment default":  dockerfile + "\nENV BREWMDM_LAB_CAPTURE=true\n",
		"condition removed":    strings.Replace(dockerfile, labCaptureCondition, "true && \\", 1),
	} {
		if mutated == dockerfile {
			t.Errorf("%s: the mutation changed nothing", name)
		}
		if len(labCaptureImageProblems(mutated)) == 0 {
			t.Errorf("%s: accepted", name)
		}
	}

	setters := []string{"justfile", "compose.yaml"}
	for _, root := range []string{".github/workflows", ".github/actions", "deploy", "scripts"} {
		if err := fs.WalkDir(repo, root, func(name string, entry fs.DirEntry, walkErr error) error {
			if walkErr == nil && entry.Type().IsRegular() {
				setters = append(setters, name)
			}
			return walkErr
		}); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range setters {
		text, err := fs.ReadFile(repo, name)
		if err != nil {
			t.Fatal(err)
		}
		lower := strings.ToLower(string(text))
		if strings.Contains(lower, "lab_capture") || strings.Contains(lower, "labcapture") {
			t.Errorf("%s names the lab capture build: only a stage evidence image build outside this repository may ask for it", name)
		}
	}
}

// The labcapture tag alone selects the lab build, and the default is the
// ordinary one. Each probe is a fresh compile, so it has its own limit.
func TestCaptureLabBuildDefaultsOffAndTagTurnsItOn(t *testing.T) {
	t.Parallel()
	if capture.LabBuild() {
		t.Fatal("this test binary is a lab build; run it without the labcapture tag")
	}
	for _, tc := range []struct{ tags, want string }{{"", "false"}, {"labcapture", "true"}} {
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
		command := exec.CommandContext(ctx, "go", "run", "-tags="+tc.tags, "./testdata/labbuildprobe") // #nosec G204 -- fixed arguments.
		command.WaitDelay = 5 * time.Second
		output, err := command.CombinedOutput()
		cancel()
		if err != nil {
			t.Fatalf("labbuildprobe with tags %q: %v\n%s", tc.tags, err, output)
		}
		if got := strings.TrimSpace(string(output)); got != tc.want {
			t.Errorf("tags %q: LabBuild = %s, want %s", tc.tags, got, tc.want)
		}
	}
}
