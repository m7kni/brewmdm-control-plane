package profiles

import (
	"os/exec"
	"testing"
)

// The published automation script builds its own profile. An upload the server
// refuses would stop the script at that step, so its bytes go through the same
// checks an uploaded profile does.
func TestAutomationExampleProfileIsAccepted(t *testing.T) {
	t.Parallel()
	const build = `import runpy, sys; sys.stdout.buffer.write(runpy.run_path(sys.argv[1])["profile_bytes"]())`
	raw, err := exec.CommandContext(t.Context(), "python3", "-I", "-B", "-c", build, "../../../docs/examples/admin-automation/run.py").Output()
	if err != nil {
		t.Fatalf("build the example profile: %v", err)
	}
	validator := fixtureValidator(t)
	if err := validateRawUpload(validator, raw); err != nil {
		t.Fatalf("upload checks: %v", err)
	}
	profile, err := validator.ValidateForLayer(raw)
	if err != nil {
		t.Fatalf("authoring checks: %v", err)
	}
	if profile.DisplayName == "" {
		t.Fatal("authoring needs a display name")
	}
	if _, err := validator.Validate(raw, fixtureTarget()); err != nil {
		t.Fatalf("delivery checks for a Mac: %v", err)
	}
}
