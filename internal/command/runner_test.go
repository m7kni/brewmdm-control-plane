package command

import "testing"

func TestReadOnlySubcommandExcludesMutation(t *testing.T) {
	t.Parallel()
	if ReadOnlySubcommand("install").Valid() || !CommandDoctor.Valid() {
		t.Fatal("closed read-only vocabulary was not enforced")
	}
}
func TestRedactOutput(t *testing.T) {
	t.Parallel()
	got := RedactOutput("token=not-for-storage\nnormal")
	if got != "[REDACTED]\nnormal" {
		t.Fatalf("redaction = %q", got)
	}
}

func TestCommandTargetRequirementMatchesProtocolTerms(t *testing.T) {
	t.Parallel()
	for _, subcommand := range []ReadOnlySubcommand{CommandInfo, CommandDeps, CommandUses} {
		if !commandNeedsTarget(subcommand) {
			t.Fatalf("%s must require a package target", subcommand)
		}
	}
	for _, subcommand := range []ReadOnlySubcommand{CommandConfig, CommandDoctor, CommandList, CommandOutdated, CommandSearch, CommandServices, CommandLeaves} {
		if commandNeedsTarget(subcommand) {
			t.Fatalf("%s must not accept a package target", subcommand)
		}
	}
}
