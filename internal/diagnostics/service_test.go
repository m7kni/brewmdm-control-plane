package diagnostics

import (
	"testing"
	"time"

	"github.com/m7kni/brewmdm-protocol/go/agentdiagnostics"
)

func TestDefaultConfigurationHasLiveMaximumExpiry(t *testing.T) {
	now := time.Date(2026, 8, 10, 12, 0, 0, 0, time.UTC)
	configuration := defaultConfiguration(now)
	if configuration.Source != SourceDefault || configuration.Levels.Daemon != agentdiagnostics.DefaultLevelV1 || configuration.Levels.Containment != agentdiagnostics.DefaultLevelV1 || configuration.Levels.RootHelper != agentdiagnostics.DefaultLevelV1 {
		t.Fatalf("default configuration = %+v", configuration)
	}
	if configuration.ExpiresAt.Sub(configuration.IssuedAt) != time.Duration(agentdiagnostics.AgentDiagnosticsV1MaximumRaisedLevelSeconds)*time.Second {
		t.Fatalf("default lifetime = %s", configuration.ExpiresAt.Sub(configuration.IssuedAt))
	}
}

func TestValidDurationRejectsOutOfRangeValues(t *testing.T) {
	for _, value := range []uint64{0, agentdiagnostics.AgentDiagnosticsV1MaximumRaisedLevelSeconds + 1} {
		if validDuration(value) {
			t.Fatalf("validDuration(%d) = true", value)
		}
	}
	if !validDuration(1) || !validDuration(agentdiagnostics.AgentDiagnosticsV1MaximumRaisedLevelSeconds) {
		t.Fatal("duration endpoints rejected")
	}
}
