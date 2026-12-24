package mdm

import (
	"testing"

	"github.com/google/uuid"
	nanomdm "github.com/micromdm/nanomdm/mdm"
)

func TestResolveEnrolmentChannelUsesUpstreamChannelResolution(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		input *nanomdm.Enrollment
		want  EnrolmentChannel
	}{
		{
			name:  "device channel",
			input: &nanomdm.Enrollment{UDID: "device-udid"},
			want:  EnrolmentChannel{NormalisedID: "device-udid", DeviceChannelID: "device-udid", Type: "device"},
		},
		{
			name:  "user channel",
			input: &nanomdm.Enrollment{UDID: "device-udid", UserID: "user-id"},
			want:  EnrolmentChannel{NormalisedID: "device-udid:user-id", DeviceChannelID: "device-udid", UserChannelID: "user-id", Type: "user"},
		},
		{
			name:  "shared iPad uses short name",
			input: &nanomdm.Enrollment{UDID: "device-udid", UserID: nanomdm.SharediPadUserID, UserShortName: "shared-user"},
			want:  EnrolmentChannel{NormalisedID: "device-udid:shared-user", DeviceChannelID: "device-udid", UserChannelID: "shared-user", Type: "shared-ipad"},
		},
		{
			name:  "user enrollment device channel",
			input: &nanomdm.Enrollment{EnrollmentID: "enrollment-device"},
			want:  EnrolmentChannel{NormalisedID: "enrollment-device", DeviceChannelID: "enrollment-device", Type: "user-enrollment-device"},
		},
		{
			name:  "user enrollment user channel",
			input: &nanomdm.Enrollment{EnrollmentID: "enrollment-device", EnrollmentUserID: "enrollment-user"},
			want:  EnrolmentChannel{NormalisedID: "enrollment-device:enrollment-user", DeviceChannelID: "enrollment-device", UserChannelID: "enrollment-user", Type: "user-enrollment"},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := ResolveEnrolmentChannel(test.input)
			if err != nil {
				t.Fatalf("ResolveEnrolmentChannel() error = %v", err)
			}
			if got != test.want {
				t.Fatalf("ResolveEnrolmentChannel() = %#v, want %#v", got, test.want)
			}
		})
	}
	if _, err := ResolveEnrolmentChannel(&nanomdm.Enrollment{}); err == nil {
		t.Fatal("ResolveEnrolmentChannel() accepted an enrolment without a channel")
	}
}

func TestCorrelateAgentDevicesRequiresTheFullIdentityTuple(t *testing.T) {
	t.Parallel()
	highAgent, verifiedAgent := testUUID(1), testUUID(2)
	results := CorrelateAgentDevices(
		[]DeviceIdentity{
			{DeviceChannelID: "high", SerialNumber: " serial-1 ", ModelIdentifier: "Mac15,6", OperatingSystem: "macOS", OSVersion: "15.6"},
			{DeviceChannelID: "serial-only", SerialNumber: "serial-2"},
			{DeviceChannelID: "conflict-a", SerialNumber: "serial-3", ModelIdentifier: "Mac15,7", OperatingSystem: "macOS", OSVersion: "15.6"},
			{DeviceChannelID: "conflict-b", SerialNumber: "serial-3", ModelIdentifier: "Mac15,7", OperatingSystem: "macOS", OSVersion: "15.6"},
			{DeviceChannelID: "verified", SerialNumber: "serial-4", ModelIdentifier: "Mac15,8", OperatingSystem: "macOS", OSVersion: "15.6"},
		},
		[]AgentDeviceIdentity{
			{DeviceID: highAgent, SerialNumber: "SERIAL-1", ModelIdentifier: "Mac15,6", OperatingSystem: "macos", OSVersion: "15.6"},
			{DeviceID: testUUID(3), SerialNumber: "SERIAL-2", ModelIdentifier: "Mac15,6", OperatingSystem: "macos", OSVersion: "15.6"},
			{DeviceID: testUUID(4), SerialNumber: "SERIAL-3", ModelIdentifier: "Mac15,7", OperatingSystem: "macos", OSVersion: "15.6"},
			{DeviceID: verifiedAgent, SerialNumber: "SERIAL-4", ModelIdentifier: "Mac15,8", OperatingSystem: "macos", OSVersion: "15.6"},
		},
		map[string]uuid.UUID{"verified": verifiedAgent},
	)
	want := map[string]AgentDeviceCorrelation{
		"high":        {DeviceChannelID: "high", AgentDeviceID: highAgent, Status: CorrelationHigh, Confidence: "high"},
		"serial-only": {DeviceChannelID: "serial-only", Status: CorrelationUncorrelated, Confidence: "none"},
		"conflict-a":  {DeviceChannelID: "conflict-a", Status: CorrelationConflict, Confidence: "none"},
		"conflict-b":  {DeviceChannelID: "conflict-b", Status: CorrelationConflict, Confidence: "none"},
		"verified":    {DeviceChannelID: "verified", AgentDeviceID: verifiedAgent, Status: CorrelationVerified, Confidence: "verified"},
	}
	if len(results) != len(want) {
		t.Fatalf("correlations = %#v, want %d results", results, len(want))
	}
	for _, result := range results {
		if result != want[result.DeviceChannelID] {
			t.Fatalf("correlation %q = %#v, want %#v", result.DeviceChannelID, result, want[result.DeviceChannelID])
		}
	}
}

// Apple's MDM reports macOS 27.3 where the agent reports 27.3.0.
func TestCorrelateAgentDevicesReadsAMissingPatchVersionAsZero(t *testing.T) {
	t.Parallel()
	agentID := testUUID(21)
	for _, test := range []struct {
		device, agent string
		linked        bool
	}{
		{"27.3", "27.3.0", true}, {"27.3.0", "27.3", true}, {"27", "27.0.0", true}, {"27.3", "27.3", true},
		{"27.3", "27.3.1", false}, {"27.3", "27.30", false}, {"27.0", "27.0.1", false}, {"2.7", "27", false}, {"27.3", "27.3.0b", false},
	} {
		device := DeviceIdentity{DeviceChannelID: "device", SerialNumber: "SERIAL", ModelIdentifier: "Mac15,8", OperatingSystem: "macOS", OSVersion: test.device}
		agent := AgentDeviceIdentity{DeviceID: agentID, SerialNumber: "SERIAL", ModelIdentifier: "Mac15,8", OperatingSystem: "macOS", OSVersion: test.agent}
		if got := CorrelateAgentDevices([]DeviceIdentity{device}, []AgentDeviceIdentity{agent}, nil)[0]; (got.AgentDeviceID == agentID) != test.linked {
			t.Errorf("MDM %s and agent %s: %#v, want linked %t", test.device, test.agent, got, test.linked)
		}
		if got := CorrelateAgentDevices([]DeviceIdentity{device}, []AgentDeviceIdentity{agent}, map[string]uuid.UUID{"device": agentID})[0]; (got.Status == CorrelationVerified) != test.linked {
			t.Errorf("bound, MDM %s and agent %s: %#v, want verified %t", test.device, test.agent, got, test.linked)
		}
	}
}

func TestBoundDeviceOSVersionDriftIsUncorrelatedThenHigh(t *testing.T) {
	t.Parallel()
	agentID := testUUID(11)
	device := DeviceIdentity{DeviceChannelID: "device", SerialNumber: "SERIAL", ModelIdentifier: "Mac15,8", OperatingSystem: "macOS", OSVersion: "15.6"}
	agent := AgentDeviceIdentity{DeviceID: agentID, SerialNumber: "SERIAL", ModelIdentifier: "Mac15,8", OperatingSystem: "macOS", OSVersion: "15.6"}
	bindings := map[string]uuid.UUID{"device": agentID}
	for pass := 0; pass < 3; pass++ {
		got := CorrelateAgentDevices([]DeviceIdentity{device}, []AgentDeviceIdentity{agent}, bindings)[0]
		if got.Status != CorrelationVerified || got.AgentDeviceID != agentID {
			t.Fatalf("pass %d: bound matching tuple = %#v", pass, got)
		}
	}
	device.OSVersion = "15.7"
	got := CorrelateAgentDevices([]DeviceIdentity{device}, []AgentDeviceIdentity{agent}, bindings)[0]
	if got.Status != CorrelationUncorrelated || got.AgentDeviceID != uuid.Nil {
		t.Fatalf("bound tuple drift = %#v, want uncorrelated without agent", got)
	}
	agent.OSVersion = "15.7"
	got = CorrelateAgentDevices([]DeviceIdentity{device}, []AgentDeviceIdentity{agent}, bindings)[0]
	if got.Status != CorrelationVerified || got.AgentDeviceID != agentID {
		t.Fatalf("reconverged bound tuple = %#v, want verified", got)
	}
	other := agent
	other.DeviceID = testUUID(12)
	got = CorrelateAgentDevices([]DeviceIdentity{device}, []AgentDeviceIdentity{other}, bindings)[0]
	if got.Status != CorrelationConflict || got.AgentDeviceID != uuid.Nil {
		t.Fatalf("different agent after bound drift = %#v, want conflict", got)
	}
	got = CorrelateAgentDevices([]DeviceIdentity{device}, []AgentDeviceIdentity{agent, other}, bindings)[0]
	if got.Status != CorrelationVerified || got.AgentDeviceID != agentID {
		t.Fatalf("second report changed the confirmed link: %#v", got)
	}
	if got = CorrelateAgentDevices([]DeviceIdentity{device}, []AgentDeviceIdentity{agent, other}, nil)[0]; got.Status != CorrelationConflict || got.AgentDeviceID != uuid.Nil {
		t.Fatalf("ambiguous unbound tuple = %#v, want conflict", got)
	}
}
