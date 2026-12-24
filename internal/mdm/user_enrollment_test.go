package mdm

import (
	"errors"
	"testing"

	"github.com/google/uuid"
	nanomdm "github.com/micromdm/nanomdm/mdm"
)

// A User Enrollment is keyed by EnrollmentID and a device by UDID. They are
// disjoint namespaces: a message may not claim both, because NanoMDM would let
// the UDID silently win and store a personal device as an owned one.
func TestResolveEnrolmentChannelKeepsEnrollmentIDAndUDIDNamespacesApart(t *testing.T) {
	t.Parallel()
	for name, input := range map[string]*nanomdm.Enrollment{
		"udid and enrollment id":               {UDID: "device-udid", EnrollmentID: "enrollment-device"},
		"udid and enrollment user id":          {UDID: "device-udid", EnrollmentUserID: "enrollment-user"},
		"udid user and enrollment id":          {UDID: "device-udid", UserID: "user-id", EnrollmentID: "enrollment-device"},
		"udid, enrollment id and enrollment u": {UDID: "device-udid", EnrollmentID: "enrollment-device", EnrollmentUserID: "enrollment-user"},
	} {
		if got, err := ResolveEnrolmentChannel(input); !errors.Is(err, ErrInvalidEnrolmentChannel) {
			t.Errorf("%s resolved to %#v, error %v", name, got, err)
		}
	}
	for name, test := range map[string]struct {
		input *nanomdm.Enrollment
		want  bool
	}{
		"device":                 {&nanomdm.Enrollment{UDID: "device-udid"}, false},
		"user channel":           {&nanomdm.Enrollment{UDID: "device-udid", UserID: "user-id"}, false},
		"user enrollment device": {&nanomdm.Enrollment{EnrollmentID: "enrollment-device"}, true},
		"user enrollment user":   {&nanomdm.Enrollment{EnrollmentID: "enrollment-device", EnrollmentUserID: "enrollment-user"}, true},
	} {
		channel, err := ResolveEnrolmentChannel(test.input)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if channel.IsUserEnrollment() != test.want || IsUserEnrollmentType(channel.Type) != test.want {
			t.Errorf("%s: IsUserEnrollment() = %v, want %v", name, channel.IsUserEnrollment(), test.want)
		}
	}
}

// Correlation never promotes a User Enrollment to an owned device, even when a
// complete tuple and an explicit binding both exist, and a User Enrollment
// never makes another device's tuple ambiguous.
func TestCorrelateAgentDevicesNeverPromotesUserEnrollment(t *testing.T) {
	t.Parallel()
	agentID := uuid.MustParse("00000000-0000-4000-8000-0000000000a1")
	tuple := func(channel string, userEnrollment bool) DeviceIdentity {
		return DeviceIdentity{DeviceChannelID: channel, SerialNumber: "SERIAL", ModelIdentifier: "iPhone17,1", OperatingSystem: "ios", OSVersion: "27.0", UserEnrollment: userEnrollment}
	}
	agent := AgentDeviceIdentity{DeviceID: agentID, SerialNumber: "SERIAL", ModelIdentifier: "iPhone17,1", OperatingSystem: "ios", OSVersion: "27.0"}
	for name, bindings := range map[string]map[string]uuid.UUID{"automatic": nil, "explicit binding": {"enrollment": agentID}} {
		got := CorrelateAgentDevices([]DeviceIdentity{tuple("enrollment", true)}, []AgentDeviceIdentity{agent}, bindings)
		if len(got) != 1 || got[0].Status != CorrelationUncorrelated || got[0].Confidence != "none" || got[0].AgentDeviceID != uuid.Nil {
			t.Errorf("%s: User Enrollment correlated: %#v", name, got)
		}
	}
	// The ordinary device that shares the tuple still correlates uniquely.
	got := CorrelateAgentDevices([]DeviceIdentity{tuple("enrollment", true), tuple("udid", false)}, []AgentDeviceIdentity{agent}, nil)
	if len(got) != 2 || got[0].Status != CorrelationUncorrelated || got[1].Status != CorrelationHigh || got[1].AgentDeviceID != agentID {
		t.Fatalf("a User Enrollment disturbed an ordinary device's correlation: %#v", got)
	}
}
