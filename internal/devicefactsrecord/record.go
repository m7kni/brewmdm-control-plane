// Package devicefactsrecord selects one strict protocol decoder for a
// device-facts document and retains the decoded alternative.
package devicefactsrecord

import (
	"encoding/json"
	"errors"
	"fmt"

	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

const (
	RevisionV1 = "brewmdm.device-facts/v1"
	RevisionV2 = "brewmdm.device-facts/v2"
	RevisionV3 = "brewmdm.device-facts/v3"
	RevisionV4 = "brewmdm.device-facts/v4"
	RevisionV5 = "brewmdm.device-facts/v5"
)

// ErrInvalid reports bytes that no supported strict decoder accepts.
var ErrInvalid = errors.New("device facts record is invalid")

// ErrTooLarge identifies reports exceeding their own revision's ingress limit.
var ErrTooLarge = fmt.Errorf("%w: ingress limit exceeded", ErrInvalid)

// Record holds exactly one validated protocol alternative. Its zero value is
// not a record: it refuses to marshal rather than fabricate a variant.
type Record struct {
	v1 *protocol.DeviceFactsV1
	v2 *protocol.DeviceFactsV2
	v3 *protocol.DeviceFactsV3
	v4 *protocol.DeviceFactsV4
	v5 *protocol.DeviceFactsV5
}

// Decode bounds the original bytes, reads only the exact hashRevision member
// and then runs that revision's strict decoder over the same original bytes.
// An unknown revision or a branch failure is refused without fallback.
func Decode(raw []byte) (Record, error) {
	if uint64(len(raw)) > protocol.DeviceFactsV5OuterIngressBytes {
		return Record{}, ErrTooLarge
	}
	var members map[string]json.RawMessage
	if err := json.Unmarshal(raw, &members); err != nil {
		return Record{}, ErrInvalid
	}
	var revision string
	if err := json.Unmarshal(members["hashRevision"], &revision); err != nil {
		return Record{}, ErrInvalid
	}
	if revision != RevisionV5 && uint64(len(raw)) > protocol.DeviceFactsV1OuterIngressBytes {
		return Record{}, ErrTooLarge
	}
	switch revision {
	case RevisionV1:
		facts, err := protocol.DecodeDeviceFactsV1(raw)
		if err != nil {
			return Record{}, ErrInvalid
		}
		return Record{v1: &facts}, nil
	case RevisionV2:
		facts, err := protocol.DecodeDeviceFactsV2(raw)
		if err != nil {
			return Record{}, ErrInvalid
		}
		return Record{v2: &facts}, nil
	case RevisionV3:
		facts, err := protocol.DecodeDeviceFactsV3(raw)
		if err != nil {
			return Record{}, ErrInvalid
		}
		return Record{v3: &facts}, nil
	case RevisionV4:
		facts, err := protocol.DecodeDeviceFactsV4(raw)
		if err != nil {
			return Record{}, ErrInvalid
		}
		return Record{v4: &facts}, nil
	case RevisionV5:
		facts, err := protocol.DecodeDeviceFactsV5(raw)
		if err != nil {
			return Record{}, ErrInvalid
		}
		return Record{v5: &facts}, nil
	default:
		return Record{}, ErrInvalid
	}
}

// FromV1 wraps an already constructed v1 record, for fixtures that build the
// owner response without a database round trip.
func FromV1(facts protocol.DeviceFactsV1) Record { return Record{v1: &facts} }

// FromV2 wraps an already constructed v2 record.
func FromV2(facts protocol.DeviceFactsV2) Record { return Record{v2: &facts} }

func (record Record) valid() bool {
	if record.v5 != nil {
		return record.v1 == nil && record.v2 == nil && record.v3 == nil && record.v4 == nil && record.v5.Platform == protocol.DeviceFactsPlatformV3Linux
	}
	if record.v4 != nil {
		return record.v1 == nil && record.v2 == nil && record.v3 == nil && record.v4.Platform == protocol.DeviceFactsPlatformV4MacOS
	}
	if record.v3 != nil {
		return record.v1 == nil && record.v2 == nil && record.v3.Platform() != ""
	}
	return (record.v1 == nil) != (record.v2 == nil)
}

// Revision is the validated hashRevision, or "" for the zero value.
func (record Record) Revision() string {
	switch {
	case !record.valid():
		return ""
	case record.v1 != nil:
		return record.v1.HashRevision
	case record.v2 != nil:
		return record.v2.HashRevision
	case record.v4 != nil:
		return RevisionV4
	case record.v5 != nil:
		return RevisionV5
	default:
		return RevisionV3
	}
}

// CollectedAt returns the wire timestamp for any decoded platform.
func (record Record) CollectedAt() string {
	switch {
	case !record.valid():
		return ""
	case record.v1 != nil:
		return record.v1.CollectedAt
	case record.v2 != nil:
		return record.v2.CollectedAt
	case record.v4 != nil:
		return record.v4.CollectedAt
	case record.v5 != nil:
		return record.v5.CollectedAt
	case record.v3.MacOS != nil:
		return record.v3.MacOS.CollectedAt
	default:
		return record.v3.Linux.CollectedAt
	}
}

// AllowsEndpointPlatform reports whether this branch is served for the stored
// endpoint classification. A v3 or later report serves only an endpoint of its own
// platform. Legacy Mac reports can also serve unclassified endpoints.
func (record Record) AllowsEndpointPlatform(stored *string) bool {
	if !record.valid() {
		return false
	}
	if record.v5 != nil {
		return stored != nil && *stored == string(protocol.DeviceFactsPlatformV3Linux)
	}
	macOS := stored != nil && *stored == string(protocol.DeviceFactsPlatformV3MacOS)
	if record.v4 != nil {
		return macOS
	}
	if record.v3 != nil {
		return stored != nil && *stored == string(record.v3.Platform())
	}
	return stored == nil || macOS
}

// V1 returns the v1 alternative when that is what was decoded.
func (record Record) V1() (protocol.DeviceFactsV1, bool) {
	if !record.valid() || record.v1 == nil {
		return protocol.DeviceFactsV1{}, false
	}
	return *record.v1, true
}

// V2 returns the v2 alternative when that is what was decoded.
func (record Record) V2() (protocol.DeviceFactsV2, bool) {
	if !record.valid() || record.v2 == nil {
		return protocol.DeviceFactsV2{}, false
	}
	return *record.v2, true
}

// Common holds the shared macOS members, including Apple security and profiles.
type Common struct {
	CollectedAt           string
	OperatingSystem       protocol.DeviceOperatingSystemV1
	Hardware              protocol.DeviceHardwareV1
	Runtime               protocol.DeviceRuntimeV1
	Security              protocol.DeviceSecurityV1
	ConfigurationProfiles *[]protocol.ConfigurationProfileV1
}

// Common projects the shared Mac members, never a Linux record.
func (record Record) Common() (Common, bool) {
	switch {
	case !record.valid():
		return Common{}, false
	case record.v1 != nil:
		facts := record.v1
		return Common{CollectedAt: facts.CollectedAt, OperatingSystem: facts.OperatingSystem, Hardware: facts.Hardware, Runtime: facts.Runtime, Security: facts.Security, ConfigurationProfiles: facts.ConfigurationProfiles}, true
	case record.v2 != nil:
		facts := record.v2
		return Common{CollectedAt: facts.CollectedAt, OperatingSystem: facts.OperatingSystem, Hardware: facts.Hardware, Runtime: facts.Runtime, Security: facts.Security, ConfigurationProfiles: facts.ConfigurationProfiles}, true
	case record.v4 != nil:
		facts := record.v4
		return Common{CollectedAt: facts.CollectedAt, OperatingSystem: facts.OperatingSystem, Hardware: facts.Hardware, Runtime: facts.Runtime, Security: facts.Security, ConfigurationProfiles: facts.ConfigurationProfiles}, true
	case record.v3 != nil && record.v3.MacOS != nil:
		facts := record.v3.MacOS
		return Common{CollectedAt: facts.CollectedAt, OperatingSystem: facts.OperatingSystem, Hardware: facts.Hardware, Runtime: facts.Runtime, Security: facts.Security, ConfigurationProfiles: facts.ConfigurationProfiles}, true
	default:
		return Common{}, false
	}
}

// CommandLineTools returns the validated observation only for a Mac v4 report.
func (record Record) CommandLineTools() (protocol.CommandLineToolsV4, bool) {
	if !record.valid() || record.v4 == nil {
		return protocol.CommandLineToolsV4{}, false
	}
	return record.v4.CommandLineTools, true
}

// PrefixObservations returns the reported Mac pair in v2 and later. Omission
// is not absence.
func (record Record) PrefixObservations() *protocol.HomebrewPrefixObservationsV1 {
	if !record.valid() {
		return nil
	}
	var reported *protocol.HomebrewPrefixObservationsV1
	switch {
	case record.v2 != nil:
		reported = record.v2.HomebrewPrefixObservations
	case record.v4 != nil:
		reported = record.v4.HomebrewPrefixObservations
	case record.v3 != nil && record.v3.MacOS != nil:
		reported = record.v3.MacOS.HomebrewPrefixObservations
	}
	if reported == nil {
		return nil
	}
	pair := *reported
	return &pair
}

// MarshalJSON emits only the decoded alternative.
func (record Record) MarshalJSON() ([]byte, error) {
	switch {
	case !record.valid():
		return nil, ErrInvalid
	case record.v1 != nil:
		return json.Marshal(record.v1)
	case record.v2 != nil:
		return json.Marshal(record.v2)
	case record.v4 != nil:
		return json.Marshal(record.v4)
	case record.v5 != nil:
		return json.Marshal(record.v5)
	default:
		return json.Marshal(record.v3)
	}
}
