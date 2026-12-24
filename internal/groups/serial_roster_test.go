package groups

import (
	"reflect"
	"testing"

	"github.com/google/uuid"
)

// A confirmed member stays when MDM serials are ambiguous. Duplicate agent
// reports on their own identify neither member.
func TestSerialRoster(t *testing.T) {
	t.Parallel()
	id := func(last byte) uuid.UUID { return uuid.UUID{15: last} }
	mac := func(last byte, member bool, serials ...string) serialDevice {
		return serialDevice{Endpoint: true, ID: id(last), Serials: serials, Member: member}
	}
	phone := func(last byte, member bool, serials ...string) serialDevice {
		return serialDevice{ID: id(last), Serials: serials, Member: member}
	}
	ids := func(last ...byte) []string {
		out := []string{}
		for _, n := range last {
			out = append(out, id(n).String())
		}
		return out
	}
	for name, test := range map[string]struct {
		devices []serialDevice
		serials []string
		want    SerialRoster
	}{
		"both kinds of device, one not enrolled": {
			[]serialDevice{mac(1, true, "A1"), phone(2, false, "B2")}, []string{"A1", "B2", "C3"},
			SerialRoster{Endpoints: ids(1), Enrolments: ids(2), Current: []string{"A1"}, Waiting: []string{"C3"}},
		},
		"only a serial that is not enrolled differs": {
			[]serialDevice{mac(1, true, "A1")}, []string{"A1", "C3"},
			SerialRoster{Endpoints: ids(1), Enrolments: ids(), Current: []string{"A1"}, Waiting: []string{"C3"}, InSync: true},
		},
		"a member Git does not name leaves": {
			[]serialDevice{mac(1, true, "A1"), phone(2, true, "B2"), mac(3, true)}, []string{"A1"},
			SerialRoster{Endpoints: ids(1), Enrolments: ids(), Current: []string{"A1", "B2"}, Unidentified: 1, Leaving: []SerialEnrolment{{ID: id(2), Serial: "B2"}}},
		},
		"a phone that reports no serial leaves": {
			[]serialDevice{phone(2, true)}, []string{"A1"},
			SerialRoster{Endpoints: ids(), Enrolments: ids(), Current: []string{}, Unidentified: 1, Waiting: []string{"A1"}, Leaving: []SerialEnrolment{{ID: id(2)}}},
		},
		"two devices share a serial and neither joins": {
			[]serialDevice{mac(1, false, "A1"), phone(2, false, "A1")}, []string{"A1"},
			SerialRoster{Endpoints: ids(), Enrolments: ids(), Current: []string{}, Ambiguous: []string{"A1"}, InSync: true},
		},
		"duplicate agent reports keep only the existing member": {
			[]serialDevice{{Endpoint: true, AgentOnly: true, Member: true, ID: id(1), Serials: []string{"A1"}}, {Endpoint: true, AgentOnly: true, ID: id(2), Serials: []string{"A1"}}}, []string{"A1"},
			SerialRoster{Endpoints: ids(1), Enrolments: ids(), Current: []string{"A1"}, Ambiguous: []string{"A1"}, InSync: true},
		},
		"the member of two devices that share a serial stays": {
			[]serialDevice{mac(1, true, "A1"), phone(2, false, "A1")}, []string{"A1"},
			SerialRoster{Endpoints: ids(1), Enrolments: ids(), Current: []string{"A1"}, Ambiguous: []string{"A1"}, InSync: true},
		},
		"a device with two serials is not guessed": {
			[]serialDevice{mac(1, false, "A1", "Z9"), mac(2, true, "B2", "Y8")}, []string{"A1", "B2"},
			SerialRoster{Endpoints: ids(2), Enrolments: ids(), Current: []string{"B2"}, Ambiguous: []string{"A1", "B2"}, InSync: true},
		},
		"a reported value that is no serial": {
			[]serialDevice{mac(1, true, "NOT SPECIFIED")}, []string{},
			SerialRoster{Endpoints: ids(), Enrolments: ids(), Current: []string{}, Unidentified: 1},
		},
	} {
		if got := serialRoster(test.devices, test.serials); !reflect.DeepEqual(got, test.want) {
			t.Errorf("%s:\n got %+v\nwant %+v", name, got, test.want)
		}
	}
}
