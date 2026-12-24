package aderead

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// PostgreSQL locale case conversion is not the frozen Go tuple contract. Pin
// the actual SQL preselector against that contract, including non-ASCII case
// pairs, whitespace and regex metacharacters, before it can prune peers.
func TestTupleSQLPreselectionPreservesCorrelationNormalization(t *testing.T) {
	h := testdb.Start(t)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	for _, tc := range []struct {
		name       string
		mdm, agent [4]string
	}{
		{"ASCII normalized", [4]string{"Active", "Macmini9,1", "macOS", "27.0"}, [4]string{" active ", " Macmini9,1 ", " MACOS ", " 27.0 "}},
		{"Unicode whitespace", [4]string{"ACTIVE", "M", "macOS", "27.0"}, [4]string{"\u0085\u00a0ACTIVE\u3000", "\u2003M\u2028", "\tMACOS\n", "\u202f27.0\u205f"}},
		{"Go uppercase dotless i", [4]string{"I", "M", "macOS", "27.0"}, [4]string{"ı", "M", "MACOS", "27.0"}},
		{"Go lowercase sigma", [4]string{"S", "M", "Σ", "27.0"}, [4]string{"S", "M", "σ", "27.0"}},
		{"final sigma is distinct", [4]string{"S", "M", "Σ", "27.0"}, [4]string{"S", "M", "ς", "27.0"}},
		{"literal regex punctuation", [4]string{`A[1].*\(X)`, "M", "macOS", "27.0"}, [4]string{`a[1].*\(x)`, "M", "MACOS", "27.0"}},
		{"serial mismatch", [4]string{"S", "M", "macOS", "27.0"}, [4]string{"OTHER", "M", "macOS", "27.0"}},
		{"model mismatch", [4]string{"S", "M", "macOS", "27.0"}, [4]string{"S", "m", "macOS", "27.0"}},
		{"patch version left out by MDM", [4]string{"S", "M", "macOS", "27.3"}, [4]string{"S", "M", "macOS", " 27.3.0 "}},
		{"patch version left out by the agent", [4]string{"S", "M", "macOS", "27.0.0"}, [4]string{"S", "M", "macOS", "27"}},
		{"another patch version", [4]string{"S", "M", "macOS", "27.3"}, [4]string{"S", "M", "macOS", "27.3.1"}},
		{"another minor version", [4]string{"S", "M", "macOS", "27.3"}, [4]string{"S", "M", "macOS", "27.30"}},
		{"version that is not a number", [4]string{"S", "M", "macOS", "27.3 (A[1])"}, [4]string{"S", "M", "macOS", "27.3 (A[1])"}},
		{"missing field", [4]string{"S", "M", "macOS", "27.0"}, [4]string{"S", "M", "macOS", ""}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := mdm.DeviceIdentity{DeviceChannelID: "channel", SerialNumber: tc.mdm[0], ModelIdentifier: tc.mdm[1], OperatingSystem: tc.mdm[2], OSVersion: tc.mdm[3]}
			a := mdm.AgentDeviceIdentity{DeviceID: uuid.New(), SerialNumber: tc.agent[0], ModelIdentifier: tc.agent[1], OperatingSystem: tc.agent[2], OSVersion: tc.agent[3]}
			want := mdm.CorrelateAgentDevices([]mdm.DeviceIdentity{d}, []mdm.AgentDeviceIdentity{a}, nil)[0].AgentDeviceID == a.DeviceID
			class, complete := newTupleClass(tc.mdm[0], tc.mdm[1], tc.mdm[2], tc.mdm[3])
			if !complete {
				t.Fatal("test seed is incomplete")
			}
			params := []any{tupleTrim, class.serial, class.model, class.os, class.version}
			for _, v := range tc.agent {
				params = append(params, v)
			}
			var got bool
			err := h.ApplicationPool().QueryRow(ctx, `SELECT btrim($6::text,$1) COLLATE "C" ~ $2 AND btrim($7::text,$1) COLLATE "C"=$3 AND btrim($8::text,$1) COLLATE "C" ~ $4 AND btrim($9::text,$1) COLLATE "C" ~ $5`, params...).Scan(&got)
			if err != nil || got != want {
				t.Fatalf("SQL preselection=%t want %t error=%v", got, want, err)
			}
		})
	}
}
