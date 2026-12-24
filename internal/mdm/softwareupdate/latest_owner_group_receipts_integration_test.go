package softwareupdate

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
)

const (
	receiptPilotScope = "5ae9accc-de30-4249-ac9f-1c0131f1836e"
	receiptBroadScope = "9ce08f93-52c6-44b4-a2cd-e47bf1fea38b"
	receiptExtraScope = "c22449a5-5841-4fc7-848b-96a136377aac"
)

func receiptTestAck(reason string) LatestAcknowledgement {
	return LatestAcknowledgement{LatestHold: LatestHold{
		Version: "27.0.1", BeforeDeadline: "2099-01-01T17:00:00", AfterDeadline: "2099-01-02T17:00:00",
	}, Reason: reason}
}

func TestLatestResolveGroupReceiptRejectsChangedAcknowledgements(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 240*time.Second)
	defer cancel()
	h, devices, owner := replayFixture(ctx, t)
	service, err := NewLatestOwner(h.ApplicationPool(), devices)
	if err != nil {
		t.Fatal(err)
	}
	const key = "synthetic-group-receipt-key"
	pilot, broad := receiptTestAck("pilot approval"), receiptTestAck("broad approval")
	original := map[string]LatestAcknowledgement{receiptPilotScope: pilot, receiptBroadScope: broad}
	first, err := service.Resolve(ctx, owner, LatestResolveRequest{Key: key, Acknowledgements: original})
	if err != nil || len(first.Roles) == 0 || first.Roles[0].Outcome != LatestOutcomeCommitted {
		t.Fatalf("original resolve did not commit: %+v (%v)", first, err)
	}
	encode := func(t *testing.T, result LatestResolveResult) string {
		t.Helper()
		body, err := json.Marshal(result)
		if err != nil {
			t.Fatal(err)
		}
		return string(body)
	}
	want := encode(t, first)
	reads := devices.calls
	seedLatestCatalogue(t, h, false)
	// A fresh service can only replay the durable receipt. The stale catalogue
	// would refuse a fresh resolution; it is not a same-key conflict.
	restarted, err := NewLatestOwner(h.ApplicationPool(), devices)
	if err != nil {
		t.Fatal(err)
	}
	assertReplay := func() {
		t.Helper()
		reordered := map[string]LatestAcknowledgement{receiptBroadScope: broad, receiptPilotScope: pilot}
		got, err := restarted.Resolve(ctx, owner, LatestResolveRequest{Key: key, Acknowledgements: reordered})
		if err != nil || encode(t, got) != want {
			t.Fatalf("same acknowledgements did not replay exactly: %s (%v)", encode(t, got), err)
		}
	}
	assertReplay()

	changedHold := pilot
	changedHold.AfterDeadline = "2099-01-03T17:00:00"
	for _, tc := range []struct {
		name, scope string
		ack         LatestAcknowledgement
	}{
		{"changed-hold", receiptPilotScope, changedHold},
		{"changed-reason", receiptPilotScope, receiptTestAck("new pilot approval")},
		{"added-scope", receiptExtraScope, receiptTestAck("extra approval")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := maps.Clone(original)
			changed[tc.scope] = tc.ack
			got, err := restarted.Resolve(ctx, owner, LatestResolveRequest{Key: key, Acknowledgements: changed})
			if err == nil && encode(t, got) == want {
				t.Fatal("changed group acknowledgement replayed the original receipt")
			}
			if !errors.Is(err, errLatestKeyReused) {
				t.Fatalf("changed group acknowledgement did not conflict with the stored key: %v", err)
			}
		})
	}
	assertReplay()
	if devices.calls != reads {
		t.Fatalf("same-key replays or conflicts read devices again: %d -> %d", reads, devices.calls)
	}
}

func TestLatestResolveReceiptFingerprintCompatibility(t *testing.T) {
	actor := uuid.MustParse("174a7e4b-ce49-480b-b5db-c21db5d598c1")
	const (
		key    = "synthetic-receipt-fingerprint"
		digest = "9e5449cb9273d1174e8d80a09cc2b99f67bebc74fbf35504468c7b8796935952"
	)
	laptop, server, ios := receiptTestAck("laptop approval"), receiptTestAck("server approval"), receiptTestAck("mobile approval")
	pilot, broad := receiptTestAck("pilot approval"), receiptTestAck("broad approval")
	// These v1 hashes pin the actor/key domain and the receipt JSON bytes:
	// empty is [], defaults are laptop/server/ios, then group UUIDs are sorted.
	defaults := map[string]LatestAcknowledgement{"ios": ios, "server": server, "laptop": laptop}
	mixed := map[string]LatestAcknowledgement{receiptBroadScope: broad, receiptPilotScope: pilot, "ios": ios, "server": server, "laptop": laptop}
	reordered := map[string]LatestAcknowledgement{"laptop": laptop, "server": server, "ios": ios, receiptPilotScope: pilot, receiptBroadScope: broad}
	for _, tc := range []struct {
		name, fingerprint string
		acks              map[string]LatestAcknowledgement
	}{
		{"legacy-empty", "8653b95ce44d0ec96d901cf833e6718df3fab79417bac3bad4da05aaa5edfbcc", nil},
		{"legacy-defaults", "cb4e587a94578c5ae8a1caf060092f8fab21d3f324ff44a1e9443574c50753e4", defaults},
		{"mixed", "f089ca760c582311fe09b1bade04b809cc0def872ed20fef046556a55343480d", mixed},
		{"mixed-reordered", "f089ca760c582311fe09b1bade04b809cc0def872ed20fef046556a55343480d", reordered},
	} {
		t.Run(tc.name, func(t *testing.T) {
			receipt, err := receiptFor(actor, auth.Session{UserID: actor.String()}, LatestResolveRequest{Key: key, Acknowledgements: tc.acks})
			if err != nil || receipt == nil {
				t.Fatalf("receipt not derived: %v", err)
			}
			if got := hex.EncodeToString(receipt.digest[:]); receipt.actor != actor || got != digest {
				t.Fatalf("v1 actor/key digest changed: %s", got)
			}
			if got := hex.EncodeToString(receipt.fingerprint[:]); got != tc.fingerprint {
				t.Fatalf("v1 request fingerprint = %s, want %s", got, tc.fingerprint)
			}
		})
	}
}
