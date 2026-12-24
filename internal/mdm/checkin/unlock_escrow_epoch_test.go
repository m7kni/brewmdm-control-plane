package checkin

import (
	"context"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/destructive"
)

// An UnlockToken belongs to the enrolment epoch whose TokenUpdate sent it.
// An epoch-starting Authenticate must remove the channel's unlock escrow in the
// transaction that rotates the authentication generation, exactly as it does
// for bootstrap escrow, so a later ClearPasscode can only ever be built from a
// token the current enrolment sent. A same-signer active
// retry is not a new epoch and keeps it (TestOwnedAuthenticateRawAndActualProducers).
func TestAuthenticateClearsUnlockEscrowWithTheEpoch(t *testing.T) {
	t.Parallel()
	graph := newOwnedCheckinGraph(t)
	f, transport := graph.f, graph.transport
	ctx, cancel := context.WithTimeout(f.ctx, 12*time.Second)
	defer cancel()
	owner := f.h.MigrationPool()
	if _, err := owner.Exec(ctx, `INSERT INTO mdm_devices(device_channel_id) VALUES($1)`, f.channel); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"unlock", "bootstrap"} {
		if _, err := owner.Exec(ctx, `INSERT INTO mdm_device_escrow(id,device_channel_id,token_kind,dek_generation,aad_version,nonce,ciphertext,tag) VALUES($1,$2,$3,1,1,decode(repeat('00',12),'hex'),'stale',decode(repeat('00',16),'hex'))`, escrowRecordID(kind, f.channel), f.channel, kind); err != nil {
			t.Fatal(err)
		}
	}
	requireSignedStatus(ctx, t, transport, raceAuthenticate(f.channel), 200)
	var rotated bool
	var unlock, bootstrap bool
	if err := f.pool.QueryRow(ctx, `SELECT d.authentication_generation IS NOT NULL,
 EXISTS(SELECT 1 FROM mdm_device_escrow WHERE device_channel_id=$1 AND token_kind='unlock'),
 EXISTS(SELECT 1 FROM mdm_device_escrow WHERE device_channel_id=$1 AND token_kind='bootstrap')
 FROM mdm_devices d WHERE d.device_channel_id=$1`, f.channel).Scan(&rotated, &unlock, &bootstrap); err != nil {
		t.Fatal(err)
	}
	if !rotated || bootstrap {
		t.Fatalf("Authenticate did not start a new epoch: generation=%t bootstrap=%t", rotated, bootstrap)
	}
	if unlock {
		t.Fatal("a stale UnlockToken survived Authenticate into the next enrolment epoch")
	}
	// The new epoch's own TokenUpdate escrows its token again.
	token := raceToken(t, f.channel, "epoch")
	token.UnlockToken = []byte("current-epoch-unlock")
	requireSignedStatus(ctx, t, transport, token, 200)
	if err := f.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_device_escrow WHERE device_channel_id=$1 AND token_kind='unlock' AND ciphertext<>'stale'::bytea)`, f.channel).Scan(&unlock); err != nil || !unlock {
		t.Fatalf("current epoch unlock escrow missing: %v", err)
	}
}

// ClearPasscode delivery reads the unlock escrow by the identity check-in
// writes it under; a drift would make every ClearPasscode park.
func TestUnlockEscrowRecordIDMatchesDestructiveMaterialiser(t *testing.T) {
	for _, channel := range []string{"00008030-001A2B3C4D5E6F70", "destructive-channel"} {
		if escrowRecordID("unlock", channel) != destructive.UnlockEscrowRecordID(channel) {
			t.Fatalf("unlock escrow identity drifted for %q", channel)
		}
	}
}
