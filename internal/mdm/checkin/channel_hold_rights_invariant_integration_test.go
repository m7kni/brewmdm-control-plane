package checkin

import (
	"context"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/micromdm/nanomdm/mdm"
)

// channelRights counts the live and archived issued rights rows of a device
// channel's enrolments.
func channelRights(t *testing.T, harness *testdb.Harness, channel string) (live, archived int) {
	t.Helper()
	if err := harness.MigrationPool().QueryRow(context.Background(), `
		SELECT (SELECT count(*) FROM mdm_issued_access_rights r JOIN mdm_enrolments e ON e.id=r.enrolment_id WHERE e.device_channel_id=$1),
		       (SELECT count(*) FROM mdm_issued_access_rights_archive a JOIN mdm_enrolments e ON e.id=a.enrolment_id WHERE e.device_channel_id=$1)`, channel).Scan(&live, &archived); err != nil {
		t.Fatal(err)
	}
	return live, archived
}

// mdm.ReadDeviceChannelHold counts a live issued
// rights row on the channel as a completed TokenUpdate. That holds only
// because every non-ADE Authenticate deletes (archives) the channel's rights,
// so a live row was written by a TokenUpdate after the last Authenticate.
// The writer side is pinned by TestIssuedRightsWritersArePinned (internal/mdm).
// This pins the Authenticate side on each non-ADE Authenticate entry point
// that runs a transaction: an entry point that stops archiving fails here.
func TestEveryNonADEAuthenticateArchivesIssuedRights(t *testing.T) {
	t.Parallel()
	t.Run("production constructor over signed HTTP", func(t *testing.T) {
		graph := newOwnedCheckinGraph(t)
		h := graph.f.h
		ctx := t.Context()
		channel := "rights-invariant-" + uuid.NewString()
		requireSignedStatus(ctx, t, graph.transport, raceAuthenticate(channel), 200)
		requireSignedStatus(ctx, t, graph.transport, raceToken(t, channel, "first"), 200)
		if live, _ := channelRights(t, h, channel); live != 1 {
			t.Fatalf("after TokenUpdate live rights=%d, want 1", live)
		}
		// CheckOut leaves the rights row; the next profile's Authenticate must
		// archive it.
		requireSignedStatus(ctx, t, graph.transport, signedCheckOut(channel), 200)
		if live, _ := channelRights(t, h, channel); live != 1 {
			t.Fatalf("after CheckOut live rights=%d, want 1 (only Authenticate removes it)", live)
		}
		next, _ := issuedSignerTransport(t, h, graph.server)
		requireSignedStatus(ctx, t, next, raceAuthenticate(channel), 200)
		if live, archived := channelRights(t, h, channel); live != 0 || archived != 1 {
			t.Fatalf("after Authenticate live=%d archived=%d, want 0 and 1", live, archived)
		}
	})
	// PostgresService.AuthenticateWithCertificate on NewPostgresService is
	// covered by TestAuthenticateArchivesEveryDeviceChannelRightsRowAcrossReenrolment.
	t.Run("legacy Authenticate without a certificate", func(t *testing.T) {
		harness := rightsLifecycleDatabase(t)
		service := NewPostgresService(harness.ApplicationPool(), nil)
		service.RequireIssuedIdentity()
		device := mdm.Enrollment{UDID: "rights-invariant-legacy"}
		certificate := testIssuedCertificate(0x91)
		consumeIssuedIdentity(t, harness, certificate, 8191, 0x91)
		authenticateRightsIdentity(t, service, certificate, device)
		tokenUpdateRightsChannel(t, service, certificate, device)
		if live, _ := channelRights(t, harness, device.UDID); live != 1 {
			t.Fatalf("after TokenUpdate live rights=%d, want 1", live)
		}
		if err := service.Authenticate(context.Background(), &mdm.Authenticate{Enrollment: device}); err != nil {
			t.Fatal(err)
		}
		if live, archived := channelRights(t, harness, device.UDID); live != 0 || archived != 1 {
			t.Fatalf("after Authenticate live=%d archived=%d, want 0 and 1", live, archived)
		}
	})
}
