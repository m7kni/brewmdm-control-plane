package enrolmentlife

import (
	"context"
	"errors"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrol"
	"github.com/micromdm/plist"
	"github.com/smallstep/pkcs7"
)

// The downloaded profile is composed for the named platform, the result names
// it, and the platform is part of the idempotent request: a replay naming the
// other platform is a conflict, never a receipt for a different profile.
func TestIssueComposesTheNamedPlatformAndBindsItToTheRequest(t *testing.T) {
	t.Parallel()
	h := lifecycleDatabase(t)
	ctx := context.Background()
	service, _ := issuanceService(t, h)
	for _, platform := range []enrol.Platform{enrol.PlatformMacOS, enrol.PlatformIOS, enrol.PlatformTVOS, enrol.PlatformVisionOS} {
		t.Run(string(platform), func(t *testing.T) {
			request := lifecycleOwner(t, h)
			request.Platform = platform
			issued, err := service.Issue(ctx, request)
			defer clear(issued.Profile)
			if err != nil || !issued.Valid() || issued.Platform != platform || issued.Delivery != "issued" {
				t.Fatalf("Issue(%s) = platform %q delivery %q valid %t err %v", platform, issued.Platform, issued.Delivery, issued.Valid(), err)
			}
			signed, err := pkcs7.Parse(issued.Profile)
			if err != nil {
				t.Fatal(err)
			}
			var document struct {
				PayloadContent []struct {
					PayloadType        string
					ServerCapabilities []string
				}
			}
			if err := plist.Unmarshal(signed.Content, &document); err != nil {
				t.Fatal(err)
			}
			var capabilities []string
			found := false
			for _, payload := range document.PayloadContent {
				if payload.PayloadType == "com.apple.mdm" {
					capabilities, found = payload.ServerCapabilities, true
				}
			}
			// macOS needs per-user connections; any other downloaded
			// profile has no user channel and advertises none.
			wantPerUser := platform == enrol.PlatformMacOS
			gotPerUser := false
			for _, capability := range capabilities {
				gotPerUser = gotPerUser || capability == "com.apple.mdm.per-user-connections"
			}
			if !found || gotPerUser != wantPerUser {
				t.Fatalf("%s ServerCapabilities = %v (found %t)", platform, capabilities, found)
			}
			replay, err := service.Issue(ctx, request)
			if err != nil || replay.Delivery != "not-reissued" || replay.Platform != platform || replay.Profile != nil {
				t.Fatalf("replay = %q/%q err %v", replay.Delivery, replay.Platform, err)
			}
			other := request
			other.Platform = enrol.PlatformIOS
			if platform == enrol.PlatformIOS {
				other.Platform = enrol.PlatformMacOS
			}
			if _, err := service.Issue(ctx, other); !errors.Is(err, ErrConflict) {
				t.Fatalf("replay naming %s = %v, want conflict", other.Platform, err)
			}
		})
	}
	unsupported := lifecycleOwner(t, h)
	for _, platform := range []enrol.Platform{"", "macos", "iPadOS", "audioOS", "watchOS"} {
		unsupported.Platform = platform
		if result, err := service.Issue(ctx, unsupported); !errors.Is(err, ErrUnavailable) || result.Profile != nil {
			t.Fatalf("Issue(platform %q) = %v", platform, err)
		}
	}
	var receipts int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_profile_issuance_receipts`).Scan(&receipts); err != nil || receipts != 4 {
		t.Fatalf("receipts = %d err %v, want only the four named issuances", receipts, err)
	}
}
