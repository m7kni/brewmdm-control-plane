package devicemeta

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"
)

func TestDirectoryUserReadsPageFromAPersonToTheirDevices(t *testing.T) {
	t.Parallel()
	harness := startDeviceMetadataSchema(t)
	ctx := context.Background()
	session := seedDeviceMetadataSession(ctx, t, harness, "operator")
	service := newDeviceMetadataService(t, harness)
	for _, name := range []string{"alice", "bob", "carol"} {
		seedDirectoryUser(ctx, t, harness, name+"-subject", name+"@example.test")
	}
	assign := func(device, name string) {
		t.Helper()
		if _, err := service.SetDirectoryAssignment(ctx, session, device, uuid.NewString(), DirectoryInput{Action: DirectoryActionAssign, UserName: name + "@example.test"}); err != nil {
			t.Fatalf("assign %s = %v", name, err)
		}
	}
	devices := map[string]bool{}
	endpoint := func() string {
		t.Helper()
		id := uuid.NewString()
		if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,authority_version,created_at,platform,homebrew_prefix) VALUES($1,$2,'test','active',$3,1,clock_timestamp(),'macos','/opt/homebrew')`, id, "Directory test Mac "+id, session.UserID); err != nil {
			t.Fatalf("seed endpoint: %v", err)
		}
		return id
	}
	for range 3 {
		device := endpoint()
		devices[device] = true
		assign(device, "alice")
	}
	for _, name := range []string{"bob", "carol"} {
		assign(endpoint(), name)
	}

	first, err := service.ListDirectoryUsers(ctx, session, PageInput{})
	if err != nil || len(first.Items) != 2 || first.NextCursor == nil || *first.Items[0].UserName != "alice@example.test" || first.Items[0].CurrentDevices != 3 {
		t.Fatalf("first page = %#v, %v", first, err)
	}
	second, err := service.ListDirectoryUsers(ctx, session, PageInput{Cursor: *first.NextCursor})
	if err != nil || len(second.Items) != 1 || second.NextCursor != nil || *second.Items[0].UserName != "carol@example.test" {
		t.Fatalf("second page = %#v, %v", second, err)
	}
	if _, err := service.ListDirectoryUsers(ctx, session, PageInput{Search: "carol", Cursor: *first.NextCursor}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("a cursor of another search = %v, want ErrInvalidInput", err)
	}

	alice := first.Items[0].ID
	seen := map[string]bool{}
	page, err := service.ListDirectoryUserDevices(ctx, session, alice, PageInput{})
	if err != nil || page.User.ID != alice || len(page.Items) != 2 || page.NextCursor == nil {
		t.Fatalf("devices = %#v, %v", page, err)
	}
	cursor := *page.NextCursor
	last, err := service.ListDirectoryUserDevices(ctx, session, alice, PageInput{Cursor: cursor})
	if err != nil || len(last.Items) != 1 || last.NextCursor != nil {
		t.Fatalf("last devices = %#v, %v", last, err)
	}
	for _, item := range append(page.Items, last.Items...) {
		seen[item.DeviceID] = true
	}
	if len(seen) != len(devices) {
		t.Fatalf("pages named %d devices, want %d", len(seen), len(devices))
	}
	for device := range devices {
		if !seen[device] {
			t.Fatalf("device %s is on no page", device)
		}
	}
	if _, err := service.ListDirectoryUserDevices(ctx, session, first.Items[1].ID, PageInput{Cursor: cursor}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("a cursor of another person = %v, want ErrInvalidInput", err)
	}
}

func TestDirectoryUserReadsNeedAuthorityAndAKnownPerson(t *testing.T) {
	t.Parallel()
	harness := startDeviceMetadataSchema(t)
	ctx := context.Background()
	session := seedDeviceMetadataSession(ctx, t, harness, "auditor")
	service := newDeviceMetadataService(t, harness)
	if page, err := service.ListDirectoryUsers(ctx, session, PageInput{}); err != nil || len(page.Items) != 0 || page.Items == nil {
		t.Fatalf("an empty directory = %#v, %v; want no one", page, err)
	}
	if _, err := service.ListDirectoryUserDevices(ctx, session, uuid.NewString(), PageInput{}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("an unknown person = %v, want ErrNotFound", err)
	}
	if _, err := service.ListDirectoryUserDevices(ctx, session, "alice", PageInput{}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("a malformed person = %v, want ErrInvalidInput", err)
	}
	stranger := session
	stranger.ID = uuid.NewString()
	if _, err := service.ListDirectoryUsers(ctx, stranger, PageInput{}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("list without a session = %v, want ErrForbidden", err)
	}
	if _, err := service.ListDirectoryUserDevices(ctx, stranger, uuid.NewString(), PageInput{}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("read without a session = %v, want ErrForbidden", err)
	}
}
