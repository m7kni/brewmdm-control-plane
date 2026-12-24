package cohort

import (
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/google/uuid"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layerread"
	protocolruntime "github.com/m7kni/brewmdm-protocol/go/protocol"
)

func TestAllDevicesAssignmentRequiresAnExplicitInclude(t *testing.T) {
	t.Parallel()
	s, _, owner, request, enrolment := publicationFixture(t)
	request.Workloads[0].Roles = nil
	request.Workloads[0].Exceptions = map[string]bool{enrolment.String(): false}
	if _, err := s.Preview(t.Context(), owner, request); !errors.Is(err, ErrInvalid) {
		t.Fatalf("an exclusion without an explicit include must not mean everyone else: %v", err)
	}
}

func TestAllDevicesAssignmentKeepsPlatformRoleAndExclusions(t *testing.T) {
	t.Parallel()
	s, h, owner, request, included := publicationFixture(t)
	ctx := t.Context()
	s.WithMaterializer(Materializer{Declarations: declarative.NewPostgresEngine(h.ApplicationPool(), false)})
	excluded := additionalRoleTarget(t, h, owner, "server")
	exception := additionalRoleTarget(t, h, owner, "server")
	otherRole := additionalRoleTarget(t, h, owner, "laptop")
	mobile := uuid.New()
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version,authentication_generation)VALUES($1,'ios','iPhone','iOS','27.0',$2)`, mobile.String(), uuid.New()); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally,supervised)VALUES($1,$2,$2,'device','com.apple.mgmt.synthetic','magic','aa',true,1,true)`, mobile, mobile.String()); err != nil {
		t.Fatal(err)
	}
	choices, err := s.Choices(ctx, owner)
	if err != nil {
		t.Fatal(err)
	}
	const all = "all-macos-devices"
	var found bool
	for _, group := range choices.Groups {
		if group.ID == all && group.Name == "All devices (macOS)" {
			found = true
		}
	}
	if !found || len(choices.Workloads) != 0 {
		t.Fatalf("built-in target should be offered but not assigned: %+v", choices)
	}

	var endpoint string
	if err = h.ApplicationPool().QueryRow(ctx, `SELECT c.agent_device_id::text FROM mdm_agent_device_correlations c JOIN mdm_enrolments e USING(device_channel_id) WHERE e.id=$1`, excluded).Scan(&endpoint); err != nil {
		t.Fatal(err)
	}
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	manager := groups.NewService(h.ApplicationPool(), groups.Limits{PageItems: limits.PageItems, CursorUTF8Bytes: limits.CursorUTF8Bytes, ResponseBytes: limits.ResponseBytes, NameUTF8Bytes: limits.DeviceGroupNameUTF8Bytes, DescriptionUTF8Bytes: limits.DeviceGroupDescriptionUTF8Bytes, MaximumTargets: protocolruntime.OperationCommandOperationTargets})
	digest := sha256.Sum256([]byte("Excluded pilot ring"))
	group, err := manager.Create(ctx, groups.CreateInput{UserID: owner.UserID, SessionID: owner.ID, Name: "Excluded pilot ring", EndpointIDs: []string{endpoint}, IdempotencyDigest: digest[:], RequestFingerprint: digest[:]})
	if err != nil {
		t.Fatal(err)
	}
	workload := &request.Workloads[0]
	workload.IncludeGroups = []string{all}
	workload.ExcludeGroups = []string{all}
	if _, err = s.Preview(ctx, owner, request); !errors.Is(err, ErrInvalid) {
		t.Fatalf("all devices cannot be an exclusion: %v", err)
	}
	workload.ExcludeGroups = []string{group.Group.ID}
	workload.Exceptions = map[string]bool{exception.String(): false}
	preview, err := s.Preview(ctx, owner, request)
	if err != nil || !preview.Publishable {
		t.Fatalf("preview=%+v err=%v", preview, err)
	}
	page, err := s.PreviewPage(ctx, owner, preview.ID, "")
	if err != nil || !page.Complete || len(page.Items) != 4 {
		t.Fatalf("preview page=%+v err=%v", page, err)
	}
	want := map[string]Class{included.String(): Included, excluded.String(): Excluded, exception.String(): Excluded, otherRole.String(): Excluded}
	for _, item := range page.Items {
		if want[item.EnrolmentID] != item.Class {
			t.Errorf("decision=%+v, want %s", item, want[item.EnrolmentID])
		}
	}
	if _, err = s.Publish(ctx, owner, preview.ID, ""); err != nil {
		t.Fatal(err)
	}
	if err = s.MaterialisePending(ctx); err != nil {
		t.Fatal(err)
	}
	read, err := layerread.NewService(h.ApplicationPool(), limits.PageItems)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []uuid.UUID{included, excluded, exception, otherRole, mobile} {
		view, err := read.Configuration(ctx, owner, id.String())
		if err != nil {
			t.Fatal(err)
		}
		if id == included {
			if len(view.Intents) != 1 || view.Intents[0].SourceKind != "all-devices" {
				t.Errorf("included configuration source=%+v", view.Intents)
			}
		} else if len(view.Intents) != 0 {
			t.Errorf("out-of-scope configuration=%+v", view.Intents)
		}
	}
}
