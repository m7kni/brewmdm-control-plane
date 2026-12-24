package cohort

import (
	"encoding/json"
	"fmt"
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	mdm "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/softwareupdate"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

func TestLatestIOSPublishesOnlyForEligibleDevicesAndReadsStatus(t *testing.T) {
	t.Parallel()
	s, h, owner, _, _ := publicationFixture(t)
	ctx := t.Context()
	pool := h.ApplicationPool()
	latest, err := softwareupdate.NewLatestOwner(pool, s)
	if err != nil {
		t.Fatal(err)
	}
	const mobileRole = "ios"
	intent := softwareupdate.LatestSetRequest{Role: mobileRole, Intent: softwareupdate.LatestIntent{DelayDays: 2, DeadlineTime: "17:00:00"}}
	if _, err := latest.Set(ctx, owner, intent); err != nil {
		t.Fatalf("set the iPhone and iPad intent: %v", err)
	}

	engine := declarative.NewPostgresEngine(pool, false).WithStatusSubscriptionsEnabled(true)
	s.WithMaterializer(Materializer{Declarations: engine})
	deviceRequests := map[uuid.UUID]declarative.Request{}
	seed := func(family, product, version string, supervised, ddm bool) uuid.UUID {
		t.Helper()
		id, channel := uuid.New(), "mobile-update-"+uuid.NewString()
		if _, err := pool.Exec(ctx, `INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version,authentication_generation) VALUES($1,'ios',$2,'iOS',$3,$4)`, channel, family, version, uuid.New()); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally,supervised) VALUES($1,$2,$2,'device','com.apple.mgmt.synthetic','magic','aa',true,1,$3)`, id, channel, supervised); err != nil {
			t.Fatal(err)
		}
		if !ddm {
			return id
		}
		if _, err := pool.Exec(ctx, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, id); err != nil {
			t.Fatal(err)
		}
		if err := engine.Enable(ctx, id, "ios-update-test"); err != nil {
			t.Fatal(err)
		}
		report := fmt.Sprintf(`{"StatusItems":{"device.model.identifier":%q,"device.operating-system.version":%q,"device.operating-system.build-version":"26A111","management.client-capabilities":{"supported-payloads":{"declarations":{"activations":["com.apple.activation.simple"],"configurations":["com.apple.configuration.softwareupdate.enforcement.specific"]}}}},"Errors":[]}`, product, version)
		request := declarative.Request{
			EnrolmentID:          id,
			Channel:              mdm.EnrolmentChannel{NormalisedID: channel, DeviceChannelID: channel, Type: "device"},
			SignerCertificateDER: seedStatusSigner(t, h, channel),
		}
		deviceRequests[id] = request
		request.Endpoint, request.Data = "status", []byte(report)
		if _, err := engine.Serve(ctx, request); err != nil {
			t.Fatal(err)
		}
		return id
	}
	phone := seed("iPhone", "iPhone99,1", "27.0", true, true)
	tablet := seed("iPad", "iPad99,1", "27.0", true, true)
	unsupervised := seed("iPad", "iPad99,1", "27.0", false, false)
	old := seed("iPhone", "iPhone99,1", "16.0", true, false)
	noDDM := seed("iPhone", "iPhone99,1", "27.0", true, false)
	// A device read in a set gets the generation and refusal it gets alone.
	missing := uuid.New()
	mobiles := []uuid.UUID{phone, tablet, unsupervised, old, noDDM, missing}
	if err := store.WithTx(ctx, pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		sets, err := readIOSUpdateTargets(ctx, tx, mobiles)
		if err != nil {
			return err
		}
		for _, id := range mobiles {
			generation, refusal, err := readIOSUpdateTarget(ctx, tx, id)
			if err != nil {
				return err
			}
			if alone := (iosTarget{generation: generation, refusal: refusal}); sets[id] != alone || (refusal == "") != (id == phone || id == tablet) {
				t.Errorf("mobile targets differ: %+v in a set, %+v alone", sets[id], alone)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	const raw = `{"PublicAssetSets":{"macOS":[{"ProductVersion":"99.0","Build":"99A100","PostingDate":"2025-01-01","ExpirationDate":"2100-01-01","SupportedDevices":["J700AP"]}],"iOS":[{"ProductVersion":"27.1","Build":"27A100","PostingDate":"2025-01-01","ExpirationDate":"2100-01-01","SupportedDevices":["iPhone99,1","iPad99,1"]}]}}`
	snapshot := uuid.New()
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_software_update_catalogue_snapshots(id,source_url,response_status,content_type,body,body_sha256,parser_version,fetched_at) VALUES($1,$3,200,'application/json',$2,sha256($2::bytea),1,clock_timestamp())`, snapshot, []byte(raw), softwareupdate.CatalogueURL); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE mdm_software_update_catalogue_state state SET current_snapshot_id=snapshot.id,last_attempt_at=snapshot.fetched_at,last_success_at=snapshot.fetched_at,next_attempt_at=snapshot.fetched_at+interval '24 hours' FROM mdm_software_update_catalogue_snapshots snapshot WHERE snapshot.id=$1`, snapshot); err != nil {
		t.Fatal(err)
	}
	out, err := latest.Resolve(ctx, owner, softwareupdate.LatestResolveRequest{})
	if err != nil || len(out.Roles) != 1 || out.Roles[0].Outcome != "committed" || len(out.Roles[0].Groups) != 1 || len(out.Roles[0].HeldDevices) != 3 {
		t.Fatalf("resolve mobile intent: %+v (%v)", out, err)
	}
	for _, held := range out.Roles[0].HeldDevices {
		if held.Reason != "update-ineligible" || held.Detail == "" {
			t.Fatalf("refusal is missing its eligibility reason: %+v", held)
		}
	}
	// A stored resolution must not override loss of supervision at publication.
	if _, err := h.AdminPool().Exec(ctx, `UPDATE mdm_enrolments SET supervised=false WHERE id=$1`, tablet); err != nil {
		t.Fatal(err)
	}
	refused, err := s.PrepareLatestPublication(ctx, owner, mobileRole, "27.1")
	if err != nil || refused.Preview.Publishable || refused.Preview.Counts.Unknown != 1 {
		t.Fatalf("a tablet that lost supervision did not block publication: %+v (%v)", refused.Preview, err)
	}
	if _, err := h.AdminPool().Exec(ctx, `UPDATE mdm_enrolments SET supervised=true WHERE id=$1`, tablet); err != nil {
		t.Fatal(err)
	}
	prepared, err := s.PrepareLatestPublication(ctx, owner, mobileRole, "27.1")
	if err != nil || !prepared.Preview.Publishable || prepared.Preview.Counts.Add != 2 || prepared.Target.ProductVersion != "27.1" {
		t.Fatalf("prepare the mobile target: %+v (%v)", prepared, err)
	}
	if _, err := s.Publish(ctx, owner, prepared.Preview.ID, ""); err != nil {
		t.Fatal(err)
	}
	if err := s.MaterialisePending(ctx); err != nil {
		t.Fatal(err)
	}
	var assigned []string
	if err := pool.QueryRow(ctx, `SELECT array_agg(enrolment_id::text ORDER BY enrolment_id) FROM mdm_declaration_assignments WHERE declaration_id=$1`, prepared.DeclarationID).Scan(&assigned); err != nil {
		t.Fatal(err)
	}
	if len(assigned) != 2 || !slices.Contains(assigned, phone.String()) || !slices.Contains(assigned, tablet.String()) {
		t.Fatalf("native enforcement assignments = %v, want only the eligible iPhone and iPad", assigned)
	}
	var identifier string
	if err := pool.QueryRow(ctx, `SELECT identifier FROM mdm_declarations WHERE id=$1`, prepared.DeclarationID).Scan(&identifier); err != nil {
		t.Fatal(err)
	}
	for _, id := range []uuid.UUID{phone, tablet} {
		request := deviceRequests[id]
		request.Endpoint = "declaration-items"
		response, err := engine.Serve(ctx, request)
		var manifest declarative.Manifest
		if err != nil || json.Unmarshal(response.Body, &manifest) != nil ||
			!slices.ContainsFunc(manifest.Declarations.Configurations, func(item declarative.Item) bool { return item.Identifier == identifier }) ||
			!slices.ContainsFunc(manifest.Declarations.Activations, func(item declarative.Item) bool { return item.Identifier == identifier+".activation" }) {
			t.Fatalf("mobile update and activation are not served together: %s (%v)", response.Body, err)
		}
		request.Endpoint = "declaration/activation/" + identifier + ".activation"
		response, err = engine.Serve(ctx, request)
		var activation struct {
			Payload struct{ StandardConfigurations []string }
		}
		if err != nil || json.Unmarshal(response.Body, &activation) != nil || !slices.Equal(activation.Payload.StandardConfigurations, []string{identifier}) {
			t.Fatalf("activation did not name the published configuration: %s (%v)", response.Body, err)
		}
	}
	view, err := s.UpdatePreview(ctx, owner)
	if err != nil {
		t.Fatal(err)
	}
	devices := map[string]softwareupdate.DeviceView{}
	for _, device := range view.Devices {
		devices[device.ID] = device
	}
	for _, id := range []uuid.UUID{phone, tablet} {
		device := devices[id.String()]
		if device.Role != mobileRole || device.OS.Version == nil || *device.OS.Version != "27.0" || device.Applicability.State != "applicable" || len(device.Targets) != 1 || device.Targets[0].TargetOSVersion != "27.1" {
			t.Fatalf("published mobile device status = %+v", device)
		}
	}
	for _, id := range []uuid.UUID{unsupervised, old, noDDM} {
		device := devices[id.String()]
		if device.Role != mobileRole || device.Enforcement.State != "none" || len(device.Targets) != 0 {
			t.Fatalf("ineligible mobile device status = %+v", device)
		}
	}
}
