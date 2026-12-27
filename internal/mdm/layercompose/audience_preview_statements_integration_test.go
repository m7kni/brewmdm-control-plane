package layercompose

import (
	"crypto/sha256"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/micromdm/plist"
)

func TestProfileAudiencePreviewStatementCounts(t *testing.T) {
	t.Parallel()
	t.Run("group and mobile", func(t *testing.T) {
		h := layerHarness(t)
		ctx, pool := t.Context(), h.ApplicationPool()
		admin := layerSession(t, h, "admin")
		groupService := groups.NewService(pool, audiencePreviewGroupLimits())
		traced, trace := testdb.TraceQueries(t, pool, func(string) bool { return true })
		validator, err := profiles.NewValidator(1 << 20)
		if err != nil {
			t.Fatal(err)
		}
		authoring := NewAuthoring(traced, validator, nil, profiles.RoutingConfig{DeclarativeEnabled: true, ProfileHostReady: true})
		profileUUID := uuid.New()
		const identifier = "com.example.preview-wifi"
		raw, err := plist.Marshal(map[string]any{
			"PayloadType": "Configuration", "PayloadVersion": 1, "PayloadIdentifier": identifier, "PayloadUUID": profileUUID.String(),
			"PayloadContent": []any{map[string]any{"PayloadType": "com.apple.wifi.managed", "PayloadVersion": 1,
				"PayloadIdentifier": identifier + ".wifi", "PayloadUUID": uuid.NewString(), "SSID_STR": "fixture-network", "EncryptionType": "None"}},
		})
		if err != nil {
			t.Fatal(err)
		}
		profile, digest := uuid.New(), sha256.Sum256(raw)
		if _, err = pool.Exec(ctx, `WITH saved AS (
 INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,display_name,raw_profile,raw_sha256,payload_types,source)
 VALUES($1,$2,$3,'Preview Wi-Fi',$4,$5,ARRAY['com.apple.wifi.managed'],'raw_upload') RETURNING id,profile_identifier
) INSERT INTO mdm_profile_library_revisions(profile_id,profile_identifier,revision,reinstall)
SELECT id,profile_identifier,1,true FROM saved`, profile, identifier, profileUUID, raw, digest[:]); err != nil {
			t.Fatal(err)
		}
		groupRead := func(group uuid.UUID, want GroupProfilePreview) int {
			t.Helper()
			got, err := authoring.PreviewGroupProfile(ctx, admin, profile, group)
			if err != nil || got != want {
				t.Fatalf("group preview = %+v, %v; want %+v", got, err, want)
			}
			calls, _ := trace.Take()
			return calls
		}
		mobileRead := func(exclusion uuid.UUID, want StandingMobilePreview) int {
			t.Helper()
			got, err := authoring.PreviewStandingMobile(ctx, admin, profile, []uuid.UUID{exclusion})
			if err != nil || got != want {
				t.Fatalf("mobile preview = %+v, %v; want %+v", got, err, want)
			}
			calls, _ := trace.Take()
			return calls
		}

		phone := seedAudiencePreviewMobile(t, h, "iPhone", 8191)
		exclusion := createAudiencePreviewGroup(t, groupService, admin, "Preview one", phone)
		groupOne := groupRead(exclusion, GroupProfilePreview{IPhone: 1})
		mobileOne := mobileRead(exclusion, StandingMobilePreview{Excluded: 1})

		// An iPad with current declarative capability does not need the
		// InstallProfile right. An imperative phone without it is ineligible.
		pad := seedAudiencePreviewMobile(t, h, "iPad", 1)
		if _, err := pool.Exec(ctx, `UPDATE mdm_enrolments SET ddm_client_capabilities=$2 WHERE id=$1`, pad,
			[]byte(`{"supported-payloads":{"declarations":{"activations":["com.apple.activation.simple"],"configurations":["com.apple.configuration.legacy"]}}}`)); err != nil {
			t.Fatal(err)
		}
		layerCapabilityReport(ctx, t, h, pad)
		if _, err := pool.Exec(ctx, `INSERT INTO mdm_enrolment_declarative_state(enrolment_id,enabled_by) VALUES($1,'test')`, pad); err != nil {
			t.Fatal(err)
		}
		denied := seedAudiencePreviewMobile(t, h, "iPhone", 1)
		group := createAudiencePreviewGroup(t, groupService, admin, "Preview three", phone, pad, denied)
		if many := groupRead(group, GroupProfilePreview{IPhone: 1, IPad: 1, Ineligible: 1}); many != groupOne {
			t.Errorf("group preview statements grew with the audience: one=%d three=%d", groupOne, many)
		}
		if many := mobileRead(exclusion, StandingMobilePreview{Eligible: 1, Excluded: 1}); many != mobileOne {
			t.Errorf("mobile preview statements grew with the audience: one=%d three=%d", mobileOne, many)
		}
	})

	t.Run("removal audience reads", func(t *testing.T) {
		h := layerHarness(t)
		ctx, pool := t.Context(), h.ApplicationPool()
		admin := layerSession(t, h, "admin")
		groupService := groups.NewService(pool, audiencePreviewGroupLimits())
		macs := []uuid.UUID{layerEnrolment(t, h), layerEnrolment(t, h), layerEnrolment(t, h)}
		if _, err := pool.Exec(ctx, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) SELECT unnest($1::uuid[]),8191`, macs); err != nil {
			t.Fatal(err)
		}
		group := createAudiencePreviewGroup(t, groupService, admin, "Preview removals", macs...)
		v, err := profiles.NewValidator(1 << 20)
		if err != nil {
			t.Fatal(err)
		}
		authoring := NewAuthoring(pool, v, nil)
		if _, err := authoring.SetGroupPriority(ctx, admin, group, 20, "preview-removals-priority"); err != nil {
			t.Fatal(err)
		}
		for _, input := range []AssignmentInput{
			{SelectorKind: "group", GroupID: group, DisplayName: "Group profile", ProfileRaw: layerOpaqueProfile(t)},
			{SelectorKind: "all-devices", DisplayName: "Standing claim", AbsentKeys: []string{"opaque/profile/com.example.other"}},
		} {
			if _, err := authoring.Create(ctx, admin, input, input.SelectorKind+"-removals-preview"); err != nil {
				t.Fatal(err)
			}
		}
		worker := NewWorker(pool, profiles.NewPostgresStore(pool, audit.NewPostgresAppender()), nil)
		if err := worker.Tick(ctx); err != nil {
			t.Fatal(err)
		}
		// The removal service still reads claims per Mac. Count only the
		// route inputs, validation target and standing eligibility statements.
		traced, trace := testdb.TraceQueries(t, pool, func(sql string) bool {
			return strings.Contains(sql, "FROM mdm_enrolment_declarative_state WHERE enrolment_id=enrolment.id") ||
				strings.Contains(sql, "FROM mdm_enrolment_validation_target ") ||
				strings.Contains(sql, "FROM mdm_retired_profile_lineages retired WHERE retired.challenge_sha256=issued.challenge_sha256")
		})
		read := func(want int, keep []string) int {
			t.Helper()
			preview, err := groups.NewService(traced, audiencePreviewGroupLimits()).PreviewAppRemovals(ctx,
				groups.AppRemovalsInput{UserID: admin.UserID, SessionID: admin.ID, GroupID: group.String(), EnrolmentIDs: keep}, PreviewProfileRemovals)
			if err != nil || len(preview.Profiles) != 1 || preview.Profiles[0].Identifier != "com.example.legacy" || preview.Profiles[0].DeviceCount != want {
				t.Fatalf("removal preview = %+v, %v; want %d Macs losing the group profile", preview.Profiles, err, want)
			}
			calls, _ := trace.Take()
			return calls
		}
		one := read(1, []string{macs[1].String(), macs[2].String()})
		if many := read(3, []string{}); one != 3 || many != one {
			t.Errorf("removal audience statements: one=%d three=%d; want three in each preview", one, many)
		}
	})
}

func audiencePreviewGroupLimits() groups.Limits {
	return groups.Limits{PageItems: 10, CursorUTF8Bytes: 1024, ResponseBytes: 65536, NameUTF8Bytes: 128, DescriptionUTF8Bytes: 512, MaximumTargets: 10}
}

func createAudiencePreviewGroup(t *testing.T, service *groups.Service, admin auth.Session, name string, ids ...uuid.UUID) uuid.UUID {
	t.Helper()
	members := make([]string, 0, len(ids))
	for _, id := range ids {
		members = append(members, id.String())
	}
	key, fingerprint := sha256.Sum256([]byte("create "+name)), sha256.Sum256([]byte("members "+name))
	group, err := service.Create(t.Context(), groups.CreateInput{UserID: admin.UserID, SessionID: admin.ID, Name: name, EnrolmentIDs: members, IdempotencyDigest: key[:], RequestFingerprint: fingerprint[:]})
	if err != nil {
		t.Fatal(err)
	}
	return uuid.MustParse(group.Group.ID)
}

func seedAudiencePreviewMobile(t *testing.T, h *testdb.Harness, family string, rights int64) uuid.UUID {
	t.Helper()
	ctx, pool := t.Context(), h.ApplicationPool()
	id, channel := uuid.New(), "preview-"+uuid.NewString()
	// The preview reads the persisted lineage, not the DER bytes. These
	// synthetic bytes identify distinct fixture certificates only.
	cert := []byte("preview certificate " + channel)
	certificate, lineage := sha256.Sum256(cert), sha256.Sum256([]byte("preview issuance "+channel))
	for _, stmt := range []struct {
		query string
		args  []any
	}{
		{`INSERT INTO mdm_devices(device_channel_id,serial_number,model_identifier,operating_system,os_version,platform,model_family,authentication_generation)
 VALUES($1,$1,$2||'1','iOS','18.0','ios',$2,gen_random_uuid())`, []any{channel, family}},
		{`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally,supervised)
 VALUES($1,$2,$2,'device','com.apple.mgmt.test','magic','aa',true,1,true)`, []any{id, channel}},
		{`INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,$2)`, []any{id, rights}},
		{`INSERT INTO mdm_scep_challenges(digest,expires_at,consumed_at) VALUES($1,clock_timestamp()+interval '15 minutes',clock_timestamp())`, []any{lineage[:]}},
		{`INSERT INTO mdm_issued_profile_rights(challenge_sha256,rights_mask) VALUES($1,$2)`, []any{lineage[:], rights}},
		{`INSERT INTO mdm_scep_identities(certificate_sha256,certificate_der,device_channel_id,expires_at) VALUES($1,$2,$3,clock_timestamp()+interval '1 hour')`, []any{certificate[:], cert, channel}},
		{`INSERT INTO mdm_issued_profile_identities(certificate_sha256,challenge_sha256) VALUES($1,$2)`, []any{certificate[:], lineage[:]}},
		{`INSERT INTO mdm_certificate_auth_associations(device_channel_id,certificate_sha256) VALUES($1,$2)`, []any{channel, certificate[:]}},
	} {
		if _, err := pool.Exec(ctx, stmt.query, stmt.args...); err != nil {
			t.Fatal(err)
		}
	}
	return id
}
