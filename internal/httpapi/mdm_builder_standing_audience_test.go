package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/builderread"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestMDMBuilderLibraryStandingProfileUsesServedPayloads(t *testing.T) {
	t.Parallel()
	f := newStandingAudienceFixture(t)
	for _, tc := range []struct {
		name, pinned, latest string
		eligible             int64
	}{
		{"now-mac-only", "com.apple.wifi.managed", "com.apple.loginwindow", 1},
		{"now-cross-platform", "com.apple.loginwindow", "com.apple.wifi.managed", 3},
	} {
		identifier := "com.example." + tc.name
		old, current := uuid.New(), uuid.New()
		for i, revision := range []struct {
			id      uuid.UUID
			payload string
		}{{old, tc.pinned}, {current, tc.latest}} {
			f.exec(`INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,raw_profile,raw_sha256,payload_types,source)
VALUES($1,$2,$3,$4,sha256($4),ARRAY[$5::text],'raw_upload')`, revision.id, identifier, uuid.New(), []byte(identifier+revision.payload), revision.payload)
			f.exec(`INSERT INTO mdm_profile_library_revisions(profile_id,profile_identifier,revision,reinstall,author_user_id)
VALUES($1,$2,$3,true,$4)`, revision.id, identifier, i+1, f.reader.session.UserID)
		}
		f.stand("profile", old, nil, nil)
		t.Run(tc.name, func(t *testing.T) {
			f.expectTargets(t, current, targetsRead{Total: tc.eligible, Warn: tc.eligible}, "supported")
		})
	}
}

func TestMDMBuilderLibraryStandingDeclarationUsesManifestEligibility(t *testing.T) {
	t.Parallel()
	f := newStandingAudienceFixture(t)
	for _, tc := range []struct {
		name, class, kind, payload string
		scope                      any
		platform                   string
		eligible                   int64
	}{
		{"mac-only", "configuration", "com.apple.configuration.screensharing.connection", `{"ConnectionUUID":"66666666-6666-4666-8666-666666666666","DisplayName":"Fixture screen","HostName":"screen.example.test","DisplayConfiguration":{"DisplayType":"Virtual1"}}`, nil, "supported", 1},
		{"all-supported", "activation", "com.apple.activation.simple", `{"StandardConfigurations":[]}`, nil, "supported", 4},
		{"apple-tv", "activation", "com.apple.activation.simple", `{"StandardConfigurations":[]}`, "tvos", "tvos", 1},
	} {
		declaration, revision := uuid.New(), uuid.New()
		f.exec(`INSERT INTO mdm_declarations(id,declaration_class,declaration_type,identifier) VALUES($1,$2,$3,$4)`, declaration, tc.class, tc.kind, "com.example."+tc.name)
		f.exec(`INSERT INTO mdm_declaration_revisions(id,declaration_id,payload) VALUES($1,$2,$3::jsonb)`, revision, declaration, tc.payload)
		f.exec(`UPDATE mdm_declarations SET current_revision_id=$1 WHERE id=$2`, revision, declaration)
		assignment := f.stand("native-declaration", nil, revision, tc.scope)
		if tc.name == "mac-only" {
			// A formerly eligible standing-owned row does not prove that the
			// current payload can reach this iPad.
			f.exec(`INSERT INTO mdm_declaration_assignments(id,declaration_id,enrolment_id,standing_assignment_id)
VALUES($1,$2,$3,$4)`, uuid.New(), declaration, f.tablet, assignment)
		}
		t.Run(tc.name, func(t *testing.T) {
			f.expectTargets(t, declaration, targetsRead{Total: tc.eligible, Warn: tc.eligible}, tc.platform)
		})
	}
}

func TestScopedSearchUsesStandingDeclarationAudience(t *testing.T) {
	t.Parallel()
	f := newStandingAudienceFixture(t)
	ctx, pool := t.Context(), f.h.ApplicationPool()
	owner := seedProfileScopeActor(ctx, t, f.h, "owner", nil)
	router, _ := buildFullProfileScopeRouter(t, pool)
	declaration, revision := uuid.New(), uuid.New()
	f.exec(`INSERT INTO mdm_declarations(id,declaration_class,declaration_type,identifier) VALUES($1,'activation','com.apple.activation.simple','com.example.standing-search')`, declaration)
	f.exec(`INSERT INTO mdm_declaration_revisions(id,declaration_id,payload) VALUES($1,$2,'{"StandardConfigurations":[]}'::jsonb)`, revision, declaration)
	f.exec(`UPDATE mdm_declarations SET current_revision_id=$1 WHERE id=$2`, revision, declaration)
	assignment := f.stand("native-declaration", nil, revision, "macos")
	// The Mac is eligible but not yet materialised. The tablet has a stale row.
	f.exec(`INSERT INTO mdm_declaration_assignments(id,declaration_id,enrolment_id,standing_assignment_id) VALUES($1,$2,$3,$4)`, uuid.New(), declaration, f.tablet, assignment)
	for _, tc := range []struct {
		name    string
		device  uuid.UUID
		visible bool
	}{{"Mac", f.reader.enrolment, true}, {"Tablet", f.tablet, false}} {
		reader := seedProfileScopeActor(ctx, t, f.h, "auditor", nil)
		group := seedProfileScopeGroup(ctx, t, pool, owner.session.UserID, tc.name, 0, tc.device)
		scopeActorToGroups(ctx, t, pool, owner.session.UserID, reader, group)
		list := sendProfileScopeHTTP(router, reader, http.MethodGet, mdmBuilderLibraryPath, "")
		search := sendProfileScopeHTTP(router, reader, http.MethodPost, mdmBuilderLibraryPath+"/search", `{"search":"standing-search"}`)
		for operation, rec := range map[string]*httptest.ResponseRecorder{"library": list, "search": search} {
			var page struct {
				Items []struct {
					ID string `json:"id"`
				} `json:"items"`
			}
			if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &page) != nil || page.Items == nil {
				t.Fatalf("%s %s response: %d %s", tc.name, operation, rec.Code, rec.Body)
			}
			if tc.visible && (len(page.Items) != 1 || page.Items[0].ID != declaration.String()) || !tc.visible && len(page.Items) != 0 {
				t.Errorf("%s %s results = %+v, want declaration visible=%t", tc.name, operation, page.Items, tc.visible)
			}
		}
	}
	var onlyTarget uuid.UUID
	if err := pool.QueryRow(ctx, `SELECT enrolment_id FROM mdm_declaration_assignments WHERE declaration_id=$1 AND (SELECT count(*) FROM mdm_declaration_assignments WHERE declaration_id=$1)=1`, declaration).Scan(&onlyTarget); err != nil || onlyTarget != f.tablet {
		t.Fatalf("read changed materialised targets: %v, %v", onlyTarget, err)
	}
}

type standingAudienceFixture struct {
	h      *testdb.Harness
	reader mountedSyncIdentity
	tablet uuid.UUID
	exec   func(string, ...any)
	read   func(mountedSyncIdentity, string, func(*http.Request)) (int, string)
}

func newStandingAudienceFixture(t *testing.T) standingAudienceFixture {
	t.Helper()
	h := startMDMDeclarationSyncHarness(t)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	t.Cleanup(cancel)
	pool := h.ApplicationPool()
	reader := seedDeclarationsReader(ctx, t, h, 0, "auditor")
	phone := seedDeclarationsReader(ctx, t, h, 1, "auditor")
	tablet := seedDeclarationsReader(ctx, t, h, 2, "auditor")
	tv := seedDeclarationsReader(ctx, t, h, 3, "auditor")
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	for _, device := range []struct {
		id                   uuid.UUID
		platform, family, os string
	}{{phone.enrolment, "ios", "iPhone", "iOS"}, {tablet.enrolment, "ios", "iPad", "iOS"}, {tv.enrolment, "tvos", "Apple TV", "tvOS"}} {
		exec(`UPDATE mdm_devices d SET platform=$2,model_family=$3,operating_system=$4
FROM mdm_enrolments e WHERE d.device_channel_id=e.device_channel_id AND e.id=$1`, device.id, device.platform, device.family, device.os)
	}
	return standingAudienceFixture{h: h, reader: reader, tablet: tablet.enrolment, exec: exec, read: builderReadServerHTTP(t, pool)}
}

func (f standingAudienceFixture) stand(kind string, profile, revision, platform any) uuid.UUID {
	id := uuid.New()
	// Both rows must commit together due to the deferred current revision FK.
	f.exec(`WITH assignment AS (
 INSERT INTO mdm_layer_assignments(id,authoring_kind,selector_kind,selector_platform,display_name,current_revision,created_by_user_id,created_at)
 VALUES($1,$2,'all-devices',$3,'Fixture standing assignment',1,$4,now()) RETURNING id)
INSERT INTO mdm_layer_assignment_revisions(assignment_id,revision,state,profile_id,declaration_revision_id,actor_user_id,actor_session_id,idempotency_digest,request_fingerprint,created_at)
 SELECT id,1,'claim',$5::uuid,$6::uuid,$4::uuid,$7::uuid,sha256(uuid_send(id)),sha256(''::bytea),now() FROM assignment`, id, kind, platform, f.reader.session.UserID, profile, revision, f.reader.session.ID)
	return id
}

func (f standingAudienceFixture) expectTargets(t *testing.T, id uuid.UUID, want targetsRead, platform string) {
	t.Helper()
	for _, exact := range []bool{false, true} {
		status, body := f.read(f.reader, mdmBuilderLibraryPath, func(request *http.Request) {
			if exact {
				request.URL.RawQuery = "configurationId=" + id.String()
			}
		})
		var response libraryRead
		if status != http.StatusOK || json.Unmarshal([]byte(body), &response) != nil {
			t.Fatalf("exact=%t: library returned %d: %.300s", exact, status, body)
		}
		index := slices.IndexFunc(response.Items, func(item libraryItemRead) bool { return item.ID == id.String() })
		if index < 0 {
			t.Fatalf("exact=%t: item %s absent", exact, id)
		}
		item := response.Items[index]
		if item.Targets != want || item.Worst != builderread.StatusWarn || !slices.Equal(item.StandingPlatforms, []string{platform}) {
			t.Errorf("exact=%t: targets=%+v, status=%s, scopes=%v; want %+v, WARN, [%s]", exact, item.Targets, item.Worst, item.StandingPlatforms, want, platform)
		}
	}
}
