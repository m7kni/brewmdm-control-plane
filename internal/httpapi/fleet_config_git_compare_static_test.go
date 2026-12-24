package httpapi

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/micromdm/plist"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/fleetclient"
	"github.com/m7kni/brewmdm-control-plane/internal/fleetconfig"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layercompose"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
)

// The comparison page reads static groups, and says which devices each one here
// would gain and lose.
func TestGitComparisonShowsStaticGroupMembers(t *testing.T) {
	t.Parallel()
	f := newFleetApplyFixture(t)
	pool := f.h.ApplicationPool()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	exec := func(query string, args ...any) {
		t.Helper()
		_, err := pool.Exec(f.ctx, query, args...)
		must(err)
	}
	for _, serial := range []string{"EXAMPLE-MAC-1", "EXAMPLE-MAC-2"} {
		id, observation := f.endpoint(), uuid.New()
		exec(`INSERT INTO device_fact_observations(id,device_id,collected_at,accepted_at,content_digest,facts) VALUES($1,$2,now(),now(),$3,jsonb_build_object('hardware',jsonb_build_object('serialNumber',$4::text)))`, observation, id, bytes.Repeat([]byte{0x44}, 32), serial)
		exec(`INSERT INTO device_fact_heads(device_id,observation_id,collected_at,accepted_at) VALUES($1,$2,now(),now())`, id, observation)
	}

	validator, err := profiles.NewValidator(1 << 20)
	must(err)
	library, err := profiles.NewService(profiles.NewPostgresStore(pool, audit.NewPostgresAppender()), validator)
	must(err)
	console := layercompose.NewAuthoring(pool, validator, nil)
	const identifier = "com.example.git-studio-wifi"
	profile, err := plist.Marshal(map[string]any{
		"PayloadType": "Configuration", "PayloadVersion": 1, "PayloadIdentifier": identifier,
		"PayloadUUID": uuid.NewString(), "PayloadDisplayName": "Studio Wi-Fi",
		"PayloadContent": []any{map[string]any{
			"PayloadType": "com.apple.wifi.managed", "PayloadVersion": 1, "PayloadIdentifier": identifier + ".payload",
			"PayloadUUID": uuid.NewString(), "SSID_STR": "Studio", "EncryptionType": "None",
		}},
	})
	must(err)
	_, err = library.Import(f.ctx, f.owner, profile, "git-compare-import-01")
	must(err)
	sum := sha256.Sum256(profile)

	source := &gitGroupsSource{commit: strings.Repeat("a", 40), files: map[string]string{}}
	for _, dir := range []string{"base", "environments/preprod", "environments/prod"} {
		for _, name := range []string{"groups", "ade-definitions", "profile-assignments"} {
			source.files[dir+"/"+name+".json"] = "[]"
		}
	}
	static := func(serials ...string) {
		source.files["base/static-groups.json"] = fmt.Sprintf(`[{"apiVersion":"config.brewmdm.io/v2","kind":"StaticGroup","key":"studio","desiredState":"present","spec":{"name":"Studio","layerPriority":20,"serialNumbers":["%s"]}}]`, strings.Join(serials, `","`))
	}
	static("EXAMPLE-MAC-1", "EXAMPLE-MAC-3")
	source.files["base/profile-assignments.json"] = fmt.Sprintf(`[{"apiVersion":"config.brewmdm.io/v2","kind":"ProfileAssignment","key":"studio-wifi","desiredState":"present","spec":{"groupKey":"studio","payloadIdentifier":%q,"revision":1,"contentDigest":%q}}]`, identifier, hex.EncodeToString(sum[:]))

	f.router = f.composeWith(false, func(config *RouterConfig) {
		config.FleetConfig.gitTransport = source
		config.FleetConfigApply.Service.UseProfileAssignments(console)
	})
	server := httptest.NewTLSServer(f.router)
	t.Cleanup(server.Close)
	client := func(token string) *fleetclient.Client {
		t.Helper()
		c, err := fleetclient.New(server.URL, token, server.Client().Transport)
		must(err)
		return c
	}
	for key, value := range map[string]string{"fleet.git.repository": `"example/config"`, "fleet.git.environment": `"preprod"`} {
		exec(`INSERT INTO runtime_settings(key,value,revision,updated_by_user_id,updated_by_session_id,updated_at) VALUES($1,$2::jsonb,1,$3,$4,now())`, key, value, f.owner.UserID, uuid.New())
	}

	// compare checks every row's action and returns the static group's members.
	compare := func(want map[string]string) *fleetconfig.PlanMembers {
		t.Helper()
		response := f.post("plan", f.plan.Secret, "", []byte(`{"repository":"example/config","ref":"main","environment":"preprod","layout":"portable"}`), nil)
		var view struct {
			Resources []struct {
				Key, Kind, Action string
				Members           *fleetconfig.PlanMembers
			} `json:"resources"`
		}
		if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &view) != nil {
			t.Fatalf("comparison = %d %s", response.Code, response.Body)
		}
		got := map[string]string{}
		var members *fleetconfig.PlanMembers
		for _, row := range view.Resources {
			got[row.Kind+" "+row.Key] = row.Action
			if row.Kind == "StaticGroup" {
				members = row.Members
			}
		}
		if !maps.Equal(got, want) || members == nil {
			t.Fatalf("comparison = %v %+v, want %v", got, members, want)
		}
		return members
	}
	check := func(got *fleetconfig.PlanMembers, joining, leaving, waiting []string) {
		t.Helper()
		if !slices.Equal(got.Joining, joining) || !slices.Equal(got.Leaving, leaving) || !slices.Equal(got.Waiting, waiting) {
			t.Fatalf("members = %+v, want joining %v leaving %v waiting %v", got, joining, leaving, waiting)
		}
	}

	// Nothing here yet: the group and its assignment would both be new.
	check(compare(map[string]string{"StaticGroup studio": "create", "ProfileAssignment studio-wifi": "create"}),
		[]string{"EXAMPLE-MAC-1"}, nil, []string{"EXAMPLE-MAC-3"})

	planner, applier := client(f.plan.Secret), client(f.apply.Secret)
	reviewed, err := planner.PlanGit(f.ctx)
	must(err)
	_, err = applier.Apply(f.ctx, reviewed, reviewed.Plan.PlanDigest, "git-compare-apply-0001")
	must(err)
	check(compare(map[string]string{"StaticGroup studio": "noop", "ProfileAssignment studio-wifi": "noop"}),
		nil, nil, []string{"EXAMPLE-MAC-3"})

	// The branch names another Mac: one joins and one leaves.
	static("EXAMPLE-MAC-2")
	check(compare(map[string]string{"StaticGroup studio": "update", "ProfileAssignment studio-wifi": "noop"}),
		[]string{"EXAMPLE-MAC-2"}, []string{"EXAMPLE-MAC-1"}, nil)
}
