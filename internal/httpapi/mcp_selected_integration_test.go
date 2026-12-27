package httpapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/advisory"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
)

type mcpReply struct {
	Result struct {
		Tools             []struct{ Name string }
		StructuredContent json.RawMessage
		IsError           bool
		Content           []struct{ Text string }
	}
	Error *struct{ Code int }
}

func (f *readScopeFixture) mcpRequest(secret, name, args string) mcpReply {
	f.t.Helper()
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`
	if name != "" {
		body = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"` + name + `","arguments":` + args + `}}`
	}
	r := httptest.NewRequest(http.MethodPost, readScopeOrigin+"/api/v1/mcp", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Accept", "application/json, text/event-stream")
	r.Header.Set("Authorization", "Bearer "+secret)
	w := f.serve(r)
	var reply mcpReply
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &reply) != nil {
		f.t.Fatalf("MCP %q: HTTP %d", name, w.Code)
	}
	return reply
}

func (f *readScopeFixture) mcpRead(secret, name, args string, out any) {
	f.t.Helper()
	reply := f.mcpRequest(secret, name, args)
	result := reply.Result
	if reply.Error != nil || result.IsError || json.Unmarshal(result.StructuredContent, out) != nil || len(result.Content) != 1 || result.Content[0].Text != string(result.StructuredContent) {
		f.t.Fatalf("%s: expected matching structured and text results, got %+v", name, result.Content)
	}
	if strings.Contains(result.Content[0].Text, "withheld-") {
		f.t.Fatalf("%s exposed a masked field", name)
	}
}

func (f *readScopeFixture) mcpTools(secret string, want ...string) {
	f.t.Helper()
	reply := f.mcpRequest(secret, "", "")
	var got []string
	for _, tool := range reply.Result.Tools {
		got = append(got, tool.Name)
	}
	slices.Sort(got)
	slices.Sort(want)
	if reply.Error != nil || !slices.Equal(got, want) {
		f.t.Fatalf("tools = %v, want %v", got, want)
	}
}

func TestMCPSelectedReadsFollowMembership(t *testing.T) {
	t.Parallel()
	f := newReadScopeFixture(t, authz.Owner, true, apitoken.DefaultRateLimit, 1)
	f.seed()
	other := seedReadScopeDevice(f.ctx, t, f.h, f.owner.UserID, "withheld-other", time.Now().Add(-time.Hour))
	pool := f.h.ApplicationPool()
	// Only the first device has a finding. Keep the evidence unchanged while
	// moving device coverage, so a fleet-wide aggregate cannot pass this test.
	observation := uuid.New()
	exec := func(query string) {
		t.Helper()
		if _, err := pool.Exec(f.ctx, query, f.device, observation); err != nil {
			t.Fatal(err)
		}
	}
	exec(`WITH evidence AS (
		INSERT INTO homebrew_inventory_evidence_descriptors (device_id,evidence_digest,codec,raw_byte_length,created_at)
		VALUES ($1,decode('ff','hex'),'gzip',1,now()) RETURNING device_id,evidence_digest)
		INSERT INTO homebrew_inventory_observations (device_id,observation_id,collected_at,accepted_at,last_seen_collected_at,last_seen_accepted_at,agent_version,homebrew_version,content_hash,evidence_digest,became_current,projection_outcome)
		SELECT device_id,$2,now(),now(),now(),now(),'test','test','fixture',evidence_digest,true,'baseline' FROM evidence`)
	exec(`INSERT INTO device_homebrew_inventory_heads (device_id,observation_id,history_observation_id,collected_at,content_hash,catalogue_metadata,accepted_at)
		VALUES ($1,$2,$2,now(),'fixture','[]',now())`)
	exec(`INSERT INTO device_homebrew_inventory_current_packages (device_id,kind,tap_key,token,observation_id,first_observed_at,facts)
		VALUES ($1,'formula','homebrew/core','curl',$2,now(),'{"installed":[{"version":"1.0"}]}')`)
	answer := &findingAnswer{id: "OSV-A"}
	if _, err := advisory.NewService(pool, answer, answer).Refresh(f.ctx); err != nil {
		t.Fatal(err)
	}
	writer := groups.NewService(pool, groups.Limits{PageItems: 10, CursorUTF8Bytes: 1024, ResponseBytes: 1 << 20, NameUTF8Bytes: 128, DescriptionUTF8Bytes: 512, MaximumTargets: 10})
	created, err := writer.Create(f.ctx, groups.CreateInput{UserID: f.owner.UserID, SessionID: f.owner.ID, Name: "Selected devices", EndpointIDs: []string{f.device}, IdempotencyDigest: digestOf("create"), RequestFingerprint: digestOf("create request")})
	if err != nil {
		t.Fatal(err)
	}
	group := created.Group.ID
	minted, err := f.tokens.Mint(f.ctx, f.owner, apitoken.MintInput{Name: "Selected reads", ExpiresAt: time.Now().Add(time.Hour), Actions: []string{"fleet:read", "vulnerabilities:read"}, Scope: &apitoken.ActionScope{Kind: "groups", DeviceGroupIDs: []string{group}}})
	if err != nil {
		t.Fatal(err)
	}
	secret := minted.Secret
	f.mcpTools(secret, "list_devices", "get_device", "list_package_vulnerabilities")
	check := func(visible string) {
		t.Helper()
		var page scopedDevicePage
		f.mcpRead(secret, "list_devices", `{}`, &page)
		if page.Items == nil || page.NextCursor != nil || visible == "" && len(page.Items) != 0 || visible != "" && (len(page.Items) != 1 || page.Items[0].ID != visible) {
			t.Fatalf("visible %q: devices = %+v", visible, page)
		}
		for _, device := range []string{f.device, other} {
			args := `{"deviceId":"` + device + `"}`
			if device == visible {
				var detail scopedDeviceDetail
				f.mcpRead(secret, "get_device", args, &detail)
				if detail.ID != device {
					t.Fatalf("device = %q, want %q", detail.ID, device)
				}
			} else if r := f.mcpRequest(secret, "get_device", args).Result; !r.IsError || r.StructuredContent != nil || len(r.Content) != 1 || r.Content[0].Text != "Not found" {
				t.Fatalf("out-of-scope device was not hidden: %+v", r.Content)
			}
		}
		var findings scopedFindingPage
		f.mcpRead(secret, "list_package_vulnerabilities", `{}`, &findings)
		if visible == f.device {
			if len(findings.Items) != 1 || findings.Items[0].AdvisoryID != "OSV-A" || findings.Items[0].AffectedDevices != 1 {
				t.Fatalf("missing scoped finding: %+v", findings)
			}
		} else if findings.Items == nil || len(findings.Items) != 0 || findings.Truncated {
			t.Fatalf("hidden finding affected the page: %+v", findings)
		}
	}
	check(f.device)
	if _, err := writer.Revise(f.ctx, groups.ReviseInput{UserID: f.owner.UserID, SessionID: f.owner.ID, GroupID: group, Name: created.Group.Name, EndpointIDs: []string{other}, IdempotencyDigest: digestOf("revise"), RequestFingerprint: digestOf("revise request")}); err != nil {
		t.Fatal(err)
	}
	check(other)
	if err := writer.Delete(f.ctx, f.owner.UserID, f.owner.ID, group); err != nil {
		t.Fatal(err)
	}
	check("")
}

func TestMCPSelectedExactToolAdmission(t *testing.T) {
	t.Parallel()
	f := newReadScopeFixture(t, authz.Owner, true, apitoken.RateLimit{Requests: 1, Window: time.Minute}, 10)
	f.seed()
	mint := func(action string) string {
		t.Helper()
		minted, err := f.tokens.Mint(f.ctx, f.owner, apitoken.MintInput{Name: "Selected read", ExpiresAt: time.Now().Add(time.Hour), Actions: []string{action}, Scope: &apitoken.ActionScope{Kind: "fleet"}})
		if err != nil {
			t.Fatal(err)
		}
		return minted.Secret
	}
	fleet := mint("fleet:read")
	f.mcpTools(fleet, "list_devices", "get_device")
	for name, args := range map[string]string{"list_package_rollups": `{"kind":"formula"}`, "get_effective_policy": `{"deviceId":"` + f.device + `"}`, "list_package_vulnerabilities": `{}`} {
		if r := f.mcpRequest(fleet, name, args).Result; !r.IsError || r.StructuredContent != nil {
			t.Fatalf("fleet:read admitted %s", name)
		}
	}
	if r := f.mcpRequest(fleet, "install_package", `{}`); r.Error == nil || r.Error.Code != -32602 {
		t.Fatal("unregistered write tool was not rejected")
	}
	var devices scopedDevicePage
	f.mcpRead(fleet, "list_devices", `{}`, &devices)
	if len(devices.Items) != 1 || devices.Items[0].ID != f.device || f.get("/api/v1/devices", fleet).Code != http.StatusTooManyRequests {
		t.Fatal("selected tool did not read the device and spend the shared request budget")
	}
	policy := mint("policy:read")
	f.mcpTools(policy, "get_effective_policy")
	if r := f.mcpRequest(policy, "get_effective_policy", `{"deviceId":"`+uuid.NewString()+`"}`).Result; !r.IsError || len(r.Content) != 1 || r.Content[0].Text != "Not found" {
		t.Fatal("selected policy read did not reach the device lookup")
	}
	legacy := f.mint("fleet:read")
	f.mcpTools(legacy, "list_devices", "get_device", "list_package_rollups")
	var packages scopedPackagePage
	f.mcpRead(legacy, "list_package_rollups", `{"kind":"formula"}`, &packages)
	if len(packages.Items) != 1 || packages.Items[0].DevicesInstalled != 3 {
		t.Fatalf("legacy rollup changed: %+v", packages)
	}
}
