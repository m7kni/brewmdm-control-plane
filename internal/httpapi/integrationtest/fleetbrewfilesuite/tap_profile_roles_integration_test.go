package fleetbrewfilesuite

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/campaign"
	"github.com/m7kni/brewmdm-control-plane/internal/command"
	"github.com/m7kni/brewmdm-control-plane/internal/fleetconfig"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/benchmark"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deviceread"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layercompose"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/m7kni/brewmdm-control-plane/internal/schedule"
	"github.com/m7kni/brewmdm-control-plane/internal/tap"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
	"github.com/micromdm/plist"
)

var (
	tapTables     = []string{"tap_operations", "tap_operation_targets", "operations", "operation_targets", "operation_campaigns", "operation_schedules", "audit_events"}
	profileTables = []string{"mdm_profiles", "mdm_profile_library_revisions", "mdm_profile_assignments", "mdm_layer_assignments", "mdm_layer_assignment_revisions", "mdm_enrolment_queue", "mdm_declarations", "audit_events"}
)

// refusedWithout requires 403 from who and no change in the tables.
func (s *softwareRoles) refusedWithout(name string, tables []string, request softwareRequest, callers ...softwareCaller) {
	s.t.Helper()
	before := s.kit.snapshot(tables...)
	for _, who := range callers {
		if w := s.send(who, request); w.Code != http.StatusForbidden {
			s.t.Errorf("%s: %s got %d %s, want 403", name, who.name, w.Code, w.Body)
		}
	}
	s.kit.unchanged(before)
}

func (s *softwareRoles) accepted(name string, who softwareCaller, request softwareRequest, want int) *httptest.ResponseRecorder {
	s.t.Helper()
	w := s.send(who, request)
	if w.Code != want {
		s.t.Errorf("%s: %s got %d %s, want %d", name, who.name, w.Code, w.Body, want)
	}
	return w
}

func keyedJSON(path, body string) softwareRequest {
	return softwareRequest{path: path, contentType: "application/json", body: []byte(body), keyed: true}
}

// Only an Owner, an Admin or an Owner's agent credential can add a tap or point
// a known one elsewhere. An Operator still uses one that is set up.
func TestNewTapNeedsAdminOrOwner(t *testing.T) {
	t.Parallel()
	var schedules *schedule.Service
	kit := newAgentKit(t, func(kit *agentKit, config *httpapi.RouterConfig) {
		const bound = 1 << 20
		members := groups.NewService(kit.pool, groups.Limits{PageItems: 100, CursorUTF8Bytes: 4096, ResponseBytes: bound, NameUTF8Bytes: 256, DescriptionUTF8Bytes: 1024, MaximumTargets: 100})
		commands := command.NewStore(kit.pool)
		limits := schedule.Limits{PageItems: 50, CursorUTF8Bytes: 128, ResponseBytes: bound, MaximumTargets: 16, MaximumLeadSeconds: 86400, MaximumWindowSeconds: 86400}
		var err error
		if schedules, err = schedule.NewService(kit.pool, commands, members, limits, audit.NewPostgresAppender()); err != nil {
			t.Fatal(err)
		}
		recorder, err := tap.NewPostgresAuditRecorder(audit.NewPostgresAppender())
		if err != nil {
			t.Fatal(err)
		}
		taps, err := tap.NewAuthoringService(tap.NewStore(kit.pool, recorder, 16), members)
		if err != nil {
			t.Fatal(err)
		}
		config.OwnerOperations = &httpapi.OwnerOperationRoutesConfig{Sessions: kit.sessions, Service: httpapi.NewOwnerOperationServiceWithGroups(commands, 50, members), ExpectedOrigin: agentKitOrigin, IngressBytes: 4096, CursorUTF8Bytes: 128, PackageIdentityUTF8Bytes: 255, MaximumTargets: 16, ResponseBytes: bound}
		config.OwnerCampaigns = &httpapi.OwnerCampaignRoutesConfig{Sessions: kit.sessions, Service: httpapi.NewOwnerCampaignService(campaign.NewStore(kit.pool, commands), members), ExpectedOrigin: agentKitOrigin, IngressBytes: 4096, PackageIdentityUTF8Bytes: 255, MaximumTargets: 16, MaximumStages: 8, ResponseBytes: bound}
		config.OperationSchedules = &httpapi.OperationScheduleRoutesConfig{Sessions: kit.sessions, Service: schedules, ExpectedOrigin: agentKitOrigin, IngressBytes: 4096, Limits: limits}
		config.Taps = &httpapi.TapRoutesConfig{Sessions: kit.sessions, Reads: opsTapReads{}, Operations: taps, ExpectedOrigin: agentKitOrigin, IngressBytes: 4096, MaximumTargets: 16, ResponseBytes: bound}
	})
	s := newSoftwareRoles(t, &k1CatEnv{kit: kit})
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := kit.h.MigrationPool().Exec(kit.ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	sum := func(label string) []byte { value := sha256.Sum256([]byte(label)); return value[:] }

	// The Owner's policy trusts one tap, with Homebrew's default remote.
	policyTaps := []string{"back/tools", "pinned/tools", "policy/tools", "reusepolicy/tools"}
	open := protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Open, Allowed: []string{}, Required: []string{}, Prohibited: []string{}}
	payload, err := protocol.CanonicalizeEffectivePolicyPayloadV2(protocol.EffectivePolicyPayloadV2{SchemaRevision: "brewmdm.effective-policy/v2", Formulae: open, Casks: open, AllowedTaps: &policyTaps})
	if err != nil {
		t.Fatal(err)
	}
	publicKey := make([]byte, 65)
	publicKey[0] = 4
	exec("INSERT INTO policy_signing_roots(epoch,instance_id,public_key,public_key_fingerprint,wrapping_key_version,nonce,ciphertext,tag,state,created_at) SELECT 1,instance_id,$1,$2,1,$3,$4,$5,'active',clock_timestamp() FROM brewmdm_instance_identity WHERE singleton", publicKey, sum("root"), make([]byte, 12), make([]byte, 32), make([]byte, 16))
	exec("INSERT INTO policy_baselines(id,revision,activated_by_owner_user_id,activated_at,signing_epoch,canonical_payload,canonical_payload_digest) VALUES($1,1,$2,clock_timestamp(),1,$3,$4)", uuid.New(), kit.owner.UserID, payload, sum(string(payload)))
	exec("UPDATE policy_state SET current_baseline_revision=1,active_signing_epoch=1 WHERE singleton")
	exec("INSERT INTO policy_tap_trust_terms (baseline_revision, tap_identity, git_remote_url) VALUES (1,'pinned/tools','https://git.example.test/pinned/homebrew-tools')")
	mac := func() string {
		t.Helper()
		id := uuid.New()
		exec("INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix) VALUES($1,$2,'test','active',$3,clock_timestamp(),'macos','/opt/homebrew')", id, id.String(), kit.owner.UserID)
		exec("INSERT INTO device_keys(id,device_id,generation,public_key,status,created_at) VALUES($1,$2,1,$3,'active',clock_timestamp())", uuid.New(), id, []byte(uuid.NewString()))
		exec("INSERT INTO policy_effective_bundles(device_id,effective_revision,baseline_revision,signing_epoch,issued_at,canonical_payload_digest,authenticated_envelope_digest,transport,transport_digest) VALUES($1,1,1,1,clock_timestamp(),$2,$3,$4,$5)", id, sum("effective"+id.String()), sum("envelope"+id.String()), []byte("transport"), sum("transport"+id.String()))
		return id.String()
	}
	observed := func(tapKey string) string {
		t.Helper()
		id := uuid.MustParse(mac())
		observation, evidence := uuid.New(), sum("evidence"+id.String())
		exec("INSERT INTO homebrew_inventory_evidence_descriptors (device_id,evidence_digest,codec,raw_byte_length,created_at) VALUES ($1,$2,'gzip',1,clock_timestamp())", id, evidence)
		exec("INSERT INTO homebrew_inventory_observations (device_id,observation_id,collected_at,accepted_at,last_seen_collected_at,last_seen_accepted_at,agent_version,homebrew_version,content_hash,evidence_digest,became_current,projection_outcome) VALUES ($1,$2,clock_timestamp(),clock_timestamp(),clock_timestamp(),clock_timestamp(),'test','test',$3,$4,true,'baseline')", id, observation, "hash-"+id.String(), evidence)
		exec("INSERT INTO device_homebrew_inventory_heads (device_id,observation_id,history_observation_id,collected_at,content_hash,catalogue_metadata,accepted_at) VALUES ($1,$2,$2,clock_timestamp(),$3,'[]'::jsonb,clock_timestamp())", id, observation, "hash-"+id.String())
		exec("INSERT INTO device_homebrew_inventory_current_packages (device_id,kind,tap_key,token,observation_id,first_observed_at,facts) VALUES ($1,'formula',$3,'other',$2,clock_timestamp(),'{}'::jsonb)", id, observation, tapKey)
		return id.String()
	}
	github := func(name string) string { return "https://github.com/" + name + "/homebrew-tools" }
	addTap := func(name, remote, mac string) softwareRequest {
		return keyedJSON("/api/v1/tap-operations", fmt.Sprintf(`{"schemaVersion":1,"tap":{"name":%q,"gitRemoteURL":%q},"targetEndpointIds":[%q]}`, name, remote, mac))
	}
	// Each fixture Mac has one tap operation.
	setState := func(id, state string) {
		t.Helper()
		switch state {
		case "queued":
			return
		case "closed":
			exec(`UPDATE tap_operation_targets SET state='failed',terminal_at=clock_timestamp(),terminal_disposition='failed',closed_reason='requester-ended' WHERE endpoint_id=$1`, id)
			return
		}
		attempt := uuid.New()
		exec("INSERT INTO tap_operation_delivery_attempts(id,operation_id,endpoint_id,offer_digest,offer_json,state,offered_at,lease_expires_at) SELECT $1,operation_id,endpoint_id,$2,$3,'offered',clock_timestamp(),clock_timestamp()+interval '1 hour' FROM tap_operation_targets WHERE endpoint_id=$4", attempt, sum("offer"+id), []byte("offer"), id)
		if state == "succeeded" || state == "failed" {
			exec("UPDATE tap_operation_targets SET state=$3,current_delivery_attempt_id=$1,terminal_at=clock_timestamp(),terminal_disposition=$3 WHERE endpoint_id=$2", attempt, id, state)
			return
		}
		exec("UPDATE tap_operation_targets SET state=$3,current_delivery_attempt_id=$1 WHERE endpoint_id=$2", attempt, id, state)
	}
	added := func(who softwareCaller, name, remote string) string {
		t.Helper()
		id := mac()
		s.accepted("add a tap to a Mac", who, addTap(name, remote, id), http.StatusCreated)
		setState(id, "succeeded")
		return id
	}
	operation := func(kind, identity, mac string) softwareRequest {
		return keyedJSON("/api/v1/operations", fmt.Sprintf(`{"schemaVersion":1,"operation":{"kind":%q,"target":{"kind":"formula","identity":%q}},"targetEndpointIds":[%q]}`, kind, identity, mac))
	}
	// Each route that can start an install.
	installs := map[string]func(identity, mac string) softwareRequest{
		"operation": func(identity, mac string) softwareRequest { return operation("homebrew-install", identity, mac) },
		"campaign": func(identity, mac string) softwareRequest {
			return keyedJSON("/api/v1/operation-campaigns", fmt.Sprintf(`{"schemaVersion":1,"operation":{"kind":"homebrew-install","target":{"kind":"formula","identity":%q}},"targetEndpointIds":[%q],"cumulativeStageBasisPoints":[10000]}`, identity, mac))
		},
		"schedule": func(identity, mac string) softwareRequest {
			now := time.Now().UTC()
			return keyedJSON("/api/v1/operation-schedules", fmt.Sprintf(`{"schemaVersion":1,"operation":{"kind":"homebrew-install","target":{"kind":"formula","identity":%q}},"targetEndpointIds":[%q],"notBefore":%q,"notAfter":%q}`, identity, mac, now.Add(10*time.Minute).Format(time.RFC3339), now.Add(time.Hour).Format(time.RFC3339)))
		},
	}

	// Each probe gets its own name so an accepted request cannot affect the next one.
	movedTo := func(label string) string { return "https://git.example.test/" + label + "/homebrew-tools" }
	for _, state := range []string{"queued", "offered", "acknowledged", "running", "succeeded", "failed", "closed", "legacy"} {
		wantOld, wantNew := http.StatusForbidden, http.StatusCreated
		if state == "closed" {
			wantOld, wantNew = http.StatusCreated, http.StatusForbidden
		}
		for _, probe := range []string{"old", "install", "new"} {
			label := state + probe
			name, old, next := label+"/tools", github(label), movedTo(label)
			added(s.admin, name, old)
			id := mac()
			s.accepted("move "+label, s.admin, addTap(name, next, id), http.StatusCreated)
			if state == "legacy" {
				exec(`UPDATE tap_operations SET requires_software_manage=NULL WHERE id=(SELECT operation_id FROM tap_operation_targets WHERE endpoint_id=$1)`, id)
				setState(id, "failed")
			} else {
				setState(id, state)
			}
			switch probe {
			case "old":
				s.accepted(state+" move, reuse old", s.operator, addTap(name, old, mac()), wantOld)
			case "install":
				s.accepted(state+" move, install from old", s.operator, installs["operation"](name+"/jq", mac()), wantOld)
			case "new":
				s.accepted(state+" move, reuse new", s.operator, addTap(name, next, mac()), wantNew)
			}
		}
	}

	// A device failure does not undo the approval another Mac used.
	first := mac()
	s.accepted("approve source", s.admin, addTap("reuse/tools", github("reuse"), first), http.StatusCreated)
	added(s.operator, "reuse/tools", github("reuse"))
	setState(first, "failed")
	s.accepted("reuse after failure", s.operator, addTap("reuse/tools", github("reuse"), mac()), http.StatusCreated)
	s.accepted("install after failure", s.operator, installs["operation"]("reuse/tools/jq", mac()), http.StatusCreated)
	s.refusedWithout("move after failure", tapTables, addTap("reuse/tools", movedTo("reuse"), mac()), s.operator)

	// The latest request sets the address even when an Operator used the
	// address already trusted by policy.
	for label, who := range map[string]softwareCaller{"back": s.admin, "reusepolicy": s.operator} {
		name := label + "/tools"
		added(s.admin, name, movedTo(label))
		s.accepted("use policy address", who, addTap(name, github(label), mac()), http.StatusCreated)
		s.refusedWithout(who.name+" used the policy address, reuse custom address", tapTables, addTap(name, movedTo(label), mac()), s.operator)
	}

	// A policy can supply a custom tap. Homebrew still clones the default on a bare Mac.
	s.refusedWithout("install before custom tap arrived", tapTables, installs["operation"]("pinned/tools/jq", mac()), s.operator)
	pinned := mac()
	s.accepted("use the custom policy tap", s.operator, addTap("pinned/tools", movedTo("pinned"), pinned), http.StatusCreated)
	s.refusedWithout("a queued add is no receipt", tapTables, installs["operation"]("pinned/tools/jq", pinned), s.operator)
	setState(pinned, "succeeded")
	s.accepted("install where policy provided the custom tap", s.operator, installs["operation"]("pinned/tools/jq", pinned), http.StatusCreated)

	for label, who := range map[string]softwareCaller{"byowner": s.owner, "byadmin": s.admin, "byagent": s.agent} {
		name := label + "/tools"
		for route, install := range installs {
			s.refusedWithout("install from a new tap by "+route, tapTables, install(name+"/jq", mac()), s.operator, s.auditor)
			s.accepted("install from a new tap by "+route, who, install(name+"/jq", mac()), http.StatusCreated)
		}
		// One install does not set the tap up for other Macs.
		s.refusedWithout("add a tap", tapTables, addTap(name, github(label), mac()), s.operator, s.auditor)
		s.accepted("add a tap", who, addTap(name, github(label), mac()), http.StatusCreated)

		s.accepted("add a tap that is set up", s.operator, addTap(name, github(label), mac()), http.StatusCreated)
		s.refusedWithout("add a tap that is set up", tapTables, addTap(name, github(label), mac()), s.auditor)
		for route, install := range installs {
			s.accepted("install from a tap that is set up by "+route, s.operator, install(name+"/jq", mac()), http.StatusCreated)
		}

		moved := "https://git.example.test/" + label + "/homebrew-tools"
		before := added(who, name, github(label))
		s.refusedWithout("point a tap elsewhere", tapTables, addTap(name, moved, mac()), s.operator, s.auditor)
		s.accepted("point a tap elsewhere", who, addTap(name, moved, mac()), http.StatusCreated)
		s.accepted("add the moved tap", s.operator, addTap(name, moved, mac()), http.StatusCreated)
		s.refusedWithout("point a tap back", tapTables, addTap(name, github(label), mac()), s.operator, s.auditor)
		// Homebrew would clone the old address, which is no longer the one set up.
		// A Mac that once got the tap from there may have lost it since.
		after := added(who, name, moved)
		for route, install := range installs {
			s.refusedWithout("install from the old address by "+route, tapTables, install(name+"/jq", mac()), s.operator, s.auditor)
			s.refusedWithout("install where the old tap was added by "+route, tapTables, install(name+"/jq", before), s.operator, s.auditor)
			s.accepted("install where the moved tap was added by "+route, s.operator, install(name+"/jq", after), http.StatusCreated)
		}
	}

	// A previous writer left no record of the software.manage decision.
	// Its successful target still identifies the address that was set up.
	legacy := added(s.admin, "legacy/tools", github("legacy"))
	exec(`UPDATE tap_operations SET requires_software_manage=NULL WHERE tap_name='legacy/tools'`)
	s.accepted("reuse a legacy address on another Mac", s.operator, addTap("legacy/tools", github("legacy"), mac()), http.StatusCreated)
	changed := "https://git.example.test/legacy/homebrew-tools"
	s.accepted("move a legacy tap", s.admin, addTap("legacy/tools", changed, mac()), http.StatusCreated)
	s.refusedWithout("use a legacy result after the address changed", tapTables, installs["operation"]("legacy/tools/jq", legacy), s.operator)

	// A closed request supplies neither a fleet address nor device evidence.
	closed := mac()
	s.accepted("request a tap before access ends", s.admin, addTap("closed/tools", github("closed"), closed), http.StatusCreated)
	exec(`UPDATE tap_operation_targets SET state='failed',terminal_at=clock_timestamp(),terminal_disposition='failed',closed_reason='requester-ended' WHERE endpoint_id=$1`, closed)
	s.refusedWithout("reuse a closed tap", tapTables, addTap("closed/tools", github("closed"), mac()), s.operator)
	s.refusedWithout("install from a closed tap", tapTables, installs["operation"]("closed/tools/jq", closed), s.operator)

	// A tap in the Owner's policy, and one Homebrew provides, are set up.
	s.accepted("add a policy tap", s.operator, addTap("policy/tools", github("policy"), mac()), http.StatusCreated)
	for route, install := range installs {
		s.accepted("install from a policy tap by "+route, s.operator, install("policy/tools/jq", mac()), http.StatusCreated)
		s.accepted("install from Homebrew's own tap by "+route, s.operator, install("homebrew/core/jq", mac()), http.StatusCreated)
		s.accepted("install from a tap on the Mac by "+route, s.operator, install("present/tools/jq", observed("present/tools")), http.StatusCreated)
	}
	s.refusedWithout("point a policy tap elsewhere", tapTables, addTap("policy/tools", "https://git.example.test/policy/homebrew-tools", mac()), s.operator, s.auditor)
	for _, kind := range []string{"homebrew-upgrade", "homebrew-uninstall"} {
		s.accepted(kind+" adds no tap", s.operator, operation(kind, "unknown/tools/jq", mac()), http.StatusCreated)
	}

	// A schedule checks again when it runs. The tap moved in between, so
	// Homebrew's default is no longer the address that an Admin set up.
	due := func(w *httptest.ResponseRecorder) (string, string) {
		t.Helper()
		var created struct{ Schedule struct{ ID string } }
		kit.decode(w, &created)
		exec("UPDATE operation_schedules SET not_before=clock_timestamp()-interval '1 second' WHERE id=$1", created.Schedule.ID)
		if worked, err := schedules.RunNextDue(kit.ctx); err != nil || !worked {
			t.Fatalf("RunNextDue() = %t, %v", worked, err)
		}
		var state, reason string
		if err := kit.pool.QueryRow(kit.ctx, "SELECT state,COALESCE(terminal_reason,'') FROM operation_schedules WHERE id=$1", created.Schedule.ID).Scan(&state, &reason); err != nil {
			t.Fatal(err)
		}
		return state, reason
	}
	s.accepted("add a tap", s.admin, addTap("later/tools", github("later"), mac()), http.StatusCreated)
	if state, reason := due(s.accepted("schedule", s.operator, installs["schedule"]("later/tools/jq", mac()), http.StatusCreated)); state != "materialized" {
		t.Fatalf("schedule from a tap that is set up ended %s %s", state, reason)
	}
	moved := s.accepted("schedule", s.operator, installs["schedule"]("later/tools/jq", mac()), http.StatusCreated)
	s.accepted("point a tap elsewhere", s.admin, addTap("later/tools", "https://git.example.test/later/homebrew-tools", mac()), http.StatusCreated)
	if state, reason := due(moved); state != "failed" || reason != "creator-authority-unavailable" {
		t.Fatalf("schedule from a moved tap ended %s %s", state, reason)
	}

	// Issue #84 AC3: a custom role with software.manage + fleet.read alone adds
	// and changes taps directly without operations.create, but cannot install or
	// schedule. A custom role with both software.manage and operations.create
	// introduces taps on installs and schedules only while fleet-wide.
	tapManager := s.custom("custom tap manager", authz.FleetRead, authz.SoftwareManage)
	customSoftware := s.custom("custom software manager", authz.FleetRead, authz.SoftwareManage, authz.OperationsRead, authz.OperationsCreate)
	scopedSoftware := s.custom("scoped software manager", authz.FleetRead, authz.SoftwareManage, authz.OperationsRead, authz.OperationsCreate)
	s.limitToGroup(scopedSoftware.user, uuid.Nil)

	const directTap = "customtap/tools"
	s.refusedWithout("scoped custom manager cannot add a tap", tapTables, addTap(directTap, github("customtap"), mac()), scopedSoftware)
	s.accepted("custom tap manager adds a new tap without operations.create", tapManager, addTap(directTap, github("customtap"), mac()), http.StatusCreated)
	s.accepted("custom tap manager changes a tap without operations.create", tapManager, addTap(directTap, movedTo("customtap"), mac()), http.StatusCreated)
	for route, install := range installs {
		s.refusedWithout("custom tap manager without operations.create cannot install by "+route, tapTables, install(directTap+"/jq", mac()), tapManager)
		s.refusedWithout("scoped custom manager cannot install from a new tap by "+route, tapTables, install("scopednew/tools/jq", mac()), scopedSoftware)
		s.accepted("custom software manager installs from a new tap by "+route, customSoftware, install("customnew"+route+"/tools/jq", mac()), http.StatusCreated)
	}
	customSched := s.accepted("custom software manager schedules an install from a new tap", customSoftware, installs["schedule"]("customsched/tools/jq", mac()), http.StatusCreated)
	if state, reason := due(customSched); state != "materialized" {
		t.Fatalf("fleet-wide custom software manager schedule ended %s %s", state, reason)
	}
	customScopedLater := s.accepted("custom software manager schedules an install before being scoped", customSoftware, installs["schedule"]("customlater/tools/jq", mac()), http.StatusCreated)
	s.limitToGroup(customSoftware.user, uuid.Nil)
	if state, reason := due(customScopedLater); state != "failed" || reason != "creator-authority-unavailable" {
		t.Fatalf("schedule whose custom creator was later limited to a group ended %s %s", state, reason)
	}
}

type profileFixture struct {
	identifier string
	extra      map[string]any
	payloads   []map[string]any
}

func (f profileFixture) raw(t *testing.T) string {
	t.Helper()
	content := []any{}
	for i, payload := range f.payloads {
		item := map[string]any{"PayloadVersion": 1, "PayloadIdentifier": fmt.Sprintf("%s.%d", f.identifier, i), "PayloadUUID": uuid.NewString()}
		for key, value := range payload {
			item[key] = value
		}
		content = append(content, item)
	}
	root := map[string]any{"PayloadType": "Configuration", "PayloadVersion": 1, "PayloadIdentifier": f.identifier, "PayloadUUID": uuid.NewString(), "PayloadDisplayName": "Fixture", "PayloadScope": "System", "PayloadContent": content}
	for key, value := range f.extra {
		root[key] = value
	}
	raw, err := plist.Marshal(root)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(raw)
}

// Only an Owner, an Admin or their agent credential can add or replace a
// custom profile. Recognised settings follow operations.create, including
// typed preferences, form-shaped restores and layered saves.
func TestCustomProfileNeedsAdminOrOwner(t *testing.T) {
	t.Parallel()
	kit := newAgentKit(t, func(kit *agentKit, config *httpapi.RouterConfig) {
		kit.withGroups(config)
		const bytes = 1 << 16
		validator, err := profiles.NewValidator(bytes)
		if err != nil {
			t.Fatal(err)
		}
		service, err := profiles.NewService(profiles.NewPostgresStore(kit.pool, audit.NewPostgresAppender(), profiles.RoutingConfig{DeclarativeEnabled: true, ProfileHostReady: true, ProfileOrigin: "https://profiles.example.test"}), validator)
		if err != nil {
			t.Fatal(err)
		}
		authoring := layercompose.NewAuthoring(kit.pool, validator, nil)
		service.SetLayerAdapter(authoring)
		correlation, err := deviceread.NewService(kit.pool, deviceread.ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 100)
		if err != nil {
			t.Fatal(err)
		}
		declarations := declarative.NewOperatorService(kit.pool, audit.NewPostgresAppender(), false, "https://assets.example.test")
		config.MDMProfiles = &httpapi.MDMProfileRoutesConfig{Sessions: kit.sessions, Service: service, ExpectedOrigin: agentKitOrigin, UploadBytes: bytes}
		config.MDMLayer = &httpapi.MDMLayerRoutesConfig{Sessions: kit.sessions, Authoring: authoring, Correlation: correlation, Control: layercompose.NewControlWriter(kit.pool), ExpectedOrigin: agentKitOrigin, UploadBytes: bytes, PageItems: 100}
		config.MDMDeclarations = &httpapi.MDMDeclarationRoutesConfig{Sessions: kit.sessions, Authority: declarations, Service: declarations, ExpectedOrigin: agentKitOrigin}
	})
	s := newSoftwareRoles(t, &k1CatEnv{kit: kit, queue: mdmcommand.NewPostgresQueue(kit.pool)})
	mac := s.declarativeMac()
	// An optional install needs a Mac that reports support for it.
	offers := s.declarativeMac()
	const interactive = `'{supported-payloads,declarations,configurations}','["com.apple.configuration.legacy.interactive"]'`
	for _, statement := range []string{
		`UPDATE mdm_devices SET os_version='27.0' WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`,
		`UPDATE mdm_enrolments SET supervised=true,ddm_client_capabilities=jsonb_set(ddm_client_capabilities::jsonb,` + interactive + `) WHERE id=$1`,
		`UPDATE mdm_declaration_status_facts SET value=jsonb_set(value::jsonb,` + interactive + `) WHERE enrolment_id=$1 AND status_item='management.client-capabilities'`,
	} {
		if _, err := kit.h.MigrationPool().Exec(kit.ctx, statement, offers); err != nil {
			t.Fatal(err)
		}
	}

	dock := map[string]any{"PayloadType": "com.apple.dock", "autohide": true}
	finder := map[string]any{"PayloadType": "com.apple.finder", "ProhibitBurn": true}
	form := func(id string) profileFixture {
		return profileFixture{identifier: id, payloads: []map[string]any{dock}}
	}
	custom := func(id string) profileFixture {
		return profileFixture{identifier: id, payloads: []map[string]any{dock, finder}}
	}
	upload := func(f profileFixture) softwareRequest {
		return keyedJSON("/api/v1/mdm/profiles", fmt.Sprintf(`{"enrolmentId":%q,"profile":%q}`, mac, f.raw(t)))
	}
	customSoftware := s.custom("custom software manager", authz.FleetRead, authz.SoftwareManage, authz.OperationsRead, authz.OperationsCreate)
	step := func(name string, who softwareCaller, request softwareRequest, want int) *httptest.ResponseRecorder {
		t.Helper()
		s.refusedWithout(name, profileTables, request, s.operator, s.auditor, customSoftware)
		return s.accepted(name, who, request, want)
	}
	preferences := func(identifier, label string) softwareRequest {
		return keyedJSON("/api/v1/mdm/profile-editors/custom-preferences", fmt.Sprintf(`{"enrolmentId":%q,"displayName":"Fixture","profileIdentifier":%q,"domain":"com.example.preferences.%s","values":{"Enabled":true}}`, mac, identifier, label))
	}
	restore := func(label string, fixture profileFixture) softwareRequest {
		t.Helper()
		backup, err := json.Marshal(map[string]any{"apiVersion": fleetconfig.APIVersion, "kind": "MDMProfile", "key": "fixture-" + label, "desiredState": "present", "spec": map[string]any{"name": "Fixture", "mobileconfig": fixture.raw(t)}})
		if err != nil {
			t.Fatal(err)
		}
		return keyedJSON("/api/v1/mdm/profiles/restore/"+mac.String(), string(backup))
	}
	assignFile := func(fixture profileFixture) softwareRequest {
		return keyedJSON("/api/v1/mdm/layer-assignments", fmt.Sprintf(`{"authoringKind":"profile","selector":{"kind":"device","enrolmentId":%q},"displayName":"Fixture","claim":{"profile":{"rawBase64":%q}}}`, mac, fixture.raw(t)))
	}
	reviseFile := func(path string, fixture profileFixture) softwareRequest {
		return keyedJSON(path, fmt.Sprintf(`{"claim":{"profile":{"rawBase64":%q}}}`, fixture.raw(t)))
	}
	group := kit.group("Profile target")
	if w := kit.console(http.MethodPut, "/api/v1/mdm/device-groups/"+group+"/layer-priority", `{"priority":10}`, "profile-roles-priority-1"); w.Code != http.StatusOK {
		t.Fatalf("priority: %d %s", w.Code, w.Body)
	}

	for label, who := range map[string]softwareCaller{"owner": s.owner, "admin": s.admin, "agent": s.agent} {
		id := func(name string) string { return "com.example." + label + "." + name }

		// The library takes files, whatever they hold.
		var library, replaced struct {
			ProfileID string `json:"profileId"`
		}
		kit.decode(step("import to the library", who, keyedJSON("/api/v1/mdm/profiles", fmt.Sprintf(`{"profile":%q}`, form(id("library")).raw(t))), http.StatusCreated), &library)
		kit.decode(step("replace a library profile", who, keyedJSON("/api/v1/mdm/profiles/library/"+library.ProfileID+"/revisions", fmt.Sprintf(`{"profile":%q,"expectedRevision":1,"reinstall":false}`, form(id("library")).raw(t))), http.StatusCreated), &replaced)

		// An upload to a Mac adds the profile and assigns it in one request.
		step("upload several payloads", who, upload(custom(id("several"))), http.StatusAccepted)
		step("upload another profile key", who, upload(profileFixture{identifier: id("key"), extra: map[string]any{"PayloadRemovalDisallowed": true}, payloads: []map[string]any{dock}}), http.StatusAccepted)
		step("upload a third-party domain", who, upload(profileFixture{identifier: id("domain"), payloads: []map[string]any{{"PayloadType": "com.example.tool", "Enabled": true}}}), http.StatusAccepted)
		step("upload managed preferences", who, upload(profileFixture{identifier: id("managed"), payloads: []map[string]any{{"PayloadType": "com.apple.ManagedClient.preferences", "PayloadContent": map[string]any{"com.example.tool": map[string]any{"Forced": []any{map[string]any{"mcx_preference_settings": map[string]any{"Enabled": true}}}}}}}}), http.StatusAccepted)
		step("replace a custom profile with a file", who, upload(custom(id("several"))), http.StatusAccepted)
		step("replace a custom profile from a form", who, upload(form(id("several"))), http.StatusAccepted)
		step("offer an optional profile", who, keyedJSON("/api/v1/mdm/profiles", fmt.Sprintf(`{"enrolmentId":%q,"profile":%q,"presentation":"interactive","visibleName":"Fixture"}`, offers, form(id("optional")).raw(t))), http.StatusAccepted)
		step("replace custom content with typed preferences", who, preferences(id("managed"), label), http.StatusAccepted)
		step("restore a custom profile", who, restore(label, custom(id("restored"))), http.StatusAccepted)

		// A layer assignment can carry a file too.
		var layer struct {
			AssignmentID string `json:"assignmentId"`
		}
		kit.decode(step("assign a custom file", who, assignFile(custom(id("layer"))), http.StatusCreated), &layer)
		revisions := "/api/v1/mdm/layer-assignments/" + layer.AssignmentID + "/revisions"
		step("revise an assignment with a custom file", who, reviseFile(revisions, custom(id("layer"))), http.StatusAccepted)

		// An Operator assigns, moves and removes what is there.
		assign := keyedJSON("/api/v1/mdm/layer-assignments", fmt.Sprintf(`{"authoringKind":"profile","selector":{"kind":"group","groupId":%q},"displayName":"Fixture","claim":{"libraryProfileId":%q}}`, group, library.ProfileID))
		s.refusedWithout("assign a library profile", profileTables, assign, s.auditor)
		var assigned struct {
			AssignmentID string `json:"assignmentId"`
		}
		kit.decode(s.accepted("assign a library profile", s.operator, assign, http.StatusCreated), &assigned)
		assignedRevisions := "/api/v1/mdm/layer-assignments/" + assigned.AssignmentID + "/revisions"
		s.accepted("move to another revision", s.operator, keyedJSON(assignedRevisions, fmt.Sprintf(`{"claim":{"libraryProfileId":%q},"expectedRevision":1}`, replaced.ProfileID)), http.StatusAccepted)
		s.accepted("retract an assignment", s.operator, keyedJSON(assignedRevisions, `{"state":"retracted","expectedRevision":2}`), http.StatusAccepted)
		s.accepted("retract an assigned file", s.operator, keyedJSON(revisions, `{"state":"retracted"}`), http.StatusAccepted)
		s.accepted("remove a custom profile", s.operator, keyedJSON("/api/v1/mdm/profiles/removals", fmt.Sprintf(`{"enrolmentId":%q,"payloadIdentifier":%q}`, mac, id("key"))), http.StatusAccepted)
	}

	// The same routes accept settings-form content from operations.create
	// callers. Use distinct destinations so one success cannot mask another.
	for label, who := range map[string]softwareCaller{"owner": s.owner, "admin": s.admin, "agent": s.agent, "operator": s.operator, "custom": customSoftware} {
		id := "com.example.settings." + label
		save := func(name string, request softwareRequest, want int) *httptest.ResponseRecorder {
			t.Helper()
			s.refusedWithout(name, profileTables, request, s.auditor)
			return s.accepted(name, who, request, want)
		}
		save("save typed preferences", preferences(id+".preferences", "settings."+label), http.StatusAccepted)
		save("restore a form", restore("settings-"+label, form(id+".restored")), http.StatusAccepted)
		var layer struct {
			AssignmentID string `json:"assignmentId"`
		}
		kit.decode(save("assign a form", assignFile(form(id+".layer")), http.StatusCreated), &layer)
		revisions := "/api/v1/mdm/layer-assignments/" + layer.AssignmentID + "/revisions"
		save("revise a form", reviseFile(revisions, form(id+".layer")), http.StatusAccepted)
		save("retract a form", keyedJSON(revisions, `{"state":"retracted"}`), http.StatusAccepted)
	}

	// The console assigns a benchmark that BrewMDM ships by sending its bytes.
	releases, _ := benchmark.Published()
	shipped, err := releases[0].Revision.Profile(releases[0].Title)
	if err != nil {
		t.Fatal(err)
	}
	benchmarkTo := func(targetGroup string, raw []byte) softwareRequest {
		return keyedJSON("/api/v1/mdm/layer-assignments", fmt.Sprintf(`{"authoringKind":"profile","selector":{"kind":"group","groupId":%q},"displayName":"Fixture","claim":{"profile":{"rawBase64":%q}}}`, targetGroup, base64.StdEncoding.EncodeToString(raw)))
	}
	customGroup := kit.group("Profile target custom")
	if w := kit.console(http.MethodPut, "/api/v1/mdm/device-groups/"+customGroup+"/layer-priority", `{"priority":20}`, "profile-roles-priority-2"); w.Code != http.StatusOK {
		t.Fatalf("custom priority: %d %s", w.Code, w.Body)
	}
	s.accepted("assign a shipped benchmark", s.operator, benchmarkTo(group, shipped), http.StatusCreated)
	s.accepted("custom software manager assigns a shipped benchmark", customSoftware, benchmarkTo(customGroup, shipped), http.StatusCreated)
	s.refusedWithout("assign an edited benchmark", profileTables, benchmarkTo(group, append(shipped, '\n')), s.operator, s.auditor, customSoftware)

	s.accepted("save a settings form", s.operator, upload(form("com.example.form")), http.StatusAccepted)
	s.accepted("save a settings form again", s.operator, upload(form("com.example.form")), http.StatusAccepted)
	s.accepted("custom software manager saves a settings form", customSoftware, upload(form("com.example.form.custom")), http.StatusAccepted)
	s.refusedWithout("save a settings form", profileTables, upload(form("com.example.form")), s.auditor)

	// The agent's trust profile stays, for any role. An Owner may ask a Mac to
	// remove another profile that nothing here assigned.
	removal := func(identifier string) softwareRequest {
		return keyedJSON("/api/v1/mdm/profiles/removals", fmt.Sprintf(`{"enrolmentId":%q,"payloadIdentifier":%q}`, mac, identifier))
	}
	for _, identifier := range []string{"app.brewmdm.agent-trust", "App.BrewMDM.Agent-Trust"} {
		s.refusedWithout("remove "+identifier, profileTables, removal(identifier), s.owner, s.admin, s.operator, s.auditor, s.agent)
	}
	s.accepted("remove an unassigned profile", s.owner, removal("com.example.unassigned"), http.StatusAccepted)

	// A declaration cannot carry a profile, for any role.
	before := kit.snapshot(profileTables...)
	for _, kind := range []string{"com.apple.configuration.legacy", "com.apple.configuration.legacy.interactive"} {
		for _, who := range []softwareCaller{s.owner, s.admin, s.operator, s.agent} {
			if w := s.send(who, s.declaration("configuration", kind, "com.example.legacy", `{"ProfileURL":"https://profiles.example.test/fixture.mobileconfig","VisibleName":"Fixture"}`, mac, nil)); w.Code < http.StatusBadRequest {
				t.Errorf("declare %s: %s got %d, want a refusal", kind, who.name, w.Code)
			}
		}
	}
	kit.unchanged(before)
}
