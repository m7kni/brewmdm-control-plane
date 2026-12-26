package fleetbrewfilesuite

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appinstall"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/flatpkg/flatpkgtest"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

const (
	softwareApplications = "/api/v1/mdm/applications"
	softwareDeclarations = "/api/v1/mdm/declarations"
)

// softwareTables is everything a refused call could have changed.
var softwareTables = append([]string{"mdm_agent_package_deliveries", "mdm_declarations", "mdm_declaration_revisions", "mdm_declaration_assignments", "mdm_enrolment_queue", "mdm_remote_operation_receipts"}, k1CatTables...)

// softwareCaller is one signed-in role, or the Owner's agent credential.
type softwareCaller struct {
	name, user, secret string
	token, csrf        []byte
}

type softwareRequest struct {
	path, contentType string
	body              []byte
	keyed             bool
}

func softwareJSON(path, body string) softwareRequest {
	return softwareRequest{path: path, contentType: "application/json", body: []byte(body)}
}

type softwareRoles struct {
	*k1CatEnv
	t                                      *testing.T
	owner, admin, operator, auditor, agent softwareCaller
}

// newSoftwareRoles signs in one user of each role beside the kit's Owner.
func newSoftwareRoles(t *testing.T, env *k1CatEnv) *softwareRoles {
	t.Helper()
	kit := env.kit
	browser := func(role authz.Role) softwareCaller {
		session := seedAPITokenBrowserSession(kit.ctx, t, kit.h, role)
		token, csrf := sha256.Sum256([]byte("software-token:"+string(role))), sha256.Sum256([]byte("software-csrf:"+string(role)))
		tokenDigest, csrfDigest := profileRemovalHTTPDigest("brewmdm.session-token/v1", token[:]), profileRemovalHTTPDigest("brewmdm.session-csrf/v1", csrf[:])
		if _, err := kit.pool.Exec(kit.ctx, "UPDATE sessions SET token_digest=$2,csrf_digest=$3 WHERE id=$1", session.ID, tokenDigest[:], csrfDigest[:]); err != nil {
			t.Fatal(err)
		}
		return softwareCaller{name: string(role), user: session.UserID, token: token[:], csrf: csrf[:]}
	}
	return &softwareRoles{k1CatEnv: env, t: t,
		owner: softwareCaller{name: "owner", user: kit.owner.UserID, token: kit.session, csrf: kit.csrf},
		admin: browser(authz.Admin), operator: browser(authz.Operator), auditor: browser(authz.Auditor),
		agent: softwareCaller{name: "agent credential", user: kit.owner.UserID, secret: kit.grant.Secret}}
}

func (s *softwareRoles) custom(name string, caps ...authz.Capability) softwareCaller {
	s.t.Helper()
	kit := s.kit
	roleID, userID, sessionID := uuid.New(), uuid.New(), uuid.New()
	if _, err := kit.pool.Exec(kit.ctx, `INSERT INTO custom_roles(id,name,revision,created_by_user_id,created_at,updated_by_user_id,updated_at) VALUES($1,$2,1,$3,clock_timestamp(),$3,clock_timestamp())`, roleID, name+"-"+roleID.String()[:8], kit.owner.UserID); err != nil {
		s.t.Fatal(err)
	}
	for _, cap := range caps {
		if _, err := kit.pool.Exec(kit.ctx, `INSERT INTO custom_role_capabilities(role_id,capability) VALUES($1,$2)`, roleID, string(cap)); err != nil {
			s.t.Fatal(err)
		}
	}
	if _, err := kit.pool.Exec(kit.ctx, `INSERT INTO users(id,role,state,custom_role_id) VALUES($1,$2,'active',$3)`, userID, string(authz.Custom), roleID); err != nil {
		s.t.Fatal(err)
	}
	token, csrf := sha256.Sum256([]byte("software-custom-token:"+sessionID.String())), sha256.Sum256([]byte("software-custom-csrf:"+sessionID.String()))
	tokenDigest, csrfDigest := profileRemovalHTTPDigest("brewmdm.session-token/v1", token[:]), profileRemovalHTTPDigest("brewmdm.session-csrf/v1", csrf[:])
	var now time.Time
	if err := kit.pool.QueryRow(kit.ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		s.t.Fatal(err)
	}
	if _, err := kit.pool.Exec(kit.ctx, `INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,$5,$5,$6,$7)`, sessionID, userID, tokenDigest[:], csrfDigest[:], now, now.Add(time.Hour), now.Add(2*time.Hour)); err != nil {
		s.t.Fatal(err)
	}
	testdb.SignIn(kit.ctx, s.t, kit.pool, sessionID)
	return softwareCaller{name: name, user: userID.String(), token: token[:], csrf: csrf[:]}
}

func (s *softwareRoles) limitToGroup(userID string, groupID uuid.UUID) {
	s.t.Helper()
	if _, err := s.kit.h.MigrationPool().Exec(s.kit.ctx, `INSERT INTO user_device_group_scopes(user_id,set_by_user_id,set_at) VALUES($1,$2,clock_timestamp())`, userID, s.kit.owner.UserID); err != nil {
		s.t.Fatal(err)
	}
	if groupID != uuid.Nil {
		if _, err := s.kit.h.MigrationPool().Exec(s.kit.ctx, `INSERT INTO user_device_group_scope_groups(user_id,group_id) VALUES($1,$2)`, userID, groupID); err != nil {
			s.t.Fatal(err)
		}
	}
}

func (s *softwareRoles) refusedCallers(name string, request softwareRequest, callers ...softwareCaller) {
	s.t.Helper()
	before := s.kit.snapshot(softwareTables...)
	for _, who := range callers {
		if w := s.send(who, request); w.Code != http.StatusForbidden {
			s.t.Errorf("%s: %s got %d %s, want 403", name, who.name, w.Code, w.Body)
		}
	}
	s.kit.unchanged(before)
}

func (s *softwareRoles) send(who softwareCaller, request softwareRequest) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, request.path, bytes.NewReader(request.body))
	r.Header.Set("Content-Type", request.contentType)
	if request.keyed {
		r.Header.Set("Idempotency-Key", "software-roles-"+uuid.NewString())
	}
	if who.secret != "" {
		r.Header.Set("Authorization", "Bearer "+who.secret)
		return s.kit.serve(r)
	}
	addBrowserSessionCredentials(r, who.token, who.csrf)
	r.Header.Set("Origin", agentKitOrigin)
	r.Header.Set("Sec-Fetch-Mode", "cors")
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	return s.kit.serve(r)
}

// refused requires 403 and no effect for the roles without the authority.
func (s *softwareRoles) refused(name string, request softwareRequest) {
	s.t.Helper()
	before := s.kit.snapshot(softwareTables...)
	for _, who := range []softwareCaller{s.operator, s.auditor} {
		if w := s.send(who, request); w.Code != http.StatusForbidden {
			s.t.Errorf("%s: %s got %d %s, want 403", name, who.name, w.Code, w.Body)
		}
	}
	s.kit.unchanged(before)
}

// allowed requires the status and one audit event naming who as its actor.
func (s *softwareRoles) allowed(name string, who softwareCaller, request softwareRequest, want int, event string) *httptest.ResponseRecorder {
	s.t.Helper()
	const events = `SELECT count(*) FROM audit_events WHERE event_type=$1 AND actor_user_id=$2`
	before := k1CatCount(s.t, s.kit, events, event, who.user)
	w := s.send(who, request)
	if w.Code != want {
		s.t.Fatalf("%s: %s got %d %s, want %d", name, who.name, w.Code, w.Body, want)
	}
	if after := k1CatCount(s.t, s.kit, events, event, who.user); after != before+1 {
		s.t.Fatalf("%s: %s left %d new %s events in its name, want 1", name, who.name, after-before, event)
	}
	if who.secret != "" {
		if n := k1CatCount(s.t, s.kit, `SELECT count(*) FROM api_agent_domain_events d JOIN audit_events e ON e.id=d.event_id
 JOIN api_token_audit_events u ON u.id=d.use_event_id WHERE e.event_type=$1 AND u.actor_token_id=$2`, event, s.kit.grant.Token.ID); n == 0 {
			s.t.Fatalf("%s: no %s event is linked to the agent credential", name, event)
		}
	}
	return w
}

func (s *softwareRoles) declaration(class, kind, identifier, payload string, enrolment uuid.UUID, asset map[string]string) softwareRequest {
	s.t.Helper()
	body := map[string]any{"class": class, "type": kind, "identifier": identifier, "payload": base64.StdEncoding.EncodeToString([]byte(payload)), "enrolmentIds": []string{enrolment.String()}}
	if asset != nil {
		body["asset"] = asset
	}
	raw, err := json.Marshal(body)
	if err != nil {
		s.t.Fatal(err)
	}
	return softwareRequest{path: softwareDeclarations, contentType: "application/json", body: raw, keyed: true}
}

func (s *softwareRoles) multipart(path, field, metadata, fileField, fileType string, content []byte) softwareRequest {
	s.t.Helper()
	var buffer bytes.Buffer
	writer := multipart.NewWriter(&buffer)
	part, err := writer.CreateFormField(field)
	if err == nil {
		_, err = part.Write([]byte(metadata))
	}
	if err == nil {
		part, err = writer.CreatePart(textproto.MIMEHeader{"Content-Disposition": {`form-data; name="` + fileField + `"; filename="fixture"`}, "Content-Type": {fileType}})
	}
	if err == nil {
		_, err = part.Write(content)
	}
	if err == nil {
		err = writer.Close()
	}
	if err != nil {
		s.t.Fatal(err)
	}
	return softwareRequest{path: path, contentType: writer.FormDataContentType(), body: buffer.Bytes()}
}

// declarativeMac makes the seeded Mac ready for declarations of every type
// this test saves.
func (s *softwareRoles) declarativeMac() uuid.UUID {
	s.t.Helper()
	enrolment := s.mac(s.t)
	for _, statement := range []string{
		`UPDATE mdm_enrolments SET ddm_client_capabilities='{"supported-payloads":{"declarations":{"activations":["com.apple.activation.simple"],"assets":["com.apple.asset.data"],"configurations":["com.apple.configuration.package","com.apple.configuration.app.managed","com.apple.configuration.passcode.settings","com.apple.configuration.services.background-tasks"]}}}' WHERE id=$1`,
		`WITH report AS (
 INSERT INTO mdm_declaration_status_reports(id,enrolment_id,report,report_digest,authentication_generation)
 SELECT gen_random_uuid(),e.id,jsonb_build_object('StatusItems',jsonb_build_object('management.client-capabilities',e.ddm_client_capabilities),'Errors','[]'::jsonb),sha256(e.id::text::bytea),d.authentication_generation FROM mdm_enrolments e JOIN mdm_devices d USING(device_channel_id) WHERE e.id=$1 RETURNING id,enrolment_id
 ) INSERT INTO mdm_declaration_status_facts(enrolment_id,status_item,path,value,report_id,observed_at) SELECT e.id,'management.client-capabilities','management.client-capabilities',e.ddm_client_capabilities,r.id,clock_timestamp() FROM report r JOIN mdm_enrolments e ON e.id=r.enrolment_id`,
		`INSERT INTO mdm_enrolment_declarative_state(enrolment_id,enabled_by) VALUES($1,'fixture explicit enable')`,
	} {
		if _, err := s.kit.h.MigrationPool().Exec(s.kit.ctx, statement, enrolment); err != nil {
			s.t.Fatal(err)
		}
	}
	return enrolment
}

// Only an Owner, an Admin or an Owner's agent credential can put new software,
// or an administrator's own code, in reach of a Mac. An Operator is refused with
// nothing changed, and still assigns approved software and saves declarations
// that carry no code.
func TestNewSoftwareNeedsAdminOrOwner(t *testing.T) {
	t.Parallel()
	authority, err := flatpkgtest.NewAuthority(flatpkgtest.AuthorityOptions{Team: flatpkgtest.DefaultTeam})
	if err != nil {
		t.Fatal(err)
	}
	var service *pkgcatalogue.Service
	var apps *appinstall.Service
	kit := newAgentKit(t, func(kit *agentKit, config *httpapi.RouterConfig) {
		service, err = pkgcatalogue.NewService(kit.pool)
		if err != nil {
			t.Fatal(err)
		}
		dir := t.TempDir()
		// #nosec G302 -- a directory needs its search bit; the store refuses group or world write.
		if err := os.Chmod(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		store, err := pkgcatalogue.NewStore(dir)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = store.Close() })
		if err := service.EnableAdmission(store, authority.Policy(flatpkgtest.DefaultTeam)); err != nil {
			t.Fatal(err)
		}
		if apps, err = appinstall.NewService(kit.pool, agentKitOrigin); err != nil {
			t.Fatal(err)
		}
		apps.WithAgentPackageDeclarations(declarative.NewPostgresEngine(kit.pool, false))
		if err := service.EnableDelivery(apps, "https://packages.example.test", inventory.NewService(kit.pool)); err != nil {
			t.Fatal(err)
		}
		declarations := declarative.NewOperatorService(kit.pool, audit.NewPostgresAppender(), false, "https://assets.example.test")
		config.MDMPackageCatalogue = &httpapi.MDMPackageCatalogueRoutesConfig{Sessions: kit.sessions, Service: service, ExpectedOrigin: agentKitOrigin}
		config.MDMApplications = &httpapi.MDMApplicationRoutesConfig{Sessions: kit.sessions, Service: apps, ExpectedOrigin: agentKitOrigin, ManifestBytes: 1 << 20}
		config.MDMDeclarations = &httpapi.MDMDeclarationRoutesConfig{Sessions: kit.sessions, Authority: declarations, Service: declarations, ExpectedOrigin: agentKitOrigin}
	})
	s := newSoftwareRoles(t, &k1CatEnv{kit: kit, service: service, authority: authority, queue: command.NewPostgresQueue(kit.pool)})
	mac := s.declarativeMac()
	customSoftware := s.custom("custom software manager", authz.FleetRead, authz.SoftwareManage, authz.OperationsRead, authz.OperationsCreate)
	scopedSoftware := s.custom("scoped software manager", authz.FleetRead, authz.SoftwareManage, authz.OperationsRead, authz.OperationsCreate)
	s.limitToGroup(scopedSoftware.user, uuid.Nil)

	var archive bytes.Buffer
	zipped := zip.NewWriter(&archive)
	entry, err := zipped.Create("job.sh")
	if err == nil {
		_, err = entry.Write([]byte("#!/bin/sh\n"))
	}
	if err == nil {
		err = zipped.Close()
	}
	if err != nil {
		t.Fatal(err)
	}
	packageDigest := sha256.Sum256([]byte("one-off package"))
	digest := hex.EncodeToString(packageDigest[:])
	oneOff := func(path, bundle string) softwareRequest {
		return softwareJSON(path, `{"enrolmentId":"`+mac.String()+`","packageUrl":"https://packages.example.test/one-off.pkg","sha256":"`+digest+`","size":15,"chunkSize":0,"chunkSHA256s":[],"bundleIdentifier":"`+bundle+`","expectedVersion":"1.0"}`)
	}

	step := func(name string, who softwareCaller, request softwareRequest, want int, event string) *httptest.ResponseRecorder {
		t.Helper()
		s.refusedCallers(name, request, s.operator, s.auditor, scopedSoftware)
		return s.allowed(name, who, request, want, event)
	}
	reservedStep := func(name string, who softwareCaller, request softwareRequest, want int, event string) *httptest.ResponseRecorder {
		t.Helper()
		s.refusedCallers(name, request, s.operator, s.auditor, customSoftware, scopedSoftware)
		return s.allowed(name, who, request, want, event)
	}
	var sides []*k1CatSide
	for label, who := range map[string]softwareCaller{"owner": s.owner, "admin": s.admin, "agent": s.agent, "custom": customSoftware} {
		side := &k1CatSide{name: "Software " + label, installer: "com.example.software." + label + ".pkg", bundle: "com.example.software." + label}
		sides = append(sides, side)
		var item pkgcatalogue.Item
		kit.decode(step("add a package", who, softwareJSON(k1CatBase, s.itemBody(side)), 201, "mdm.package-catalogue.item-created"), &item)
		side.item = item.ID
		var revision pkgcatalogue.Revision
		upload := softwareRequest{path: k1CatBase + "/" + side.item + "/revisions", contentType: "application/octet-stream", body: s.build(t, side, "1.2.3")}
		kit.decode(step("upload a package", who, upload, 201, "mdm.package-catalogue.revision-admitted"), &revision)
		side.revision = revision.ID

		// An Operator cannot reach the unapproved revision by assigning it.
		assign := k1CatBase + "/" + side.item + "/assignments"
		fixed := softwareJSON(assign, `{"targetKind":"enrolment","targetId":"`+mac.String()+`","versionPolicy":"fixed","revisionId":"`+side.revision+`"}`)
		if w := s.send(s.operator, fixed); w.Code != http.StatusConflict {
			t.Fatalf("operator assigned an unapproved revision: %d %s, want 409", w.Code, w.Body)
		}
		step("approve a package", who, softwareJSON(upload.path+"/"+side.revision+"/approval", `{"packageSha256":"`+revision.PackageSHA256+`"}`), 200, "mdm.package-catalogue.revision-approved")
		step("promote a package", who, softwareJSON(k1CatBase+"/"+side.item+"/promotion", `{"revisionId":"`+side.revision+`","packageSha256":"`+revision.PackageSHA256+`"}`), 200, "mdm.package-catalogue.revision-promoted")
		s.allowed("assign an approved package", s.operator, fixed, 201, "mdm.package-catalogue.assignment-set")

		step("deliver from an address", who, oneOff(softwareApplications, "com.example.oneoff."+label), 202, "mdm.application.delivery-requested")
	}

	// Code-bearing declarations and reusable data files stay reserved for Owners
	// and Admins even when a custom role holds software.manage and operations.create.
	for label, who := range map[string]softwareCaller{"owner": s.owner, "admin": s.admin, "agent": s.agent} {
		asset, program := "com.example.launchd."+label, "com.example.program."+label
		launchd := map[string]string{"contentType": "application/xml", "contentBase64": base64.StdEncoding.EncodeToString([]byte("<plist/>"))}
		reservedStep("save a launchd file", who, s.declaration("asset", "com.apple.asset.data", asset, `{"Authentication":{"Type":"MDM"}}`, mac, launchd), 200, "mdm.declaration.saved")
		metadata := `{"class":"asset","type":"com.apple.asset.data","identifier":"` + program + `","payload":"` + base64.StdEncoding.EncodeToString([]byte("{}")) + `","enrolmentIds":["` + mac.String() + `"]}`
		uploaded := s.multipart(softwareDeclarations+"/upload", "declaration", metadata, "file", "application/zip", archive.Bytes())
		uploaded.keyed = true
		reservedStep("upload a program archive", who, uploaded, 200, "mdm.declaration.saved")
		reservedStep("save a background task", who, s.declaration("configuration", "com.apple.configuration.services.background-tasks", "com.example.task."+label,
			`{"TaskType":"com.example.task.`+label+`","ExecutableAssetReference":"`+program+`","LaunchdConfigurations":[{"FileAssetReference":"`+asset+`","Context":"daemon"}]}`, mac, nil), 200, "mdm.declaration.saved")
	}

	// Delegated software intake routes admit fleet-wide custom software managers
	// and refuse Operators, Auditors and group-limited custom managers.
	intakeSide := &k1CatSide{name: "Software intake", installer: "com.example.software.intake.pkg", bundle: "com.example.software.intake"}
	intakeRaw := s.build(t, intakeSide, "2.0.0")
	intakeDigest := sha256.Sum256(intakeRaw)
	const definitions = "/api/v1/mdm/package-catalogue/definitions"
	unknown := uuid.NewString()
	for name, request := range map[string]softwareRequest{
		"inspect a package": {path: k1CatBase + "/inspection", contentType: "application/octet-stream", body: intakeRaw},
		"add from a package": s.multipart(k1CatBase+"/from-package", "metadata",
			`{"displayName":"Software intake","targetBundleIdentifier":"`+intakeSide.bundle+`","targetVersionField":"CFBundleShortVersionString","packageSha256":"`+k1CatDigest(intakeDigest)+`"}`, "package", "application/octet-stream", intakeRaw),
		"import from an address": softwareJSON(k1CatBase+"/"+sides[0].item+"/revisions", `{"savedSource":true}`),
		"set a release source":   softwareJSON(k1CatBase+"/"+sides[0].item+"/release-source", `{"sourceUrl":"https://packages.example.test/tool.pkg"}`),
		"admit definitions":      {path: definitions, contentType: "application/octet-stream", body: intakeRaw},
		"approve definitions":    softwareJSON(definitions+"/"+unknown+"/revisions/"+unknown+"/approval", `{"packageSha256":"`+digest+`"}`),
		"deliver an agent":       oneOff(softwareApplications+"/agent", "com.example.oneoff.package"),
	} {
		s.refusedCallers(name, request, s.operator, s.auditor, scopedSoftware)
		for _, who := range []softwareCaller{s.admin, customSoftware} {
			if w := s.send(who, request); w.Code == http.StatusForbidden || w.Code == http.StatusUnauthorized || w.Code >= 500 && w.Code != http.StatusServiceUnavailable {
				t.Errorf("%s: %s got %d %s, want the request judged", name, who.name, w.Code, w.Body)
			} else {
				t.Logf("%s: %s got %d", name, who.name, w.Code)
			}
		}
	}

	// Code-bearing declaration branches refuse custom software managers while
	// both Owner and Admin are admitted.
	for name, request := range map[string]softwareRequest{
		"declare a package":       s.declaration("configuration", "com.apple.configuration.package", "com.example.package", `{"ManifestURL":"https://packages.example.test/manifest.plist"}`, mac, nil),
		"declare an app manifest": s.declaration("configuration", "com.apple.configuration.app.managed", "com.example.app", `{"ManifestURL":"https://packages.example.test/manifest.plist"}`, mac, nil),
		"declare a null manifest": s.declaration("configuration", "com.apple.configuration.app.managed", "com.example.app.null", `{"ManifestURL":null}`, mac, nil),
	} {
		s.refusedCallers(name, request, s.operator, s.auditor, customSoftware, scopedSoftware)
		for _, who := range []softwareCaller{s.owner, s.admin} {
			if w := s.send(who, request); w.Code == http.StatusForbidden || w.Code == http.StatusUnauthorized || w.Code >= 500 && w.Code != http.StatusServiceUnavailable {
				t.Errorf("%s: %s got %d %s, want the request judged", name, who.name, w.Code, w.Body)
			}
		}
	}

	// A declaration that carries no code stays with Operators and custom roles
	// holding operations.create.
	s.allowed("save passcode settings", s.operator, s.declaration("configuration", "com.apple.configuration.passcode.settings", "com.example.passcode", `{"MinimumLength":8}`, mac, nil), 200, "mdm.declaration.saved")
	s.allowed("custom save passcode settings", customSoftware, s.declaration("configuration", "com.apple.configuration.passcode.settings", "com.example.passcode.custom", `{"MinimumLength":8}`, mac, nil), 200, "mdm.declaration.saved")
}
