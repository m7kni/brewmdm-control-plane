package export

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/csv"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auditexport"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deviceread"
	"github.com/m7kni/brewmdm-control-plane/internal/posture"
	"github.com/m7kni/brewmdm-control-plane/internal/report"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	protocolruntime "github.com/m7kni/brewmdm-protocol/go/protocol"
)

type scopedExportTestSessions struct {
	actor   auth.Session
	missing authz.Capability
}

func (sessions scopedExportTestSessions) AuthorizeReportRequest(_ *http.Request, required authz.Capability) (auth.Session, error) {
	if required == sessions.missing {
		return auth.Session{}, auth.ErrSessionUnavailable
	}
	return sessions.actor, nil
}

func TestScopedComplianceExportRevocationPreservesLegacyAndOrdinaryAudit(t *testing.T) {
	ctx := t.Context()
	harness := startExportSchema(t)
	owner, agent, _ := seedExportInventory(ctx, t, harness)
	pool := harness.ApplicationPool()
	exec := func(statement string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, statement, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO retention_runtime_policy (singleton,raw_evidence_retention_days,history_retention_days,maintenance_cadence_seconds,maintenance_batch_size,revision,updated_at)
		VALUES (true,1,30,1,1,1,clock_timestamp()) ON CONFLICT (singleton) DO NOTHING`)
	role, actor := seedScopedExportSession(owner, exec)
	testdb.SignIn(ctx, t, pool, actor.ID)
	user := uuid.MustParse(actor.UserID)
	authorised := exportRequestContext(ctx, actor)

	agentOnly, mdmOnly, correlated := uuid.New(), uuid.New(), uuid.New()
	exec(`INSERT INTO managed_endpoints (id,name,endpoint_update_variant,status,created_at,platform,homebrew_prefix,last_seen_at,first_authoritative_activity_at,enrollment_approving_owner_user_id)
		SELECT $1,'Agent only','test','active',at,'macos','/opt/homebrew',at,at,$2 FROM (SELECT clock_timestamp() AS at) instant`, agentOnly, owner)
	// A Linux device has no posture rules, so it is in no compliance row.
	exec(`INSERT INTO managed_endpoints (id,name,endpoint_update_variant,status,created_at,platform,homebrew_prefix,last_seen_at,first_authoritative_activity_at,enrollment_approving_owner_user_id)
		SELECT gen_random_uuid(),'Agent only Linux','test','active',at,'linux','/home/linuxbrew/.linuxbrew',at,at,$1 FROM (SELECT clock_timestamp() AS at) instant`, owner)
	for _, enrolment := range []uuid.UUID{mdmOnly, correlated} {
		channel := "scoped-export-" + enrolment.String()
		exec(`INSERT INTO mdm_devices (device_channel_id,platform,model_family,operating_system,os_version,authentication_generation)
			VALUES ($1,'macos','Mac','macOS','26.0',gen_random_uuid())`, channel)
		exec(`INSERT INTO mdm_enrolments (id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally,supervised)
			VALUES ($1,$2,$2,'device','com.example.test','magic','aa',true,1,true)`, enrolment, channel)
		if enrolment == correlated {
			exec(`INSERT INTO mdm_agent_device_correlations (id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at)
				VALUES (gen_random_uuid(),$1,$2,'verified','verified','{}',decode(repeat('ab',32),'hex'),clock_timestamp())`, channel, agent)
		}
	}

	exec(`INSERT INTO runtime_settings(key,value,revision,updated_by_user_id,updated_by_session_id,updated_at)
		VALUES ('compliance.minimumHomebrewVersion','"4.0.0"',1,$1,$2,clock_timestamp()),
		('notifications.endpointStoppedReportingSeconds','14400',1,$1,$2,clock_timestamp())`, owner, uuid.New())
	exec(`INSERT INTO posture_rule_switches(policy_id,rule_id,switched_off,changed_by,changed_at)
		VALUES ('macos','homebrew-current',false,$1,clock_timestamp())`, owner)
	staleID := uuid.New()
	var staleAt time.Time
	if err := pool.QueryRow(ctx, `SELECT clock_timestamp() - interval '1 day'`).Scan(&staleAt); err != nil {
		t.Fatal(err)
	}
	exec(`INSERT INTO homebrew_inventory_evidence_descriptors(device_id,evidence_digest,codec,raw_byte_length,created_at)
		VALUES ($1,$2,'gzip',1,$3)`, agentOnly, staleID[:], staleAt)
	exec(`INSERT INTO homebrew_inventory_observations(device_id,observation_id,collected_at,accepted_at,last_seen_collected_at,last_seen_accepted_at,agent_version,homebrew_version,content_hash,evidence_digest,became_current,projection_outcome)
		VALUES ($1,$2,$3,$3,$3,$3,'test','5.0.0','hash',$4,true,'baseline')`, agentOnly, staleID, staleAt, staleID[:])
	exec(`INSERT INTO device_homebrew_inventory_heads(device_id,observation_id,history_observation_id,collected_at,content_hash,catalogue_metadata,accepted_at)
		VALUES ($1,$2,$2,$3,'hash','[]'::jsonb,$3)`, agentOnly, staleID, staleAt)
	exec(`INSERT INTO posture_exceptions (id,enrolment_id,policy_id,rule_id,granted_by,granted_at,expires_at)
		VALUES (gen_random_uuid(),$1,'macos','firewall',$2,clock_timestamp() - interval '1 hour',clock_timestamp() + interval '1 hour')`, mdmOnly, owner)

	service, err := NewService(pool)
	if err != nil {
		t.Fatal(err)
	}
	const key = "synthetic-export-request"
	legacy, err := service.Create(ctx, user.String(), key, InstalledPackages)
	if err != nil || legacy.RowCount != 1 {
		t.Fatalf("legacy create: rows=%d err=%v", legacy.RowCount, err)
	}
	legacyArtifact, err := service.Open(ctx, user.String(), legacy.ID, "json")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.Create(ctx, user.String(), key, CompliancePostureDevices); !errors.Is(err, auth.ErrSessionUnavailable) {
		t.Fatalf("unbound caller: %v", err)
	}
	job, err := service.Create(authorised, user.String(), key, CompliancePostureDevices)
	if err != nil || job.RowCount != 3 || job.ID == legacy.ID {
		t.Fatalf("scoped create: rows=%d err=%v", job.RowCount, err)
	}
	if got, err := service.Describe(authorised, job.ID); err != nil || got.ID != job.ID || got.RowCount != job.RowCount || !got.SourceAt.Equal(job.SourceAt) {
		t.Fatalf("authorised first lookup: %+v, %v", got, err)
	}
	if got, err := service.Create(authorised, user.String(), key, CompliancePostureDevices); err != nil || got.ID != job.ID || got.RowCount != job.RowCount || !got.SourceAt.Equal(job.SourceAt) {
		t.Fatalf("authorised replay: %+v, %v", got, err)
	}
	artifact, err := service.Open(authorised, user.String(), job.ID, "json")
	if err != nil {
		t.Fatal(err)
	}
	csvArtifact, err := service.Open(authorised, user.String(), job.ID, "csv")
	if err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(bytes.NewReader(content(t, csvArtifact))).ReadAll()
	if err != nil || len(rows) != 4 || rows[0][1] != "enrolmentId" {
		t.Fatalf("scoped CSV did not contain a header and all three devices: %v", err)
	}
	var document struct {
		Rows []report.ComplianceDeviceRow `json:"rows"`
	}
	if err := json.Unmarshal(content(t, artifact), &document); err != nil || len(document.Rows) != 3 {
		t.Fatalf("scoped JSON did not contain all three devices: %v", err)
	}
	var seenAgentOnly, seenMDMOnly, seenCorrelated, seenReportingRule, measured, notApplicable, excepted, staleNotPass bool
	for _, row := range document.Rows {
		switch row.EnrolmentID {
		case "":
			seenAgentOnly = row.DeviceID != nil && *row.DeviceID == agentOnly.String() && row.Platform == "macos"
			for _, rule := range row.Rules {
				switch rule.RuleID {
				case "agent-reporting":
					measured = rule.State == posture.RuleCompliant && len(rule.Evidence) == 1 && rule.Evidence[0].ExpiresAt != nil && rule.Evidence[0].ExpiresAt.After(job.SourceAt)
				case "firewall":
					notApplicable = rule.State == posture.RuleNotApplicable && len(rule.Evidence) == 0
				case "homebrew-current":
					staleNotPass = rule.State == posture.RuleStale && rule.Reason == posture.ReasonFactStale && len(rule.Evidence) == 1 &&
						rule.Evidence[0].Observed != nil && *rule.Evidence[0].Observed && rule.Evidence[0].ExpiresAt != nil && rule.Evidence[0].ExpiresAt.Before(job.SourceAt)
				}
			}
		case mdmOnly.String():
			seenMDMOnly = row.DeviceID == nil
			for _, rule := range row.Rules {
				if rule.RuleID == "firewall" {
					excepted = rule.State == posture.RuleExcepted && rule.ExceptionExpiresAt != nil && rule.ExceptionExpiresAt.After(job.SourceAt)
				}
			}
		case correlated.String():
			seenCorrelated = row.DeviceID != nil && *row.DeviceID == agent.String()
			for _, rule := range row.Rules {
				if rule.RuleID == "agent-reporting" {
					seenReportingRule = rule.State == posture.RuleUnknown && len(rule.Evidence) == 0
				}
			}
		}
	}
	if !seenAgentOnly || !seenMDMOnly || !seenCorrelated || !seenReportingRule || !measured || !notApplicable || !excepted || !staleNotPass {
		t.Fatal("missing population or posture did not distinguish measured, unknown, excepted, stale and not-applicable rules")
	}

	generator, err := report.NewPostgreSQLGenerator(pool, 100)
	if err != nil {
		t.Fatal(err)
	}
	reportRouter := chi.NewRouter()
	if err := report.MountHTTPRoutes(reportRouter, report.HTTPConfig{
		Sessions: scopedExportTestSessions{actor: actor}, Generator: generator,
		GeneratedAt: func(*http.Request) (time.Time, error) { return job.SourceAt, nil }, ExpectedOrigin: "https://console.example.test",
		Limits: report.Limits{MaximumWindowSeconds: 3600, DefaultWindowSeconds: 3600, MaximumRowsPerReport: 100, MaximumExportBytes: 1 << 20,
			ScheduleCadenceMinimumSeconds: 60, DefaultScheduleCadenceSeconds: 60, MaximumRecipientsPerSchedule: 1},
	}); err != nil {
		t.Fatal(err)
	}
	readReport := func(format string) (*httptest.ResponseRecorder, report.Document) {
		t.Helper()
		query := url.Values{"start": {job.SourceAt.Add(-time.Hour).Format(time.RFC3339Nano)}, "end": {job.SourceAt.Format(time.RFC3339Nano)}, "format": {format}}
		response := httptest.NewRecorder()
		reportRouter.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/v1/reports/compliance-posture?"+query.Encode(), nil))
		if response.Code != http.StatusOK {
			t.Fatalf("%s report: %d %s", format, response.Code, response.Body)
		}
		var result report.Document
		if format == "json" {
			if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
				t.Fatal(err)
			}
		}
		return response, result
	}
	_, fleetReport := readReport("json")
	if fleetReport.DevicePosture == nil || !fleetReport.DevicePosture.Complete || !reflect.DeepEqual(fleetReport.DevicePosture.Devices, document.Rows) {
		t.Fatal("the fleet report and scoped export disagree at the same observation time")
	}
	plainCSV, _ := readReport("csv")
	limits, err := adminapi.PostureLimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	postureService, err := posture.NewService(pool, limits)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range document.Rows {
		id := row.EnrolmentID
		if id == "" {
			id = *row.DeviceID
		}
		view, err := postureService.Device(ctx, actor, id)
		if err != nil {
			t.Fatal(err)
		}
		got := report.ProjectComplianceDevice(view.Device)
		// Detail uses its own current database time, so the age counter can advance.
		for i := range got.Rules {
			for j := range got.Rules[i].Evidence {
				got.Rules[i].Evidence[j].AgeSeconds = 0
			}
		}
		for i := range row.Rules {
			for j := range row.Rules[i].Evidence {
				row.Rules[i].Evidence[j].AgeSeconds = 0
			}
		}
		if !reflect.DeepEqual(got, row) {
			t.Fatalf("detail and report disagree for %s: %+v != %+v", id, got, row)
		}
	}

	for _, missing := range []authz.Capability{authz.ReportsRead, authz.FleetRead} {
		t.Run("missing "+string(missing), func(t *testing.T) {
			if _, err := pool.Exec(ctx, `DELETE FROM custom_role_capabilities WHERE role_id=$1 AND capability=$2`, role, string(missing)); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if _, err := pool.Exec(ctx, `INSERT INTO custom_role_capabilities (role_id,capability) VALUES ($1,$2)`, role, string(missing)); err != nil {
					t.Error(err)
				}
			})

			if got, err := service.Describe(authorised, job.ID); !errors.Is(err, ErrNotFound) || got != (Job{}) {
				t.Fatalf("first lookup returned job metadata: %+v, %v", got, err)
			}
			for _, format := range []string{"json", "csv"} {
				if got, err := service.Open(authorised, user.String(), job.ID, format); !errors.Is(err, ErrNotFound) || len(content(t, got)) != 0 || got.Job != (Job{}) {
					t.Fatalf("open %s returned a job/artifact: err=%v", format, err)
				}
			}
			if got, err := service.Create(authorised, user.String(), key, CompliancePostureDevices); !errors.Is(err, auth.ErrSessionUnavailable) || got != (Job{}) {
				t.Fatalf("replay returned a job: %+v, %v", got, err)
			}
			listed, err := service.List(authorised)
			if err != nil || len(listed) != 1 || listed[0].ID != legacy.ID {
				t.Fatalf("history did not hide the scoped job: %+v, %v", listed, err)
			}
			status := http.StatusUnauthorized // The route needs fleet.read even for a legacy lookup.
			if missing == authz.ReportsRead {
				status = http.StatusNotFound // The scoped ID is absent from the first lookup.
			}
			router := exportTestRouter(t, scopedExportTestSessions{actor: actor, missing: missing}, service)
			for _, id := range []string{job.ID, uuid.NewString()} {
				request := httptest.NewRequest(http.MethodGet, "/api/v1/exports/"+id+"/json", nil)
				response := httptest.NewRecorder()
				router.ServeHTTP(response, request)
				if response.Code != status || strings.Contains(response.Body.String(), id) {
					t.Fatalf("download lookup status=%d, want %d without metadata", response.Code, status)
				}
			}
			if missing == authz.FleetRead {
				_, reportOnly := readReport("json")
				csvOnly, _ := readReport("csv")
				if reportOnly.DevicePosture != nil || !reflect.DeepEqual(reportOnly.Rows, fleetReport.Rows) || !bytes.Equal(csvOnly.Body.Bytes(), plainCSV.Body.Bytes()) {
					t.Fatal("report-only access exposed device rows or changed the legacy report")
				}
			}
			if missing == authz.ReportsRead {
				if got, err := service.Open(authorised, user.String(), legacy.ID, "json"); err != nil || !bytes.Equal(content(t, got), content(t, legacyArtifact)) {
					t.Fatal("fleet-only legacy artifact bytes or access changed")
				}
			}
		})
	}

	// The ordinary audit reader has no export authority. It gets only the
	// count and fixed scope even once the artifact has been removed.
	if _, err := pool.Exec(ctx, `DELETE FROM materialized_export_jobs WHERE id=$1`, job.ID); err != nil {
		t.Fatal(err)
	}
	timeline, err := auditexport.NewService(pool)
	if err != nil {
		t.Fatal(err)
	}
	page, err := timeline.Timeline(ctx, auditexport.TimelineQuery{Category: "export"})
	if err != nil {
		t.Fatal(err)
	}
	var materialised, downloaded int
	for _, item := range page.Items {
		if item.SubjectID == nil || *item.SubjectID != job.ID {
			if item.ExportSummary != nil {
				t.Fatal("legacy event gained a scoped summary")
			}
			continue
		}
		if item.ExportSummary == nil || *item.ExportSummary != (auditexport.ExportSummary{Kind: "compliance-posture-devices", Scope: "devices", RowCount: 3}) {
			t.Fatal("ordinary audit did not retain the closed export summary")
		}
		switch item.EventType {
		case "export.materialized":
			materialised++
		case "export.downloaded":
			downloaded++
		}
	}
	if materialised != 1 || downloaded != 2 {
		t.Fatalf("audit materialised=%d downloaded=%d, expected no replay/denial side effects", materialised, downloaded)
	}
	encoded, err := json.Marshal(page)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{agentOnly.String(), mdmOnly.String(), correlated.String(), agent.String(), "agent-reporting", `"evidence"`, `"rows"`} {
		if strings.Contains(string(encoded), forbidden) {
			t.Fatal("ordinary audit exposed device material")
		}
	}
}

func TestAssignedCompliancePolicyAgreesAcrossReportExportAndDetail(t *testing.T) {
	ctx := t.Context()
	pool := startExportSchema(t).ApplicationPool()
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	exec := func(statement string, args ...any) {
		t.Helper()
		if _, err := tx.Exec(ctx, statement, args...); err != nil {
			t.Fatal(err)
		}
	}
	owner, ownerSession := uuid.New(), uuid.New()
	observed, unobserved := uuid.New(), uuid.New()
	const policyName, ruleID = "Assigned Mac checks", "system-integrity-protection"
	exec(`WITH person AS (INSERT INTO users(id,state) VALUES ($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, owner)
	// Synthetic setup authority, as in the posture writer fixture. The three
	// reads below still use only the scoped reader.
	exec(`INSERT INTO sessions (id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at)
		VALUES ($1,$2,'general',sha256($3),sha256($4),now(),now(),now()+interval '1 hour',now()+interval '2 hours')`,
		ownerSession, owner, []byte(ownerSession.String()), []byte(owner.String()))
	testdb.SignIn(ctx, t, tx, ownerSession)
	setupActor := auth.Session{ID: ownerSession.String(), UserID: owner.String(), Scope: authz.GeneralSession}
	_, actor := seedScopedExportSession(owner, exec)
	testdb.SignIn(ctx, t, tx, actor.ID)
	exec(`INSERT INTO retention_runtime_policy (singleton,raw_evidence_retention_days,history_retention_days,maintenance_cadence_seconds,maintenance_batch_size,revision,updated_at)
		VALUES (true,1,30,1,1,1,clock_timestamp()) ON CONFLICT (singleton) DO NOTHING`)
	type memberLink struct {
		channel  string
		endpoint uuid.UUID
	}
	links := make([]memberLink, 0, 2)
	for _, member := range []uuid.UUID{observed, unobserved} {
		channel := "assigned-checks-" + member.String()
		endpoint, observation := uuid.New(), uuid.New()
		// Each pair supplies a different complete current tuple to the resolver.
		exec(`INSERT INTO mdm_devices (device_channel_id,serial_number,model_identifier,platform,model_family,operating_system,os_version,authentication_generation)
			VALUES ($1,$1,'Mac15,6','macos','Mac','macOS','26.0',gen_random_uuid())`, channel)
		exec(`INSERT INTO mdm_enrolments (id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally,supervised,last_seen_at)
			VALUES ($1,$2,$2,'device','com.example.test','magic','aa',true,1,true,now())`, member, channel)
		exec(`INSERT INTO managed_endpoints (id,name,endpoint_update_variant,status,created_at,platform,homebrew_prefix,enrollment_approving_owner_user_id)
			VALUES ($1,$2,'test','active',now(),'macos','/opt/homebrew',$3)`, endpoint, channel, owner)
		facts := `{"hardware":{"serialNumber":"` + channel + `","modelIdentifier":"Mac15,6"},"operatingSystem":{"name":"macOS","version":"26.0"}}`
		digest := sha256.Sum256([]byte(facts))
		exec(`INSERT INTO device_fact_observations (id,device_id,collected_at,accepted_at,content_digest,facts)
			VALUES ($1,$2,now(),now(),$3,$4::jsonb)`, observation, endpoint, digest[:], facts)
		exec(`INSERT INTO device_fact_heads (device_id,observation_id,collected_at,accepted_at)
			VALUES ($1,$2,now(),now())`, endpoint, observation)
		links = append(links, memberLink{channel: channel, endpoint: endpoint})
	}
	command, queued := uuid.New(), uuid.New()
	exec(`INSERT INTO mdm_commands (id,command_uuid,request_type,raw_payload,expires_at)
		VALUES ($1,$2,'SecurityInfo',$3,now()+interval '1 hour')`, command, command.String(), []byte("payload"))
	exec(`INSERT INTO mdm_enrolment_queue (id,enrolment_id,command_id,queue_position,state)
		VALUES ($1,$2,$3,1,'acknowledged')`, queued, observed, command)
	exec(`INSERT INTO mdm_command_results (queue_id,enrolment_id,command_id,status,raw_payload)
		VALUES ($1,$2,$3,'Acknowledged',$4)`, queued, observed, command, []byte("result"))
	var observedAt time.Time
	if err := tx.QueryRow(ctx, `INSERT INTO mdm_inventory_facts (enrolment_id,command_id,request_type,path,value,observed_at)
		VALUES ($1,$2,'SecurityInfo','SecurityInfo/SecurityInfo/SystemIntegrityProtectionEnabled','true'::jsonb,now()) RETURNING observed_at`, observed, command).Scan(&observedAt); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}

	resolver, err := deviceread.NewService(pool, deviceread.ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 10)
	if err != nil {
		t.Fatal(err)
	}
	var endpointIDs []string
	for _, link := range links {
		bound, err := resolver.ResolveCorrelation(ctx, setupActor, link.channel, &link.endpoint, link.channel)
		if err != nil || bound.Status != "verified" {
			t.Fatalf("set up verified link for %s: status=%q err=%v", link.channel, bound.Status, err)
		}
		endpointIDs = append(endpointIDs, link.endpoint.String())
	}
	display, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	groupWriter := groups.NewService(pool, groups.Limits{
		PageItems: display.PageItems, CursorUTF8Bytes: display.CursorUTF8Bytes, ResponseBytes: display.ResponseBytes,
		NameUTF8Bytes: display.DeviceGroupNameUTF8Bytes, DescriptionUTF8Bytes: display.DeviceGroupDescriptionUTF8Bytes,
		MaximumTargets: protocolruntime.OperationCommandOperationTargets,
	})
	key, fingerprint := sha256.Sum256([]byte("assigned-macs-group")), sha256.Sum256([]byte("assigned-macs-request"))
	group, err := groupWriter.Create(ctx, groups.CreateInput{
		UserID: setupActor.UserID, SessionID: setupActor.ID, Name: "Assigned Macs", EndpointIDs: endpointIDs,
		IdempotencyDigest: key[:], RequestFingerprint: fingerprint[:],
	})
	if err != nil {
		t.Fatal(err)
	}
	limits, err := adminapi.PostureLimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	details, err := posture.NewService(pool, limits)
	if err != nil {
		t.Fatal(err)
	}
	// Revision 1 names a different check, so a default or stale policy cannot pass.
	request := posture.CheckPolicyRequest{Name: policyName, Platform: "macos", RuleIDs: []string{"firewall"}, GroupIDs: []string{group.Group.ID}}
	policy, err := details.CreateCheckPolicy(ctx, setupActor, request)
	if err != nil {
		t.Fatal(err)
	}
	request.ExpectedRevision, request.RuleIDs = 1, []string{ruleID}
	if _, err := details.UpdateCheckPolicy(ctx, setupActor, policy.ID, request); err != nil {
		t.Fatal(err)
	}
	overlap, err := details.CreateCheckPolicy(ctx, setupActor, posture.CheckPolicyRequest{
		Name: "Second Mac policy", Platform: "macos", RuleIDs: []string{ruleID}, GroupIDs: []string{group.Group.ID},
	})
	if err != nil {
		t.Fatal(err)
	}

	service, err := NewService(pool)
	if err != nil {
		t.Fatal(err)
	}
	authorised := exportRequestContext(ctx, actor)
	job, err := service.Create(authorised, actor.UserID, "synthetic-assigned-policy-export", CompliancePostureDevices)
	if err != nil {
		t.Fatal(err)
	}
	artifact, err := service.Open(authorised, actor.UserID, job.ID, "json")
	if err != nil {
		t.Fatal(err)
	}
	var exported struct {
		SourceAt time.Time                    `json:"sourceAt"`
		Rows     []report.ComplianceDeviceRow `json:"rows"`
	}
	if err := json.Unmarshal(content(t, artifact), &exported); err != nil {
		t.Fatal(err)
	}
	if exported.SourceAt.IsZero() || !exported.SourceAt.Equal(job.SourceAt) {
		t.Fatalf("export source time = %s, job source time = %s", exported.SourceAt, job.SourceAt)
	}
	generator, err := report.NewPostgreSQLGenerator(pool, 100)
	if err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	if err := report.MountHTTPRoutes(router, report.HTTPConfig{
		Sessions: scopedExportTestSessions{actor: actor}, Generator: generator,
		GeneratedAt: func(*http.Request) (time.Time, error) { return job.SourceAt, nil }, ExpectedOrigin: "https://console.example.test",
		Limits: report.Limits{MaximumWindowSeconds: 3600, DefaultWindowSeconds: 3600, MaximumRowsPerReport: 100, MaximumExportBytes: 1 << 20,
			ScheduleCadenceMinimumSeconds: 60, DefaultScheduleCadenceSeconds: 60, MaximumRecipientsPerSchedule: 1},
	}); err != nil {
		t.Fatal(err)
	}
	query := url.Values{"start": {job.SourceAt.Add(-time.Hour).Format(time.RFC3339Nano)}, "end": {job.SourceAt.Format(time.RFC3339Nano)}, "format": {"json"}}
	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/v1/reports/compliance-posture?"+query.Encode(), nil).WithContext(ctx))
	if response.Code != http.StatusOK {
		t.Fatalf("report: %d %s", response.Code, response.Body)
	}
	var reported report.Document
	if err := json.Unmarshal(response.Body.Bytes(), &reported); err != nil {
		t.Fatal(err)
	}
	if !reported.GeneratedAt.Equal(job.SourceAt) || reported.DevicePosture == nil || !reported.DevicePosture.Complete {
		t.Fatalf("report did not return a complete scoped snapshot at export SourceAt %s", job.SourceAt)
	}
	find := func(surface string, rows []report.ComplianceDeviceRow, id string) report.ComplianceDeviceRow {
		t.Helper()
		for _, row := range rows {
			if row.EnrolmentID == id {
				return row
			}
		}
		t.Fatalf("%s missing assigned member %s", surface, id)
		return report.ComplianceDeviceRow{}
	}
	wantPolicy := []posture.AppliedPolicy{{ID: policy.ID, Name: policyName, Revision: 2}, {ID: overlap.ID, Name: overlap.Name, Revision: 1}}
	wantSources := []int{0, 1}
	for _, tc := range []struct {
		id        uuid.UUID
		state     posture.State
		ruleState posture.RuleState
		reason    posture.Reason
	}{
		{observed, posture.StateCompliant, posture.RuleCompliant, posture.ReasonSatisfied},
		{unobserved, posture.StateUnknown, posture.RuleUnknown, posture.ReasonFactMissing},
	} {
		id := tc.id.String()
		row := find("report", reported.DevicePosture.Devices, id)
		if got := find("export", exported.Rows, id); !reflect.DeepEqual(got, row) {
			t.Fatalf("member %s: report and export disagree at SourceAt: %+v != %+v", id, row, got)
		}
		if row.State != tc.state || row.Reason != tc.reason || !reflect.DeepEqual(row.CheckPolicies, wantPolicy) ||
			len(row.Rules) != 1 || row.Rules[0].RuleID != ruleID || row.Rules[0].State != tc.ruleState || row.Rules[0].Reason != tc.reason {
			t.Fatalf("member %s: report did not preserve assigned revision and verdict %s/%s: %+v", id, tc.state, tc.reason, row)
		}
		encoded, err := json.Marshal(row.Rules[0])
		if err != nil {
			t.Fatal(err)
		}
		var provenance struct {
			Sources []int `json:"sources"`
		}
		if err := json.Unmarshal(encoded, &provenance); err != nil || !reflect.DeepEqual(provenance.Sources, wantSources) {
			t.Fatalf("member %s: report lost the two sources of its shared rule: %+v, %v", id, provenance.Sources, err)
		}
		view, err := details.Device(ctx, actor, id)
		if err != nil {
			t.Fatal(err)
		}
		// Detail takes an independent database time. Compare verdicts, policy
		// and the original observation, not evaluation timestamps or ages.
		if view.AsOf.IsZero() || view.AsOf.Before(observedAt) {
			t.Fatalf("member %s: detail source time %s precedes observation %s", id, view.AsOf, observedAt)
		}
		verdict := view.Device.Verdict
		if view.Device.EnrolmentID != id || verdict.State != row.State || verdict.Reason != row.Reason ||
			!reflect.DeepEqual(view.CheckPolicies, row.CheckPolicies) || !reflect.DeepEqual(verdict.PolicyRefs, wantSources) ||
			len(verdict.Rules) != 1 || verdict.Rules[0].RuleID != ruleID || verdict.Rules[0].State != tc.ruleState || verdict.Rules[0].Reason != tc.reason ||
			!reflect.DeepEqual(verdict.Rules[0].SourceRefs, wantSources) {
			t.Fatalf("member %s: detail did not preserve report verdict and policy: %+v", id, view)
		}
		for _, evidence := range [][]posture.Evidence{row.Rules[0].Evidence, verdict.Rules[0].Evidence} {
			if tc.id == unobserved {
				if len(evidence) != 0 {
					t.Fatalf("missing fact acquired evidence: %+v", evidence)
				}
			} else if len(evidence) != 1 || evidence[0].Source != posture.SourceSecurityInfo || !evidence[0].ObservedAt.Equal(observedAt) ||
				evidence[0].Observed == nil || !*evidence[0].Observed {
				t.Fatalf("acknowledged SecurityInfo observation was not retained: %+v", evidence)
			}
		}
	}
}

func seedScopedExportSession(owner uuid.UUID, exec func(string, ...any)) (uuid.UUID, auth.Session) {
	role, user, sid := uuid.New(), uuid.New(), uuid.New()
	exec(`INSERT INTO custom_roles (id,name,revision,created_by_user_id,updated_by_user_id,created_at,updated_at)
		VALUES ($1,'Export reader',1,$2,$2,clock_timestamp(),clock_timestamp())`, role, owner)
	exec(`INSERT INTO custom_role_capabilities (role_id,capability) VALUES ($1,'fleet.read'),($1,'reports.read')`, role)
	exec(`WITH person AS (INSERT INTO users(id,state) VALUES ($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,custom_role_id,limited) SELECT id,'custom',$2,false FROM person`, user, role)
	token, csrf := sha256.Sum256([]byte("export-session")), sha256.Sum256([]byte("export-csrf"))
	exec(`INSERT INTO sessions (id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at)
		VALUES ($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp(),'infinity','infinity')`, sid, user, token[:], csrf[:])
	return role, auth.Session{ID: sid.String(), UserID: user.String(), Scope: authz.GeneralSession}
}

func TestScopedDownloadRetriesFinalAuthoritySerializationConflictOnce(t *testing.T) {
	ctx := t.Context()
	harness := startExportSchema(t)
	owner, _, _ := seedExportInventory(ctx, t, harness)
	pool := harness.ApplicationPool()
	exec := func(statement string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, statement, args...); err != nil {
			t.Fatal(err)
		}
	}
	role, actor := seedScopedExportSession(owner, exec)
	testdb.SignIn(ctx, t, pool, actor.ID)
	service, err := NewService(pool)
	if err != nil {
		t.Fatal(err)
	}
	scoped, err := service.Create(exportRequestContext(ctx, actor), actor.UserID, "synthetic-scoped-retry", CompliancePostureDevices)
	if err != nil {
		t.Fatal(err)
	}
	legacy, err := service.Create(ctx, actor.UserID, "synthetic-legacy-retry", InstalledPackages)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, missing string
		job           Job
		conflicts     int
		attempts      int
		status        int
	}{
		{"one conflict", "", scoped, 1, 2, http.StatusOK},
		{"repeated conflict", "", scoped, 2, 2, http.StatusServiceUnavailable},
		{"fleet denied on retry", "fleet.read", scoped, 1, 2, http.StatusNotFound},
		{"reports denied on retry", "reports.read", scoped, 1, 2, http.StatusNotFound},
		{"legacy", "", legacy, 0, 0, http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.missing != "" {
				t.Cleanup(func() {
					exec(`INSERT INTO custom_role_capabilities (role_id,capability) VALUES ($1,$2) ON CONFLICT DO NOTHING`, role, tc.missing)
				})
			}
			trace := &exportAuthorityConflictTrace{beforeLock: func(attempt int) {
				if attempt > tc.conflicts {
					return
				}
				// Commit a role edit after the final authority transaction takes
				// its snapshot, but before it locks the role. There is no race or
				// timing threshold in this fixture.
				if _, err := pool.Exec(ctx, `UPDATE custom_roles SET revision=revision+1 WHERE id=$1`, role); err != nil {
					t.Fatal(err)
				}
				if tc.missing != "" {
					if _, err := pool.Exec(ctx, `DELETE FROM custom_role_capabilities WHERE role_id=$1 AND capability=$2`, role, tc.missing); err != nil {
						t.Fatal(err)
					}
				}
			}}
			config := pool.Config()
			config.ConnConfig.Tracer = trace
			tracedPool, err := pgxpool.NewWithConfig(ctx, config)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(tracedPool.Close)
			traced, err := NewService(tracedPool)
			if err != nil {
				t.Fatal(err)
			}
			router := exportTestRouter(t, scopedExportTestSessions{actor: actor}, traced)
			response := httptest.NewRecorder()
			router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/v1/exports/"+tc.job.ID+"/json", nil).WithContext(ctx))
			if response.Code != tc.status || trace.attempts != tc.attempts || trace.conflicts != tc.conflicts {
				t.Errorf("status/authority attempts/conflicts = %d/%d/%d, want %d/%d/%d", response.Code, trace.attempts, trace.conflicts, tc.status, tc.attempts, tc.conflicts)
			}
			attachment := response.Header().Get("Content-Disposition")
			if tc.status == http.StatusOK {
				if attachment == "" || !strings.Contains(response.Body.String(), `"rows"`) {
					t.Error("download did not return an artifact")
				}
			} else if attachment != "" || strings.Contains(response.Body.String(), `"rows"`) || strings.Contains(response.Body.String(), tc.job.ID) {
				t.Error("failed download returned artifact data or metadata")
			}
		})
	}
}

type exportAuthorityConflictTrace struct {
	beforeLock          func(attempt int)
	attempts, conflicts int
}

type exportAuthorityRoleLockKey struct{}

func (trace *exportAuthorityConflictTrace) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if data.SQL != `SELECT revision, retired_at IS NOT NULL FROM custom_roles WHERE id=$1 FOR SHARE` {
		return ctx
	}
	trace.attempts++
	trace.beforeLock(trace.attempts)
	return context.WithValue(ctx, exportAuthorityRoleLockKey{}, true)
}

func (trace *exportAuthorityConflictTrace) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryEndData) {
	var pgErr *pgconn.PgError
	if ctx.Value(exportAuthorityRoleLockKey{}) == true && errors.As(data.Err, &pgErr) && pgErr.Code == "40001" {
		trace.conflicts++
	}
}
