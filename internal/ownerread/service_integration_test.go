package ownerread

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	catalogueprotocol "github.com/m7kni/brewmdm-protocol/go/catalogue"
	"github.com/m7kni/brewmdm-protocol/go/enrollmentrecord"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

func TestOwnerReadKeepsVersionedDDMSeparateFromAgentFacts(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	h := startAuthoritativeOwnerReadSchema(t)
	owner := seedOwnerReadSession(ctx, t, h, "owner", "general", "active", false)
	endpoint := seedOwnerReadDevice(ctx, t, h, owner.UserID, "Constructed DDM owner Mac", "lab", time.Now().UTC().Truncate(time.Microsecond))
	service := newOwnerReadTestService(t, h, 100)
	channel, enrolment := "owner-ddm-"+uuid.NewString(), uuid.New()
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version,authentication_generation) VALUES($1,'macos','Mac','macOS','26.0',gen_random_uuid())`, channel); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally,supervised) VALUES($1,$2,$2,'device','com.example.test','magic','aa',true,1,true)`, enrolment, channel); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at) VALUES($1,$2,$3,'verified','verified','{}',decode(repeat('ab',32),'hex'),clock_timestamp())`, uuid.New(), channel, endpoint); err != nil {
		t.Fatal(err)
	}
	engine := declarative.NewPostgresEngine(h.ApplicationPool(), false).WithStatusSubscriptionsEnabled(true)
	if err := engine.Enable(ctx, enrolment, "owner-read-test"); err != nil {
		t.Fatal(err)
	}
	wire := func(device Device) map[string]json.RawMessage {
		t.Helper()
		raw, err := json.Marshal(device)
		if err != nil {
			t.Fatal(err)
		}
		var value map[string]json.RawMessage
		if err := json.Unmarshal(raw, &value); err != nil {
			t.Fatal(err)
		}
		return value
	}
	ddm := func(device Device) statusfacts.DeviceFacts {
		t.Helper()
		value := wire(device)
		var selected struct {
			ID       string                  `json:"enrolmentId"`
			Document statusfacts.DeviceFacts `json:"deviceFacts"`
		}
		if json.Unmarshal(value["ddmFacts"], &selected) != nil || selected.ID != enrolment.String() || selected.Document.SchemaVersion != statusfacts.SchemaVersionV6 {
			t.Fatalf("separate required v6 (Mac view) DDM projection missing: %s", value["ddmFacts"])
		}
		return selected.Document
	}
	absent, err := service.Device(ctx, owner, endpoint)
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range ddm(absent).Items {
		if item.State != "unreported" || item.ObservedAt != nil || item.ReportID != nil {
			t.Fatal("missing typed row manufactured freshness")
		}
	}
	signerDER := seedCanonicalStatusSigner(ctx, t, h, channel)
	agentBefore := wire(absent)["facts"]
	if _, err := engine.Serve(ctx, declarative.Request{EnrolmentID: enrolment, Channel: mdmboundary.EnrolmentChannel{NormalisedID: channel, DeviceChannelID: channel, Type: "device"}, SignerCertificateDER: signerDER, Endpoint: "status", Data: []byte(`{"StatusItems":{"softwareupdate.install-state":"prepared","device.operating-system.version":"26.1"},"Errors":[]}`)}); err != nil {
		t.Fatal(err)
	}
	observed, err := service.Device(ctx, owner, endpoint)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(agentBefore, wire(observed)["facts"]) {
		t.Fatal("DDM ingestion merged into agent facts")
	}
	for _, item := range ddm(observed).Items {
		if item.StatusItem == "softwareupdate.install-state" && (item.State != "reported" || string(item.Value) != `"prepared"` || item.ReportID == nil || item.ObservedAt == nil) {
			t.Fatal("software update read omitted value/provenance")
		}
	}
	page, err := service.ListDevices(ctx, owner, "")
	if err != nil || len(page.Items) != 1 {
		t.Fatalf("DDM list: %v", err)
	}
	listed, _ := json.Marshal(ddm(page.Items[0]))
	detailed, _ := json.Marshal(ddm(observed))
	if !bytes.Equal(listed, detailed) {
		t.Fatal("list/detail selected different typed evidence")
	}
	// A stored v1 read normalizes in memory without rewriting or adding freshness.
	var legacy statusfacts.DeviceFacts
	var report uuid.UUID
	var applied time.Time
	var raw []byte
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT device_facts,last_applied_report_id,updated_at FROM mdm_enrolment_device_facts WHERE enrolment_id=$1`, enrolment).Scan(&raw, &report, &applied); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &legacy); err != nil {
		t.Fatal(err)
	}
	legacy.SchemaVersion = 1
	v1Definitions, err := statusfacts.DefinitionsForVersion(1)
	if err != nil {
		t.Fatal(err)
	}
	v1Names := map[string]bool{}
	for _, definition := range v1Definitions {
		v1Names[definition.Name] = true
	}
	oldItems := []statusfacts.Item{}
	for _, item := range legacy.Items {
		if v1Names[item.StatusItem] {
			oldItems = append(oldItems, item)
		}
	}
	legacy.Items = oldItems
	raw, _ = json.Marshal(legacy)
	if _, err := h.MigrationPool().Exec(ctx, `DELETE FROM mdm_enrolment_device_facts WHERE enrolment_id=$1`, enrolment); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolment_device_facts(enrolment_id,projection_version,device_facts,last_applied_report_id,updated_at,authentication_generation) SELECT $1,1,$2,$3,$4,authentication_generation FROM mdm_declaration_status_reports WHERE id=$3`, enrolment, raw, report, applied); err != nil {
		t.Fatal(err)
	}
	v1, err := service.Device(ctx, owner, endpoint)
	if err != nil {
		t.Fatal(err)
	}
	normalized := ddm(v1)
	before, _ := json.Marshal(legacy.Items)
	after, _ := json.Marshal(normalized.Items[:len(legacy.Items)])
	if !bytes.Equal(before, after) {
		t.Fatal("Owner v1 normalization changed legacy evidence")
	}
	var storedVersion int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT projection_version FROM mdm_enrolment_device_facts WHERE enrolment_id=$1`, enrolment).Scan(&storedVersion); err != nil || storedVersion != 1 {
		t.Fatal("Owner read rewrote stored v1")
	}
	other := "owner-ddm-other-" + uuid.NewString()
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_devices(device_channel_id) VALUES($1)`, other); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at) VALUES($1,$2,$3,'high','high','{}',decode(repeat('cd',32),'hex'),clock_timestamp())`, uuid.New(), other, endpoint); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE mdm_enrolment_device_facts SET device_facts=jsonb_set(device_facts,'{items}','[]') WHERE enrolment_id=$1`, enrolment); err != nil {
		t.Fatal(err)
	}
	ambiguous, err := service.Device(ctx, owner, endpoint)
	if err != nil || string(wire(ambiguous)["ddmFacts"]) != "null" {
		t.Fatal("ambiguity selected malformed evidence")
	}
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE mdm_agent_device_correlations SET agent_device_id=NULL,status='uncorrelated',confidence='none' WHERE device_channel_id=$1`, other); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Device(ctx, owner, endpoint); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("unique malformed evidence collapsed into absence: %v", err)
	}
}

func TestDeviceListSearchUsesAcknowledgedCorrelatedInventory(t *testing.T) {
	t.Parallel()
	h := startAuthoritativeOwnerReadSchema(t)
	ctx := t.Context()
	owner := seedOwnerReadSession(ctx, t, h, "owner", "general", "active", false)
	endpoint := seedOwnerReadDevice(ctx, t, h, owner.UserID, "Synthetic Mac", "lab", time.Now().UTC())
	service := newOwnerReadTestService(t, h, 100)
	enrolment, command, queue := uuid.New(), uuid.New(), uuid.New()
	channel := "inventory-" + uuid.NewString()
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := h.ApplicationPool().Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO mdm_devices(device_channel_id) VALUES($1)`, channel)
	exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally,supervised) VALUES($1,$2,$2,'device','com.example.test','magic','aa',true,1,true)`, enrolment, channel)
	exec(`INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at) VALUES($1,$2,$3,'verified','verified','{}',decode(repeat('ab',32),'hex'),clock_timestamp())`, uuid.New(), channel, endpoint)
	exec(`INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES($1,$2,'DeviceInformation',decode('01','hex'),clock_timestamp()+interval '1 hour')`, command, uuid.NewString())
	exec(`INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state) VALUES($1,$2,$3,1,'acknowledged')`, queue, enrolment, command)
	exec(`INSERT INTO mdm_inventory_facts(enrolment_id,command_id,request_type,path,value,observed_at) VALUES($1,$2,'DeviceInformation','DeviceInformation/QueryResponses/WiFiMAC','"02:00:00:00:00:0a"',clock_timestamp())`, enrolment, command)
	search := func(want bool) {
		t.Helper()
		page, err := service.ListDevicesQuery(ctx, owner, ListQuery{Search: "00:00:0A", Sort: "createdAt", Direction: "desc"})
		if err != nil {
			t.Fatal(err)
		}
		if want {
			if len(page.Items) != 1 || page.Items[0].ID != endpoint {
				t.Fatalf("wanted correlated endpoint, got %+v", page)
			}
		} else if len(page.Items) != 0 {
			t.Fatalf("searched inventory without a unique acknowledged enrolment: %+v", page)
		}
	}
	search(false)
	exec(`INSERT INTO mdm_command_results(queue_id,enrolment_id,command_id,status,raw_payload) VALUES($1,$2,$3,'Acknowledged',decode('01','hex'))`, queue, enrolment, command)
	search(true)
	other := "inventory-" + uuid.NewString()
	exec(`INSERT INTO mdm_devices(device_channel_id) VALUES($1)`, other)
	exec(`INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at) VALUES($1,$2,$3,'high','high','{}',decode(repeat('cd',32),'hex'),clock_timestamp())`, uuid.New(), other, endpoint)
	search(false)
}

func TestOwnerReadModelsUseAuthoritativeApplicationRoleAndClosedShapes(t *testing.T) {
	t.Parallel()
	harness := startOwnerReadSchema(t)
	ctx := context.Background()
	owner := seedOwnerReadSession(ctx, t, harness, "owner", "general", "active", false)
	service := newOwnerReadTestService(t, harness, 2)

	oldest := seedOwnerReadDevice(ctx, t, harness, owner.UserID, "Old Mac", "lab", time.Date(2026, time.January, 1, 1, 0, 0, 0, time.UTC))
	tieA := seedOwnerReadDevice(ctx, t, harness, owner.UserID, "Tie A", "", time.Date(2026, time.January, 2, 1, 0, 0, 0, time.UTC))
	tieB := seedOwnerReadDevice(ctx, t, harness, owner.UserID, "Tie B", "", time.Date(2026, time.January, 2, 1, 0, 0, 0, time.UTC))
	newest := seedOwnerReadDevice(ctx, t, harness, owner.UserID, "New Mac", "office", time.Date(2026, time.January, 3, 1, 0, 0, 0, time.UTC))
	tieFirst, tieSecond := tieA, tieB
	if tieSecond > tieFirst {
		tieFirst, tieSecond = tieSecond, tieFirst
	}

	first, err := service.ListDevices(ctx, owner, "")
	if err != nil {
		t.Fatalf("ListDevices first page: %v", err)
	}
	if len(first.Items) != 2 || first.NextCursor == nil || first.Items[0].ID != newest || first.Items[1].ID != tieFirst {
		t.Fatalf("first device page = %#v", first)
	}
	if first.Items[1].Placement != nil || first.Items[0].ApprovingOwnerUserID == nil || *first.Items[0].ApprovingOwnerUserID != owner.UserID || first.Items[0].EndpointUpdateVariant != "test" {
		t.Fatalf("device projection did not preserve null placement/audit approver: %#v", first.Items)
	}
	if first.Items[0].UpdateRing == nil || *first.Items[0].UpdateRing != "broad" {
		t.Fatalf("Owner device projection did not include the default update ring: %#v", first.Items[0])
	}
	second, err := service.ListDevices(ctx, owner, *first.NextCursor)
	if err != nil {
		t.Fatalf("ListDevices second page: %v", err)
	}
	if len(second.Items) != 2 || second.NextCursor != nil || second.Items[0].ID != tieSecond || second.Items[1].ID != oldest {
		t.Fatalf("second device page = %#v", second)
	}
	detail, err := service.Device(ctx, owner, newest)
	if err != nil || detail.Name != "New Mac" || detail.Placement == nil || *detail.Placement != "office" || detail.EndpointUpdateVariant != "test" {
		t.Fatalf("Device detail = %#v, %v", detail, err)
	}

	seedOwnerReadInventory(ctx, t, harness, newest)
	inventory, err := service.Inventory(ctx, owner, newest, "")
	if err != nil {
		t.Fatalf("Inventory first page: %v", err)
	}
	if inventory.DeviceID != newest || len(inventory.Items) != 2 || inventory.NextCursor == nil || inventory.Items[0].Kind != "cask" || inventory.Items[1].Kind != "formula" || inventory.Items[1].Tap != nil || !inventory.Items[1].Outdated || inventory.Items[1].CurrentVersion == nil {
		t.Fatalf("inventory projection = %#v", inventory)
	}
	inventorySecond, err := service.Inventory(ctx, owner, newest, *inventory.NextCursor)
	if err != nil || len(inventorySecond.Items) != 1 || inventorySecond.NextCursor != nil || inventorySecond.Items[0].Token != "zsh" {
		t.Fatalf("inventory second page = %#v, %v", inventorySecond, err)
	}

	defaultPolicy, err := service.Policy(ctx, owner)
	if err != nil {
		t.Fatalf("default Policy: %v", err)
	}
	if defaultPolicy.Policy.ID != nil || defaultPolicy.Policy.Revision != 0 || defaultPolicy.Policy.Formulae.Admission != "open" || defaultPolicy.Policy.Formulae.Allowed == nil || defaultPolicy.Policy.Casks.Prohibited == nil || defaultPolicy.Policy.ForbiddenLicences == nil || defaultPolicy.Policy.ForbiddenPackages == nil || defaultPolicy.Policy.AllowedTaps == nil {
		t.Fatalf("default policy = %#v", defaultPolicy)
	}
	seedOwnerReadPolicy(ctx, t, harness, owner.UserID)
	current, err := service.Policy(ctx, owner)
	if err != nil {
		t.Fatalf("current Policy: %v", err)
	}
	if got := current.Policy; len(got.ForbiddenLicences) != 2 || got.ForbiddenLicences[0] != "Apache-2.0" || len(got.ForbiddenPackages) != 1 || got.ForbiddenPackages[0] != (PolicyPackageReference{Kind: "formula", Identity: "homebrew/core/example"}) || len(got.AllowedTaps) != 1 || got.AllowedTaps[0] != "homebrew/core" {
		t.Fatalf("current policy terms = %#v", got)
	}
	if current.Policy.ID == nil || current.Policy.Revision != 1 || current.Policy.ActivatedAt == nil || current.Policy.ActivatedByOwnerUserID == nil || *current.Policy.ActivatedByOwnerUserID != owner.UserID || current.Policy.Formulae.Admission != "allowlist" || len(current.Policy.Formulae.Allowed) != 1 {
		t.Fatalf("current policy = %#v", current)
	}
}

func TestFleetMDMEnrolmentProjectionUsesOnlyCorrelatedDeviceChannel(t *testing.T) {
	t.Parallel()
	harness := startAuthoritativeOwnerReadSchema(t)
	ctx := context.Background()
	owner := seedOwnerReadSession(ctx, t, harness, "owner", "general", "active", false)
	service := newOwnerReadTestService(t, harness, 10)
	deviceID := seedOwnerReadDevice(ctx, t, harness, owner.UserID, "Correlated Mac", "lab", time.Now().UTC())
	otherID := seedOwnerReadDevice(ctx, t, harness, owner.UserID, "Other Mac", "lab", time.Now().UTC().Add(-time.Minute))
	for _, channel := range []string{"correlated", "uncorrelated"} {
		if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_devices(device_channel_id) VALUES($1)`, channel); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_agent_device_correlations(id, device_channel_id, agent_device_id, status, confidence, evidence, evidence_digest, evaluated_at) VALUES($1,'correlated',$2,'high','high','{}',decode(repeat('ab',32),'hex'),clock_timestamp())`, uuid.New(), deviceID); err != nil {
		t.Fatal(err)
	}
	oldMDMContact := time.Now().UTC().Truncate(time.Second).AddDate(0, 0, -400)
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally,supervised,last_seen_at) VALUES($1,'correlated','correlated','device','topic','magic','aa',true,1,true,$2)`, uuid.New(), oldMDMContact); err != nil {
		t.Fatal(err)
	}
	suggested, err := service.ListDevicesQuery(ctx, owner, ListQuery{})
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range suggested.Items {
		if item.MDMEnrolment != nil {
			t.Fatalf("suggestion exposed an MDM target: %+v", item.MDMEnrolment)
		}
	}
	if _, err := harness.ApplicationPool().Exec(ctx, "UPDATE mdm_agent_device_correlations SET status='verified',confidence='verified' WHERE device_channel_id='correlated'"); err != nil {
		t.Fatal(err)
	}
	page, err := service.ListDevicesQuery(ctx, owner, ListQuery{})
	if err != nil {
		t.Fatal(err)
	}
	var sawCorrelated, sawUncorrelated bool
	for _, item := range page.Items {
		switch item.ID {
		case deviceID:
			sawCorrelated = true
			if item.MDMEnrolment == nil || item.MDMEnrolment.Status != "enrolled" || item.MDMEnrolment.Supervised == nil || !*item.MDMEnrolment.Supervised {
				t.Fatalf("correlated enrolment = %#v", item.MDMEnrolment)
			}
			if got := item.MDMEnrolment.Inactivity; got == nil || got.HiddenByDefault || !got.LastSeenAt.Equal(oldMDMContact) {
				t.Fatalf("MDM inactivity must use the correlated MDM check-in, not agent activity: %+v", got)
			}
		case otherID:
			sawUncorrelated = true
			if item.MDMEnrolment != nil {
				t.Fatalf("uncorrelated endpoint gained MDM enrolment: %#v", item.MDMEnrolment)
			}
		}
	}
	if !sawCorrelated || !sawUncorrelated {
		t.Fatalf("fleet page omitted seeded endpoints: correlated=%t uncorrelated=%t", sawCorrelated, sawUncorrelated)
	}
}

func TestDeviceScopedApproverNameFromPersistedUserForOperator(t *testing.T) {
	t.Parallel()
	harness := startOwnerReadSchema(t)
	ctx := context.Background()
	owner := seedOwnerReadSession(ctx, t, harness, "owner", "general", "active", false)
	operator := seedOwnerReadSession(ctx, t, harness, "operator", "general", "active", false)
	deviceID := seedOwnerReadDevice(ctx, t, harness, owner.UserID, "Named Mac", "lab", time.Now().UTC())
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE users SET display_name='Alex Owner', display_name_source='owner-maintained', display_name_updated_at=now(), display_name_updated_by_user_id=$1 WHERE id=$1`, owner.UserID); err != nil {
		t.Fatal(err)
	}
	service := newOwnerReadTestService(t, harness, 2)
	device, err := service.Device(ctx, operator, deviceID)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(device)
	if err != nil {
		t.Fatal(err)
	}
	var projection struct {
		ApprovingOwnerDisplayName *string `json:"approvingOwnerDisplayName"`
	}
	if err := json.Unmarshal(raw, &projection); err != nil || projection.ApprovingOwnerDisplayName == nil || *projection.ApprovingOwnerDisplayName != "Alex Owner" {
		t.Fatalf("operator scoped approver projection = %s, %v", raw, err)
	}
}

func TestOwnerDeviceMissingReadDoesNotEmitTransactionFailure(t *testing.T) {
	t.Parallel()
	harness := startOwnerReadSchema(t)
	ctx := context.Background()
	owner := seedOwnerReadSession(ctx, t, harness, "owner", "general", "active", false)
	service := newOwnerReadTestService(t, harness, 2)
	deviceID := seedOwnerReadDevice(ctx, t, harness, owner.UserID, "Present Mac", "lab", time.Now().UTC())
	var logs bytes.Buffer
	loggedCtx := obs.WithLogger(ctx, slog.New(slog.NewJSONHandler(&logs, nil)))

	missingID := uuid.NewString()
	if _, err := service.Device(loggedCtx, owner, missingID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Device(missing) error = %v, want ErrNotFound", err)
	}
	if strings.Contains(logs.String(), string(obs.EventTransactionFailed)) {
		t.Fatalf("expected missing device emitted transaction failure: %s", logs.String())
	}
	detail, err := service.Device(loggedCtx, owner, deviceID)
	if err != nil || detail.ID != deviceID || detail.Name != "Present Mac" {
		t.Fatalf("Device(present) = %#v, %v", detail, err)
	}
	if strings.Contains(logs.String(), string(obs.EventTransactionFailed)) {
		t.Fatalf("valid device read emitted transaction failure: %s", logs.String())
	}
}

func TestOwnerMissingEndpointReadsDoNotEmitTransactionFailure(t *testing.T) {
	t.Parallel()
	harness := startOwnerReadSchema(t)
	ctx := context.Background()
	owner := seedOwnerReadSession(ctx, t, harness, "owner", "general", "active", false)
	service := newOwnerReadTestService(t, harness, 2)
	missingID := uuid.NewString()
	observationID := uuid.NewString()
	tests := []struct {
		name string
		read func(context.Context) error
	}{
		{"InventoryHistory", func(ctx context.Context) error {
			_, err := service.InventoryHistory(ctx, owner, missingID, "")
			return err
		}},
		{"InventoryHistoryQuery", func(ctx context.Context) error {
			_, err := service.InventoryHistoryQuery(ctx, owner, missingID, DepthQuery{Sort: "acceptedAt", Direction: "desc"})
			return err
		}},
		{"InventoryHistoryDiff", func(ctx context.Context) error {
			_, err := service.InventoryHistoryDiff(ctx, owner, missingID, observationID, observationID, "")
			return err
		}},
		{"InventoryHistoryDiffQuery", func(ctx context.Context) error {
			_, err := service.InventoryHistoryDiffQuery(ctx, owner, missingID, observationID, observationID, DepthQuery{Sort: "identity", Direction: "asc"})
			return err
		}},
		{"ComplianceHistory", func(ctx context.Context) error {
			_, err := service.ComplianceHistory(ctx, owner, missingID, "")
			return err
		}},
		{"ComplianceHistoryQuery", func(ctx context.Context) error {
			_, err := service.ComplianceHistoryQuery(ctx, owner, missingID, DepthQuery{Sort: "acceptedAt", Direction: "desc"})
			return err
		}},
		{"Timeline", func(ctx context.Context) error { _, err := service.Timeline(ctx, owner, missingID, ""); return err }},
		{"TimelineQuery", func(ctx context.Context) error {
			_, err := service.TimelineQuery(ctx, owner, missingID, DepthQuery{Sort: "occurredAt", Direction: "desc"})
			return err
		}},
		{"Inventory", func(ctx context.Context) error { _, err := service.Inventory(ctx, owner, missingID, ""); return err }},
		{"InventoryQuery", func(ctx context.Context) error {
			_, err := service.InventoryQuery(ctx, owner, missingID, DepthQuery{Sort: "identity", Direction: "asc"})
			return err
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var logs bytes.Buffer
			loggedCtx := obs.WithLogger(ctx, slog.New(slog.NewJSONHandler(&logs, nil)))
			if err := test.read(loggedCtx); !errors.Is(err, ErrNotFound) {
				t.Fatalf("missing endpoint error = %v, want ErrNotFound", err)
			}
			if strings.Contains(logs.String(), string(obs.EventTransactionFailed)) {
				t.Fatalf("expected missing endpoint emitted transaction failure: %s", logs.String())
			}
		})
	}
}

func TestFleetReadsSurviveAPreauthorizedEndpoint(t *testing.T) {
	t.Parallel()
	harness := startAuthoritativeOwnerReadSchema(t)
	ctx := context.Background()
	owner := seedOwnerReadSession(ctx, t, harness, "owner", "general", "active", false)
	service := newOwnerReadTestService(t, harness, 10)
	now := time.Date(2026, time.September, 20, 12, 0, 0, 0, time.UTC)
	interactiveID := seedOwnerReadDevice(ctx, t, harness, owner.UserID, "Interactive Mac", "lab", now.Add(-time.Minute))
	preauthorizedID := seedOwnerReadPreauthorizedDevice(ctx, t, harness, owner, "Pre-authorised Mac", now)

	listed, err := service.ListDevices(ctx, owner, "")
	if err != nil || len(listed.Items) != 2 {
		t.Fatalf("ListDevices()=%#v err=%v", listed, err)
	}
	foundSources := map[string]string{}
	for _, item := range listed.Items {
		foundSources[item.ID] = item.EnrollmentApprovalSource
	}
	if foundSources[interactiveID] != "interactive" || foundSources[preauthorizedID] != "preauthorized" {
		t.Fatalf("sources=%#v", foundSources)
	}
	searched, err := service.ListDevicesQuery(ctx, owner, ListQuery{Search: "Pre-authorised", Sort: "createdAt", Direction: "desc", Filters: map[string]string{}})
	if err != nil || len(searched.Items) != 1 || searched.Items[0].ID != preauthorizedID || searched.Items[0].ApprovingOwnerUserID != nil {
		t.Fatalf("ListDevicesQuery()=%#v err=%v", searched, err)
	}
	detail, err := service.Device(ctx, owner, preauthorizedID)
	if err != nil || detail.EnrollmentApprovalSource != "preauthorized" || detail.ApprovingOwnerUserID != nil {
		t.Fatalf("Device()=%#v err=%v", detail, err)
	}
}

func TestOwnerReadsPreserveDurableEndpointMetadataAfterEnrollmentClaimRedaction(t *testing.T) {
	t.Parallel()
	harness := startOwnerReadSchema(t)
	ctx := context.Background()
	owner := seedOwnerReadSession(ctx, t, harness, "owner", "general", "active", false)
	service := newOwnerReadTestService(t, harness, 2)

	deviceID := seedOwnerReadDevice(ctx, t, harness, owner.UserID, "Build Mac", "engineering/macos", time.Date(2026, time.January, 1, 1, 0, 0, 0, time.UTC))
	if _, err := harness.ApplicationPool().Exec(ctx, `
		UPDATE device_enrollment_claims
		SET status = 'expired', proposed_name = '[retention-redacted]', proposed_placement = NULL
		WHERE reserved_device_id = $1`, deviceID); err != nil {
		t.Fatalf("redact transient enrollment metadata: %v", err)
	}

	detail, err := service.Device(ctx, owner, deviceID)
	if err != nil {
		t.Fatalf("Device() after claim redaction: %v", err)
	}
	if detail.Name != "Build Mac" || detail.Placement == nil || *detail.Placement != "engineering/macos" {
		t.Fatalf("Device() after claim redaction = %#v", detail)
	}
	page, err := service.ListDevices(ctx, owner, "")
	if err != nil {
		t.Fatalf("ListDevices() after claim redaction: %v", err)
	}
	if len(page.Items) != 1 || page.Items[0].Name != "Build Mac" || page.Items[0].Placement == nil || *page.Items[0].Placement != "engineering/macos" {
		t.Fatalf("ListDevices() after claim redaction = %#v", page)
	}
}

func TestOwnerDeviceProjectionUsesStoredPlatformWhenFactsAreAbsent(t *testing.T) {
	t.Parallel()
	harness := startOwnerReadSchema(t)
	ctx := context.Background()
	owner := seedOwnerReadSession(ctx, t, harness, "owner", "general", "active", false)
	service := newOwnerReadTestService(t, harness, 2)

	macID := seedOwnerReadDeviceWithPlatform(ctx, t, harness, owner.UserID, "Stored Mac", "lab", "macos", time.Date(2026, time.January, 1, 1, 0, 0, 0, time.UTC))
	linuxID := seedOwnerReadDeviceWithPlatform(ctx, t, harness, owner.UserID, "Stored Linux", "lab", "linux", time.Date(2026, time.January, 2, 1, 0, 0, 0, time.UTC))

	page, err := service.ListDevices(ctx, owner, "")
	if err != nil {
		t.Fatalf("ListDevices: %v", err)
	}
	if len(page.Items) != 2 || page.Items[0].ID != linuxID || page.Items[0].Platform != "linux" || page.Items[1].ID != macID || page.Items[1].Platform != "macos" {
		t.Fatalf("ListDevices platform projection = %#v", page.Items)
	}
	for _, item := range page.Items {
		if item.Facts != nil {
			t.Fatalf("ListDevices inferred facts for %s: %#v", item.ID, item.Facts)
		}
	}

	for _, want := range []struct {
		id       string
		platform string
	}{
		{id: macID, platform: "macos"},
		{id: linuxID, platform: "linux"},
	} {
		detail, err := service.Device(ctx, owner, want.id)
		if err != nil {
			t.Fatalf("Device(%s): %v", want.id, err)
		}
		if detail.Platform != want.platform || detail.Facts != nil {
			t.Fatalf("Device(%s) platform/facts = %q/%#v", want.id, detail.Platform, detail.Facts)
		}
	}
}

func TestFleetListsKeepClassifiedEndpointsReachableAlongsideUnknownPlatform(t *testing.T) {
	t.Parallel()
	harness := startOwnerReadSchema(t)
	// An endpoint no platform was ever recorded for, which the current
	// constraints no longer let in.
	if _, err := harness.MigrationPool().Exec(context.Background(), `ALTER TABLE managed_endpoints ALTER COLUMN platform DROP NOT NULL, ALTER COLUMN homebrew_prefix DROP NOT NULL`); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	owner := seedOwnerReadSession(ctx, t, harness, "owner", "general", "active", false)
	service := newOwnerReadTestService(t, harness, 1)
	knownAt := time.Date(2026, time.January, 1, 1, 0, 0, 0, time.UTC)
	knownID := seedOwnerReadDeviceWithPlatform(ctx, t, harness, owner.UserID, "Classified Mac", "lab", "macos", knownAt)
	unknownID := uuid.NewString()
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO managed_endpoints (id, name, endpoint_update_variant, status, enrollment_approving_owner_user_id, created_at, last_seen_at)
		VALUES ($1, 'Unknown endpoint', 'test', 'active', $2, $3, $3)`, unknownID, owner.UserID, knownAt.Add(time.Hour)); err != nil {
		t.Fatalf("seed unknown endpoint: %v", err)
	}

	tests := []struct {
		name string
		list func() (DevicePage, error)
	}{
		{"legacy list", func() (DevicePage, error) { return service.ListDevices(ctx, owner, "") }},
		{"query list", func() (DevicePage, error) {
			return service.ListDevicesQuery(ctx, owner, ListQuery{Sort: "createdAt", Direction: "desc"})
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			page, err := test.list()
			if err != nil {
				t.Fatalf("classified endpoint list failed beside an unknown endpoint: %v", err)
			}
			if len(page.Items) != 1 || page.Items[0].ID != knownID || page.Items[0].Platform != "macos" || page.NextCursor != nil {
				t.Fatalf("classified endpoint list = %#v; want only the known Mac and no next page", page)
			}
		})
	}
	if _, err := service.Device(ctx, owner, unknownID); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("unknown endpoint detail error = %v; want ErrUnavailable", err)
	}
}

func TestFleetListWithholdsAMacOSShapedFactsSummaryFromALinuxEndpoint(t *testing.T) {
	t.Parallel()
	harness := startOwnerReadSchema(t)
	ctx := context.Background()
	owner := seedOwnerReadSession(ctx, t, harness, "owner", "general", "active", false)
	service := newOwnerReadTestService(t, harness, 10)
	macID := seedOwnerReadDeviceWithPlatform(ctx, t, harness, owner.UserID, "Mac with facts", "lab", "macos", time.Date(2026, time.January, 1, 1, 0, 0, 0, time.UTC))
	linuxID := seedOwnerReadDeviceWithPlatform(ctx, t, harness, owner.UserID, "Linux with a stray reading", "lab", "linux", time.Date(2026, time.January, 2, 1, 0, 0, 0, time.UTC))
	for _, id := range []string{macID, linuxID} {
		observation := uuid.NewString()
		if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_fact_observations (id, device_id, collected_at, accepted_at, content_digest, facts)
			VALUES ($1, $2, clock_timestamp(), clock_timestamp(), $3, '{"operatingSystem":{"version":"26.0","build":"25A1"},"hardware":{"architecture":"arm64","serialNumber":"SERIAL-STRAY"}}'::jsonb)`, observation, id, []byte(observation + observation)[:32]); err != nil {
			t.Fatalf("seed facts: %v", err)
		}
		if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_fact_heads (device_id, observation_id, collected_at, accepted_at)
			SELECT $2, $1, collected_at, accepted_at FROM device_fact_observations WHERE id = $1`, observation, id); err != nil {
			t.Fatalf("seed head: %v", err)
		}
	}
	page, err := service.ListDevices(ctx, owner, "")
	if err != nil || len(page.Items) != 2 {
		t.Fatalf("ListDevices = %#v, %v", page.Items, err)
	}
	for _, item := range page.Items {
		switch item.ID {
		case macID:
			if item.Facts == nil || item.Facts.SerialNumber == nil {
				t.Fatalf("the Mac lost its facts summary: %#v", item.Facts)
			}
		case linuxID:
			if item.Facts != nil {
				t.Fatalf("the Linux endpoint listed a macOS-only facts summary: %#v", item.Facts)
			}
		}
	}
}

// A Linux reading is summarised with its distribution and no macOS build.
func TestFleetListSummarisesALinuxReading(t *testing.T) {
	harness := startOwnerReadSchema(t)
	ctx := context.Background()
	owner := seedOwnerReadSession(ctx, t, harness, "owner", "general", "active", false)
	service := newOwnerReadTestService(t, harness, 10)
	linuxID := seedOwnerReadDeviceWithPlatform(ctx, t, harness, owner.UserID, "Linux box", "lab", "linux", time.Date(2026, time.January, 2, 1, 0, 0, 0, time.UTC))
	observation := uuid.NewString()
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_fact_observations (id, device_id, collected_at, accepted_at, content_digest, facts)
		VALUES ($1, $2, clock_timestamp(), clock_timestamp(), $3, '{"platform":"linux","operatingSystem":{"name":"Linux","distributionId":"debian","version":"13"},"hardware":{"architecture":"arm64","modelIdentifier":null,"serialNumber":null}}'::jsonb)`, observation, linuxID, []byte(observation)[:32]); err != nil {
		t.Fatalf("seed facts: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_fact_heads (device_id, observation_id, collected_at, accepted_at)
		SELECT $2, $1, collected_at, accepted_at FROM device_fact_observations WHERE id = $1`, observation, linuxID); err != nil {
		t.Fatalf("seed head: %v", err)
	}
	page, err := service.ListDevices(ctx, owner, "")
	if err != nil || len(page.Items) != 1 || page.Items[0].Facts == nil {
		t.Fatalf("ListDevices = %#v, %v", page.Items, err)
	}
	raw, err := json.Marshal(page.Items[0].Facts)
	if err != nil {
		t.Fatal(err)
	}
	for _, member := range []string{`"osVersion":"13"`, `"osBuild":""`, `"distributionId":"debian"`, `"architecture":"arm64"`} {
		if !strings.Contains(string(raw), member) {
			t.Fatalf("Linux summary %s lacks %s", raw, member)
		}
	}
}

func TestDeviceListQueryUsesGlobalOrderingAndBindsCursorToNormalizedControls(t *testing.T) {
	t.Parallel()
	harness := startAuthoritativeOwnerReadSchema(t)
	ctx := context.Background()
	owner := seedOwnerReadSession(ctx, t, harness, "owner", "general", "active", false)
	service := newOwnerReadTestService(t, harness, 1)
	firstID := seedOwnerReadDevice(ctx, t, harness, owner.UserID, "Alpha Mac", "lab", time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC))
	secondID := seedOwnerReadDevice(ctx, t, harness, owner.UserID, "Beta Mac", "office", time.Date(2026, time.January, 2, 0, 0, 0, 0, time.UTC))
	serialObservationID := uuid.NewString()
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_fact_observations (id, device_id, collected_at, accepted_at, content_digest, facts)
		VALUES ($1, $2, clock_timestamp(), clock_timestamp(), decode(repeat('aa', 32), 'hex'), '{"operatingSystem":{"version":"26.0","build":"25A1"},"hardware":{"architecture":"arm64","serialNumber":"SERIAL-WAVE67"}}'::jsonb)`, serialObservationID, secondID); err != nil {
		t.Fatalf("seed serial-number device facts: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_fact_heads (device_id, observation_id, collected_at, accepted_at)
		SELECT $2, $1, collected_at, accepted_at FROM device_fact_observations WHERE id = $1`, serialObservationID, secondID); err != nil {
		t.Fatalf("seed serial-number device-fact head: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE managed_endpoints SET update_ring = 'early' WHERE id = $1`, secondID); err != nil {
		t.Fatalf("set update ring: %v", err)
	}
	query := ListQuery{Search: "mac", Sort: "name", Direction: "asc", Filters: map[string]string{"ring": "broad"}}
	page, err := service.ListDevicesQuery(ctx, owner, query)
	if err != nil || len(page.Items) != 1 || page.Items[0].ID != firstID || page.NextCursor != nil {
		t.Fatalf("filtered queried device page = %#v, %v", page, err)
	}
	query = ListQuery{Search: "mac", Sort: "name", Direction: "asc", Filters: map[string]string{}}
	page, err = service.ListDevicesQuery(ctx, owner, query)
	if err != nil || len(page.Items) != 1 || page.Items[0].ID != firstID || page.NextCursor == nil {
		t.Fatalf("first queried device page = %#v, %v", page, err)
	}
	next, err := service.ListDevicesQuery(ctx, owner, ListQuery{Search: "mac", Sort: "name", Direction: "asc", Cursor: *page.NextCursor, Filters: map[string]string{}})
	if err != nil || len(next.Items) != 1 || next.Items[0].ID != secondID || next.NextCursor != nil {
		t.Fatalf("second queried device page = %#v, %v", next, err)
	}
	if _, err := service.ListDevicesQuery(ctx, owner, ListQuery{Search: "different", Sort: "name", Direction: "asc", Cursor: *page.NextCursor, Filters: map[string]string{}}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("query-mismatched cursor error = %v, want invalid input", err)
	}
	serialPage, err := service.ListDevicesQuery(ctx, owner, ListQuery{Search: "SERIAL-WAVE67", Sort: "name", Direction: "asc", Filters: map[string]string{}})
	if err != nil || len(serialPage.Items) != 1 || serialPage.Items[0].ID != secondID {
		t.Fatalf("serial-number queried device page = %#v, %v", serialPage, err)
	}
}

func TestOwnerDeviceLivenessProjectionIsActiveOnlyAndStableAcrossPages(t *testing.T) {
	t.Parallel()
	harness := startAuthoritativeOwnerReadSchema(t)
	ctx := context.Background()
	owner := seedOwnerReadSession(ctx, t, harness, "owner", "general", "active", false)
	service := newOwnerReadTestService(t, harness, 1)

	currentFirstID := seedOwnerReadDevice(ctx, t, harness, owner.UserID, "Alpha Current", "lab", time.Now().UTC().Add(-48*time.Hour))
	currentSecondID := seedOwnerReadDevice(ctx, t, harness, owner.UserID, "Beta Current", "lab", time.Now().UTC().Add(-72*time.Hour))
	staleID := seedOwnerReadDevice(ctx, t, harness, owner.UserID, "Gamma Stale", "lab", time.Now().UTC().Add(-8*24*time.Hour))
	retiredID := seedOwnerReadDevice(ctx, t, harness, owner.UserID, "Delta Retired", "lab", time.Now().UTC().Add(-24*time.Hour))
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE managed_endpoints SET first_authoritative_activity_at = last_seen_at WHERE id = ANY($1::uuid[])`, []string{currentFirstID, currentSecondID, staleID}); err != nil {
		t.Fatalf("seed authoritative activity: %v", err)
	}
	var retiredAt time.Time
	if err := harness.ApplicationPool().QueryRow(ctx, `
		WITH retirement AS (SELECT clock_timestamp() AS retired_at)
		UPDATE managed_endpoints
		SET status = 'revoked', revoked_at = retirement.retired_at, retired_at = retirement.retired_at, retired_by_owner_user_id = $2
		FROM retirement
		WHERE id = $1
		RETURNING managed_endpoints.retired_at`, retiredID, owner.UserID).Scan(&retiredAt); err != nil {
		t.Fatalf("retire endpoint fixture: %v", err)
	}

	query := ListQuery{Sort: "name", Direction: "asc", Filters: map[string]string{"liveness": "current"}}
	first, err := service.ListDevicesQuery(ctx, owner, query)
	if err != nil || len(first.Items) != 1 || first.Items[0].ID != currentFirstID || first.NextCursor == nil {
		t.Fatalf("first current page = %#v, %v", first, err)
	}
	if first.LivenessEvaluation.PolicyRevision != 1 || first.LivenessEvaluation.EvaluatedAt.IsZero() ||
		first.LivenessEvaluation.EvaluatedAt.Sub(first.LivenessEvaluation.StaleCutoff) != 7*24*time.Hour {
		t.Fatalf("first liveness evaluation = %#v", first.LivenessEvaluation)
	}
	assertDeviceLiveness(t, first.Items[0], "active", "current")
	tampered, err := parseBoundListCursor(*first.NextCursor, query, fleetConsoleView)
	if err != nil {
		t.Fatalf("parse issued liveness cursor: %v", err)
	}
	tampered.Evaluation.StaleCutoff = tampered.Evaluation.StaleCutoff.Add(-24 * time.Hour)
	tamperedCursor := encodeBoundListCursorCanonical(tampered)
	if _, err := service.ListDevicesQuery(ctx, owner, ListQuery{Sort: query.Sort, Direction: query.Direction, Filters: query.Filters, Cursor: tamperedCursor}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("tampered liveness evaluation error = %v, want invalid input", err)
	}

	if _, err := harness.AdminPool().Exec(ctx, `UPDATE endpoint_liveness_runtime_policy SET revision = 2, stale_after = interval '1 day' WHERE singleton`); err != nil {
		t.Fatalf("change liveness policy between pages: %v", err)
	}
	query.Cursor = *first.NextCursor
	second, err := service.ListDevicesQuery(ctx, owner, query)
	if err != nil || len(second.Items) != 1 || second.Items[0].ID != currentSecondID || second.NextCursor != nil {
		t.Fatalf("second current page = %#v, %v", second, err)
	}
	if second.LivenessEvaluation != first.LivenessEvaluation {
		t.Fatalf("continued evaluation = %#v, want %#v", second.LivenessEvaluation, first.LivenessEvaluation)
	}
	assertDeviceLiveness(t, second.Items[0], "active", "current")

	if _, err := harness.AdminPool().Exec(ctx, `UPDATE endpoint_liveness_runtime_policy SET revision = 3, stale_after = interval '7 days' WHERE singleton`); err != nil {
		t.Fatalf("restore seven-day liveness policy: %v", err)
	}
	stale, err := service.ListDevicesQuery(ctx, owner, ListQuery{Filters: map[string]string{"liveness": "stale"}})
	if err != nil || len(stale.Items) != 1 || stale.Items[0].ID != staleID {
		t.Fatalf("stale-only page = %#v, %v", stale, err)
	}
	assertDeviceLiveness(t, stale.Items[0], "active", "stale")

	retired, err := service.Device(ctx, owner, retiredID)
	if err != nil {
		t.Fatalf("retired Device() = %#v, %v", retired, err)
	}
	if retired.AuthorityStatus != "revoked" || retired.Liveness != nil || retired.RetiredAt == nil || !retired.RetiredAt.Equal(retiredAt) ||
		retired.RetiredByOwnerUserID == nil || *retired.RetiredByOwnerUserID != owner.UserID || retired.LivenessEvaluation == nil || retired.LivenessEvaluation.PolicyRevision != 3 {
		t.Fatalf("retired device projection = %#v", retired)
	}
	retiredPage, err := service.ListDevicesQuery(ctx, owner, ListQuery{Filters: map[string]string{"retired": "true"}})
	if err != nil || len(retiredPage.Items) != 1 || retiredPage.Items[0].ID != retiredID {
		t.Fatalf("retired drill-through = %#v, %v", retiredPage, err)
	}

	query = ListQuery{Sort: "name", Direction: "desc", Filters: map[string]string{"retired": "false"}}
	wantIDs := []string{staleID, currentSecondID, currentFirstID}
	for index, wantID := range wantIDs {
		page, err := service.ListDevicesQuery(ctx, owner, query)
		if err != nil || len(page.Items) != 1 || page.Items[0].ID != wantID || (page.NextCursor != nil) != (index < len(wantIDs)-1) {
			t.Fatalf("non-retired page %d = %#v, %v, want %s", index+1, page, err, wantID)
		}
		if page.NextCursor != nil {
			query.Cursor = *page.NextCursor
		}
	}
}

func TestOwnerDashboardUsesPersistedEmptyProjections(t *testing.T) {
	t.Parallel()
	harness := startAuthoritativeOwnerReadSchema(t)
	ctx := context.Background()
	owner := seedOwnerReadSession(ctx, t, harness, "owner", "general", "active", false)
	service := newOwnerReadTestService(t, harness, 10)

	dashboard, err := service.Dashboard(ctx, owner)
	if err != nil {
		t.Fatalf("Dashboard() error = %v", err)
	}
	if dashboard.OutdatedPackages == nil || dashboard.OutdatedPackages.Count != 0 || len(dashboard.OutdatedPackages.Packages) != 0 || dashboard.OutdatedPackages.ObservedAt != nil {
		t.Fatalf("outdated package tile = %#v", dashboard.OutdatedPackages)
	}
	if dashboard.AgentReleaseMismatch == nil || dashboard.AgentReleaseMismatch.Count != 0 || dashboard.AgentReleaseMismatch.ObservedAt != nil {
		t.Fatalf("agent release mismatch tile = %#v", dashboard.AgentReleaseMismatch)
	}
	if dashboard.Liveness == nil || dashboard.Liveness.Current != 0 || dashboard.Liveness.Stale != 0 || dashboard.Liveness.Retired != 0 || dashboard.Liveness.NeverSeen == nil || *dashboard.Liveness.NeverSeen != 0 || dashboard.Liveness.ObservedAt != nil {
		t.Fatalf("liveness tile = %#v", dashboard.Liveness)
	}
	if dashboard.PolicyDeviation == nil || dashboard.PolicyDeviation.Count != 0 || dashboard.PolicyDeviation.ObservedAt != nil {
		t.Fatalf("policy tile = %#v", dashboard.PolicyDeviation)
	}
	if dashboard.Operations == nil || dashboard.Operations.Running != 0 || dashboard.Operations.Queued != 0 || dashboard.Operations.RecentlyFailed != 0 || dashboard.Operations.ObservedAt != nil {
		t.Fatalf("operations tile = %#v", dashboard.Operations)
	}
	operator := seedOwnerReadSession(ctx, t, harness, "operator", "general", "active", false)
	operatorDashboard, err := service.Dashboard(ctx, operator)
	if err != nil || operatorDashboard.AgentReleaseMismatch != nil || operatorDashboard.Liveness == nil || operatorDashboard.Operations == nil || operatorDashboard.PolicyDeviation == nil {
		t.Fatalf("operator dashboard = %#v, %v", operatorDashboard, err)
	}
}

func TestOwnerDashboardDrillThroughFiltersMatchPersistedDefinitions(t *testing.T) {
	t.Parallel()
	harness := startAuthoritativeOwnerReadSchema(t)
	ctx := context.Background()
	owner := seedOwnerReadSession(ctx, t, harness, "owner", "general", "active", false)
	service := newOwnerReadTestService(t, harness, 10)
	deviceID := seedOwnerReadDevice(ctx, t, harness, owner.UserID, "Drill-through Mac", "lab", time.Now().UTC())
	seedOwnerReadInventoryWithAgentVersion(ctx, t, harness, deviceID, "0.1.0-wave17.abcdef0")
	dashboard, err := service.Dashboard(ctx, owner)
	if err != nil || dashboard.Liveness == nil || dashboard.Liveness.NeverSeen == nil || *dashboard.Liveness.NeverSeen != 1 {
		t.Fatalf("never-seen dashboard = %#v, %v", dashboard.Liveness, err)
	}
	neverSeen, err := service.ListDevicesQuery(ctx, owner, ListQuery{Filters: map[string]string{"liveness": "never-seen"}})
	if err != nil || len(neverSeen.Items) != 1 || neverSeen.Items[0].ID != deviceID || neverSeen.Items[0].Liveness == nil || *neverSeen.Items[0].Liveness != "never-seen" {
		t.Fatalf("never-seen drill-through = %#v, %v", neverSeen, err)
	}

	releaseID := uuid.NewString()
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO endpoint_update_releases (id, release_version, endpoint_update_variant, created_by_user_id, created_at) VALUES ($1, '0.2.0-wave17.abcdef0', 'test', $2, clock_timestamp())`, releaseID, owner.UserID); err != nil {
		t.Fatalf("seed active release: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO endpoint_update_rollout_rings (release_id, ring, state, updated_at) VALUES ($1, 'broad', 'active', clock_timestamp())`, releaseID); err != nil {
		t.Fatalf("seed active rollout: %v", err)
	}
	executionID := uuid.NewString()
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO homebrew_containment_reports (device_id, execution_id, request_digest, operation, target_kind, target_identity, effective_revision, authenticated_envelope_digest, plan_digest, pre_state_digest, outcome, compliance_status, accepted_at) VALUES ($1, $2, $3, 'install', 'formula', 'homebrew/core/tree', 1, 'envelope', 'plan', 'pre', 'target-denied', 'non-compliant', clock_timestamp())`, deviceID, executionID, make([]byte, sha256.Size)); err != nil {
		t.Fatalf("seed non-compliant report: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_homebrew_compliance_state (device_id, status, first_violation_at, last_violation_at, latest_execution_id, latest_outcome, updated_at) VALUES ($1, 'non-compliant', clock_timestamp(), clock_timestamp(), $2, 'target-denied', clock_timestamp())`, deviceID, executionID); err != nil {
		t.Fatalf("seed non-compliant state: %v", err)
	}

	for _, filter := range []string{"agentReleaseMismatch", "policyDeviation"} {
		page, err := service.ListDevicesQuery(ctx, owner, ListQuery{Filters: map[string]string{filter: "true"}})
		if err != nil || len(page.Items) != 1 || page.Items[0].ID != deviceID {
			t.Fatalf("%s drill-through = %#v, %v", filter, page, err)
		}
	}

	var observationID string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT observation_id FROM device_homebrew_inventory_heads WHERE device_id=$1`, deviceID).Scan(&observationID); err != nil {
		t.Fatalf("read vulnerability source observation: %v", err)
	}
	refreshID := uuid.NewString()
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO advisory_refreshes (id,provider,provider_state,inventory_as_of,provider_as_of,completed_at) VALUES ($1,'osv','available',clock_timestamp(),clock_timestamp(),clock_timestamp())`, refreshID); err != nil {
		t.Fatalf("seed vulnerability refresh: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO advisory_package_assessments (refresh_id,device_id,observation_id,kind,tap_key,token,installed_version,assessment_state,upstream_ecosystem,upstream_name,mapping_confidence,mapping_provenance,mapping_catalogue_version) VALUES ($1,$2,$3,'formula','homebrew/core','zsh','5','findings','OSS-Fuzz','zsh','curated','test','v1')`, refreshID, deviceID, observationID); err != nil {
		t.Fatalf("seed vulnerability assessment: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO advisory_findings (refresh_id,device_id,observation_id,kind,tap_key,token,installed_version,advisory_id,severity,affected_range,fixed_version,source,mapping_confidence) VALUES ($1,$2,$3,'formula','homebrew/core','zsh','5','OSV-TEST','HIGH','[]'::jsonb,'6','osv.dev','curated')`, refreshID, deviceID, observationID); err != nil {
		t.Fatalf("seed vulnerability finding: %v", err)
	}
	vulnerable, err := service.ListDevicesQuery(ctx, owner, ListQuery{Filters: map[string]string{"vulnerabilityKind": "formula", "vulnerabilityIdentity": "homebrew/core/zsh", "vulnerabilityAdvisoryId": "OSV-TEST"}})
	if err != nil || len(vulnerable.Items) != 1 || vulnerable.Items[0].ID != deviceID {
		t.Fatalf("vulnerability drill-through = %#v, %v", vulnerable, err)
	}
	notAffected, err := service.ListDevicesQuery(ctx, owner, ListQuery{Filters: map[string]string{"vulnerabilityKind": "formula", "vulnerabilityIdentity": "homebrew/core/zsh", "vulnerabilityAdvisoryId": "OSV-OTHER"}})
	if err != nil || len(notAffected.Items) != 0 {
		t.Fatalf("vulnerability advisory isolation = %#v, %v", notAffected, err)
	}
}

func assertDeviceLiveness(t *testing.T, device Device, authorityStatus, liveness string) {
	t.Helper()
	if device.AuthorityStatus != authorityStatus || device.Liveness == nil || *device.Liveness != liveness || device.LastSeenAt.IsZero() || device.RetiredAt != nil || device.RetiredByOwnerUserID != nil {
		t.Fatalf("device liveness = %#v, want authority=%q liveness=%q", device, authorityStatus, liveness)
	}
}

func TestTimelineQueryPagingDoesNotMoveSessionsWhenLastSeenAdvances(t *testing.T) {
	t.Parallel()
	harness := startOwnerReadSchema(t)
	ctx := context.Background()
	owner := seedOwnerReadSession(ctx, t, harness, "owner", "general", "active", false)
	service := newOwnerReadTestService(t, harness, 1)

	enrolledAt := time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)
	deviceID := seedOwnerReadDevice(ctx, t, harness, owner.UserID, "Timeline Mac", "lab", enrolledAt)
	olderAt := enrolledAt.Add(24 * time.Hour)
	newerAt := enrolledAt.Add(48 * time.Hour)
	olderSessionID := seedOwnerReadDeviceSession(ctx, t, harness, deviceID, olderAt)
	newerSessionID := seedOwnerReadDeviceSession(ctx, t, harness, deviceID, newerAt)

	query := DepthQuery{Sort: "occurredAt", Direction: "desc", Filters: map[string]string{}}
	first, err := service.TimelineQuery(ctx, owner, deviceID, query)
	if err != nil || len(first.Items) != 1 || first.NextCursor == nil {
		t.Fatalf("TimelineQuery() first page = %#v, %v", first, err)
	}
	if first.Items[0].eventID != newerSessionID || !first.Items[0].OccurredAt.Equal(newerAt) {
		t.Fatalf("TimelineQuery() first item = %#v, want newer session at %s", first.Items[0], newerAt)
	}

	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE device_sessions SET last_seen_at = $2 WHERE id = $1`, olderSessionID, newerAt.Add(24*time.Hour)); err != nil {
		t.Fatalf("advance older session last seen: %v", err)
	}
	query.Cursor = *first.NextCursor
	second, err := service.TimelineQuery(ctx, owner, deviceID, query)
	if err != nil || len(second.Items) != 1 {
		t.Fatalf("TimelineQuery() second page = %#v, %v", second, err)
	}
	if second.Items[0].eventID != olderSessionID || !second.Items[0].OccurredAt.Equal(olderAt) {
		t.Fatalf("TimelineQuery() second item = %#v, want older session at immutable occurrence %s", second.Items[0], olderAt)
	}
}

func TestOwnerInventoryReturnsHeadCatalogueMetadataOnEveryPage(t *testing.T) {
	t.Parallel()
	harness := startOwnerReadSchema(t)
	ctx := context.Background()
	owner := seedOwnerReadSession(ctx, t, harness, "owner", "general", "active", false)
	service := newOwnerReadTestService(t, harness, 2)
	deviceID := seedOwnerReadDevice(ctx, t, harness, owner.UserID, "Inventory Mac", "lab", time.Date(2026, time.January, 1, 1, 0, 0, 0, time.UTC))
	seedOwnerReadInventory(ctx, t, harness, deviceID)

	first, err := service.Inventory(ctx, owner, deviceID, "")
	if err != nil || first.NextCursor == nil {
		t.Fatalf("Inventory() first page = %#v, %v", first, err)
	}
	second, err := service.Inventory(ctx, owner, deviceID, *first.NextCursor)
	if err != nil || second.NextCursor != nil {
		t.Fatalf("Inventory() second page = %#v, %v", second, err)
	}
	for _, page := range []InventoryPage{first, second} {
		if len(page.CatalogueMetadata) != 2 || page.CatalogueMetadata[0].Identity != "homebrew/core/tree" || page.CatalogueMetadata[1].Identity != "homebrew/core/hello" {
			t.Fatalf("catalogue metadata = %#v", page.CatalogueMetadata)
		}
	}
}

func TestOwnerInventoryQueryPagesProtocolValidCatalogueMetadataWithinResponseBudget(t *testing.T) {
	t.Parallel()
	harness := startOwnerReadSchema(t)
	ctx := context.Background()
	owner := seedOwnerReadSession(ctx, t, harness, "owner", "general", "active", false)
	service := newOwnerReadTestService(t, harness, 50)
	deviceID := seedOwnerReadDevice(ctx, t, harness, owner.UserID, "Inventory Mac", "lab", time.Date(2026, time.January, 1, 1, 0, 0, 0, time.UTC))
	seedOwnerReadInventory(ctx, t, harness, deviceID)

	metadata := make([]protocol.HomebrewInventoryCatalogueMetadataEntryV2, 700)
	description := strings.Repeat("d", int(catalogueprotocol.CatalogueV1DescriptionUTF8BytesMaximum))
	for index := range metadata {
		metadata[index] = protocol.HomebrewInventoryCatalogueMetadataEntryV2{
			Kind:        protocol.HomebrewInventoryPackageKindV1Formula,
			Identity:    fmt.Sprintf("homebrew/core/pkg%04d", index),
			DisplayName: fmt.Sprintf("pkg%04d", index),
			Description: &description,
			Availability: protocol.HomebrewInventoryCatalogueAvailabilityV2{
				Platform: "macos", Architecture: "arm64", Status: "no-bottle",
			},
		}
	}
	encodedMetadata, err := json.Marshal(metadata)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE device_homebrew_inventory_heads SET catalogue_metadata = $2::jsonb WHERE device_id = $1`, deviceID, encodedMetadata); err != nil {
		t.Fatal(err)
	}

	seenMetadata := map[string]bool{}
	seenPackages := map[string]bool{}
	query := DepthQuery{Filters: map[string]string{}}
	checkedHeadBinding := false
	for pageNumber := 0; pageNumber < 20; pageNumber++ {
		page, err := service.InventoryQuery(ctx, owner, deviceID, query)
		if err != nil {
			t.Fatalf("InventoryQuery() page %d: %v", pageNumber, err)
		}
		if fits, err := fitsJSONResponse(page, service.responseBytes); err != nil || !fits {
			t.Fatalf("InventoryQuery() page %d exceeds response budget: fits=%t err=%v metadata=%d items=%d", pageNumber, fits, err, len(page.CatalogueMetadata), len(page.Items))
		}
		for _, entry := range page.CatalogueMetadata {
			if seenMetadata[entry.Identity] {
				t.Fatalf("duplicate catalogue metadata %q", entry.Identity)
			}
			seenMetadata[entry.Identity] = true
		}
		for _, item := range page.Items {
			identity := displayPackageIdentity(valueOrEmpty(item.Tap), item.Token)
			if seenPackages[identity] {
				t.Fatalf("duplicate current package %q", identity)
			}
			seenPackages[identity] = true
		}
		if page.NextCursor == nil {
			if !page.ItemsComplete || !page.CatalogueMetadataComplete {
				t.Fatalf("terminal page completeness = items:%t metadata:%t", page.ItemsComplete, page.CatalogueMetadataComplete)
			}
			break
		}
		if page.ItemsComplete && page.CatalogueMetadataComplete {
			t.Fatal("continued page claims both projections are complete")
		}
		if !checkedHeadBinding {
			raw, err := base64.RawURLEncoding.DecodeString(*page.NextCursor)
			if err != nil {
				t.Fatal(err)
			}
			var forged depthListCursor
			if err := json.Unmarshal(raw, &forged); err != nil {
				t.Fatal(err)
			}
			forged.Keys[6] = uuid.NewString()
			forgedQuery := query
			forgedQuery.Cursor = encodeDepthListCursor(forged)
			if _, err := service.InventoryQuery(ctx, owner, deviceID, forgedQuery); !errors.Is(err, ErrInvalidInput) {
				t.Fatalf("head-mismatched continuation error = %v, want invalid input", err)
			}
			checkedHeadBinding = true
		}
		query.Cursor = *page.NextCursor
	}
	if !checkedHeadBinding || len(seenMetadata) != len(metadata) || len(seenPackages) != 3 {
		t.Fatalf("continued inventory totals metadata=%d/%d packages=%d/3", len(seenMetadata), len(metadata), len(seenPackages))
	}

	emptyItemsQuery := DepthQuery{Search: "not-present", Sort: "outdated", Direction: "asc", Filters: map[string]string{}}
	emptyItemsFirst, err := service.InventoryQuery(ctx, owner, deviceID, emptyItemsQuery)
	if err != nil || len(emptyItemsFirst.Items) != 0 || !emptyItemsFirst.ItemsComplete || emptyItemsFirst.CatalogueMetadataComplete || emptyItemsFirst.NextCursor == nil {
		t.Fatalf("empty-item first page = %#v, %v", emptyItemsFirst, err)
	}
	emptyItemsQuery.Cursor = *emptyItemsFirst.NextCursor
	emptyItemsSecond, err := service.InventoryQuery(ctx, owner, deviceID, emptyItemsQuery)
	if err != nil || len(emptyItemsSecond.Items) != 0 || !emptyItemsSecond.ItemsComplete || len(emptyItemsSecond.CatalogueMetadata) == 0 {
		t.Fatalf("empty-item second page = %#v, %v", emptyItemsSecond, err)
	}
}

func TestOwnerInventoryQueryContinuesProtocolMaximumCurrentVersionOrderingWithCompactCursor(t *testing.T) {
	t.Parallel()
	harness := startOwnerReadSchema(t)
	ctx := context.Background()
	owner := seedOwnerReadSession(ctx, t, harness, "owner", "general", "active", false)
	service := newOwnerReadTestService(t, harness, 1)
	deviceID := seedOwnerReadDevice(ctx, t, harness, owner.UserID, "Inventory Mac", "lab", time.Date(2026, time.January, 1, 1, 0, 0, 0, time.UTC))
	seedOwnerReadInventory(ctx, t, harness, deviceID)
	currentVersion := protocolMaximumCurrentVersion(t)
	if _, err := harness.ApplicationPool().Exec(ctx, `
		UPDATE device_homebrew_inventory_current_packages
		SET facts = jsonb_set(facts, '{currentVersion}', to_jsonb($2::text), true)
		WHERE device_id = $1`, deviceID, currentVersion); err != nil {
		t.Fatal(err)
	}
	var historyObservationID, contentHash string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT history_observation_id, content_hash FROM device_homebrew_inventory_heads WHERE device_id = $1`, deviceID).Scan(&historyObservationID, &contentHash); err != nil {
		t.Fatal(err)
	}
	unchangedObservationID := uuid.NewString()
	unchangedAt := time.Date(2026, time.January, 5, 1, 0, 0, 0, time.UTC)
	unchangedEvidence := []byte("unchanged-evidence")
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO homebrew_inventory_evidence_descriptors (device_id, evidence_digest, codec, raw_byte_length, created_at) VALUES ($1, $2, 'gzip', 1, $3)`, deviceID, unchangedEvidence, unchangedAt); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO homebrew_inventory_observations (device_id, observation_id, collected_at, accepted_at, last_seen_collected_at, last_seen_accepted_at, agent_version, homebrew_version, content_hash, evidence_digest, became_current, projection_outcome)
		VALUES ($1, $2, $3, $3, $3, $3, 'agent', 'brew', $4, $5, true, 'advanced-unchanged')`, deviceID, unchangedObservationID, unchangedAt, contentHash, unchangedEvidence); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE device_homebrew_inventory_heads SET observation_id = $2, history_observation_id = $3, collected_at = $4, accepted_at = $4 WHERE device_id = $1`, deviceID, unchangedObservationID, historyObservationID, unchangedAt); err != nil {
		t.Fatal(err)
	}
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}

	query := DepthQuery{Sort: "currentVersion", Direction: "asc", Filters: map[string]string{}}
	var tokens []string
	for pageNumber := 0; pageNumber < 4; pageNumber++ {
		page, err := service.InventoryQuery(ctx, owner, deviceID, query)
		if err != nil {
			t.Fatalf("InventoryQuery() page %d: %v", pageNumber, err)
		}
		for _, item := range page.Items {
			tokens = append(tokens, item.Token)
		}
		if page.NextCursor == nil {
			break
		}
		if uint64(len(*page.NextCursor)) > limits.CursorUTF8Bytes {
			t.Fatalf("page %d cursor bytes = %d, limit = %d", pageNumber, len(*page.NextCursor), limits.CursorUTF8Bytes)
		}
		query.Cursor = *page.NextCursor
	}
	if !reflect.DeepEqual(tokens, []string{"iterm2", "git", "zsh"}) {
		t.Fatalf("currentVersion order = %v", tokens)
	}
}

func valueOrEmpty(value *string) string {
	if value == nil {
		return ""
	}
	return *value
}

func TestOwnerInventoryRejectsHeadCatalogueMetadataOutsideTheProtocolShape(t *testing.T) {
	t.Parallel()
	harness := startOwnerReadSchema(t)
	ctx := context.Background()
	owner := seedOwnerReadSession(ctx, t, harness, "owner", "general", "active", false)
	service := newOwnerReadTestService(t, harness, 2)
	deviceID := seedOwnerReadDevice(ctx, t, harness, owner.UserID, "Inventory Mac", "lab", time.Date(2026, time.January, 1, 1, 0, 0, 0, time.UTC))
	seedOwnerReadInventory(ctx, t, harness, deviceID)
	if _, err := harness.ApplicationPool().Exec(ctx, `
		UPDATE device_homebrew_inventory_heads
		SET catalogue_metadata = jsonb_set(catalogue_metadata, '{0,unexpected}', 'true'::jsonb)
		WHERE device_id = $1`, deviceID); err != nil {
		t.Fatalf("corrupt catalogue metadata: %v", err)
	}

	if _, err := service.Inventory(ctx, owner, deviceID, ""); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Inventory() error = %v, want unavailable", err)
	}
}

func TestOwnerReadModelsRejectRecoveryRevokedInactiveAndInsufficientAuthority(t *testing.T) {
	t.Parallel()
	harness := startOwnerReadSchema(t)
	ctx := context.Background()
	service := newOwnerReadTestService(t, harness, 2)

	for _, candidate := range []struct {
		name    string
		session auth.Session
		policy  bool
	}{
		{name: "recovery", session: seedOwnerReadSession(ctx, t, harness, "owner", "recovery", "active", false)},
		{name: "revoked", session: seedOwnerReadSession(ctx, t, harness, "owner", "general", "active", true)},
		{name: "inactive user", session: seedOwnerReadSession(ctx, t, harness, "owner", "general", "disabled", false)},
		{name: "device scope substitute", session: auth.Session{ID: uuid.NewString(), UserID: uuid.NewString()}},
	} {
		t.Run(candidate.name, func(t *testing.T) {
			if _, err := service.ListDevices(ctx, candidate.session, ""); !errors.Is(err, ErrForbidden) {
				t.Fatalf("ListDevices() = %v, want forbidden", err)
			}
			if _, err := service.PackageCurrentDevices(ctx, candidate.session, "formula", "homebrew/core/hello", ""); !errors.Is(err, ErrForbidden) {
				t.Fatalf("PackageCurrentDevices() = %v, want forbidden", err)
			}
			if _, err := service.PackageHistory(ctx, candidate.session, "formula", "homebrew/core/hello", ""); !errors.Is(err, ErrForbidden) {
				t.Fatalf("PackageHistory() = %v, want forbidden", err)
			}
			if _, err := service.InventoryHistoryDiff(ctx, candidate.session, uuid.NewString(), uuid.NewString(), uuid.NewString(), ""); !errors.Is(err, ErrForbidden) {
				t.Fatalf("InventoryHistoryDiff() = %v, want forbidden", err)
			}
		})
	}
	for _, role := range []string{"owner", "admin", "operator", "auditor"} {
		role := role
		t.Run(role, func(t *testing.T) {
			session := seedOwnerReadSession(ctx, t, harness, role, "general", "active", false)
			page, err := service.ListDevices(ctx, session, "")
			if err != nil {
				t.Fatalf("ListDevices() %s = %v, want FleetRead authority", role, err)
			}
			if role == "operator" && len(page.Items) > 0 && page.Items[0].UpdateRing != nil {
				t.Fatalf("operator ring projection = %#v, want hidden", page.Items[0].UpdateRing)
			}
			if _, err := service.Policy(ctx, session); err != nil {
				t.Fatalf("Policy() %s = %v, want PolicyRead authority", role, err)
			}
		})
	}
}

func TestOwnerReadCursorsAreCanonicalAndRejectMalformedInput(t *testing.T) {
	for _, cursor := range []string{"%", base64URL(`{"id":"not-a-uuid","createdAt":"2026-01-01T00:00:00Z"}`), base64URL(`{"createdAt":"2026-01-01T00:00:00+00:00","id":"00000000-0000-4000-8000-000000000001"}`)} {
		if _, err := parseDeviceCursor(cursor); err == nil {
			t.Fatalf("parseDeviceCursor(%q) accepted malformed/noncanonical cursor", cursor)
		}
	}
	for _, cursor := range []string{"%", base64URL(`{"kind":"formula","tapKey":"","token":""}`)} {
		if _, err := parseInventoryCursor(cursor); err == nil {
			t.Fatalf("parseInventoryCursor(%q) accepted malformed cursor", cursor)
		}
	}
}

func TestFleetDepthProjectsSourceVersionsHistoriesAndTimelineWithoutAuthorityInterlock(t *testing.T) {
	harness := startAuthoritativeOwnerReadSchema(t)
	ctx := context.Background()
	owner := seedOwnerReadSession(ctx, t, harness, "owner", "general", "active", false)
	service := newOwnerReadTestService(t, harness, 2)
	deviceID := seedOwnerReadDevice(ctx, t, harness, owner.UserID, `Depth_%\ Mac`, "lab", time.Date(2026, time.January, 1, 1, 0, 0, 0, time.UTC))
	seedOwnerReadInventory(ctx, t, harness, deviceID)
	seedOwnerReadInventoryHistory(ctx, t, harness, deviceID)
	seedOwnerReadComplianceHistory(ctx, t, harness, deviceID)
	requireStandardConformingStrings(ctx, t, harness)
	queriedDevices, err := service.ListDevicesQuery(ctx, owner, ListQuery{Search: `Depth_%\`, Sort: "name", Direction: "asc", Filters: map[string]string{}})
	if err != nil || len(queriedDevices.Items) != 1 || queriedDevices.Items[0].ID != deviceID {
		t.Fatalf("ListDevicesQuery() = %#v, %v", queriedDevices, err)
	}

	detail, err := service.Device(ctx, owner, deviceID)
	if err != nil || detail.SourceVersions == nil || detail.SourceVersions.HomebrewVersion != "brew-next" || detail.SourceVersions.WorkbrewVersion == nil || *detail.SourceVersions.WorkbrewVersion != "5.0" {
		t.Fatalf("Device() source versions = %#v, %v", detail.SourceVersions, err)
	}
	if !reflect.DeepEqual(queriedDevices.Items[0].SourceVersions, detail.SourceVersions) || !reflect.DeepEqual(queriedDevices.Items[0].UpdateRing, detail.UpdateRing) {
		t.Fatalf("Fleet and detail versions/ring differ: list=%#v/%#v detail=%#v/%#v", queriedDevices.Items[0].SourceVersions, queriedDevices.Items[0].UpdateRing, detail.SourceVersions, detail.UpdateRing)
	}
	inventory, err := service.InventoryHistory(ctx, owner, deviceID, "")
	if err != nil || len(inventory.Items) != 2 || inventory.NextCursor != nil || inventory.Items[0].WorkbrewVersion == nil || *inventory.Items[0].WorkbrewVersion != "5.0" {
		t.Fatalf("InventoryHistory() = %#v, %v", inventory, err)
	}
	if inventory.Items[0].ProjectionOutcome != "advanced-changed" || inventory.Items[1].ProjectionOutcome != "baseline" || !inventory.Items[0].ChangesComplete || !inventory.Items[0].LastSeenCollectedAt.After(inventory.Items[0].CollectedAt) {
		t.Fatalf("InventoryHistory() visible ranges = %#v", inventory.Items)
	}
	queriedInventory, err := service.InventoryQuery(ctx, owner, deviceID, DepthQuery{Search: "hello", Sort: "identity", Direction: "asc", Filters: map[string]string{"kind": "formula"}})
	if err != nil || len(queriedInventory.Items) != 1 || queriedInventory.Items[0].Token != "hello" {
		t.Fatalf("InventoryQuery() = %#v, %v", queriedInventory, err)
	}
	queriedHistory, err := service.InventoryHistoryQuery(ctx, owner, deviceID, DepthQuery{Search: "advanced", Sort: "acceptedAt", Direction: "desc", Filters: map[string]string{"projectionOutcome": "advanced-changed"}})
	if err != nil || len(queriedHistory.Items) != 1 || queriedHistory.Items[0].ProjectionOutcome != "advanced-changed" {
		t.Fatalf("InventoryHistoryQuery() = %#v, %v", queriedHistory, err)
	}
	diff, err := service.InventoryHistoryDiff(ctx, owner, deviceID, inventory.Items[1].ObservationID, inventory.Items[0].ObservationID, "")
	if err != nil || !diff.ChangesComplete || len(diff.Changes) != 2 || diff.NextCursor == nil || diff.FromObservationID != inventory.Items[1].ObservationID || diff.ToObservationID != inventory.Items[0].ObservationID {
		t.Fatalf("InventoryHistoryDiff() = %#v, %v", diff, err)
	}
	diffNext, err := service.InventoryHistoryDiff(ctx, owner, deviceID, inventory.Items[1].ObservationID, inventory.Items[0].ObservationID, *diff.NextCursor)
	if err != nil || !diffNext.ChangesComplete || len(diffNext.Changes) != 1 || diffNext.NextCursor != nil {
		t.Fatalf("InventoryHistoryDiff() next page = %#v, %v", diffNext, err)
	}
	diff.Changes = append(diff.Changes, diffNext.Changes...)
	changeByIdentity := map[string]InventoryPackageChange{}
	for _, change := range diff.Changes {
		changeByIdentity[change.Identity] = change
	}
	if changeByIdentity["homebrew/core/hello"].ChangeKind != "added" || changeByIdentity["homebrew/core/zsh"].ChangeKind != "changed" || changeByIdentity["git"].ChangeKind != "removed" {
		t.Fatalf("InventoryHistoryDiff() changes = %#v", diff.Changes)
	}
	queriedDiff, err := service.InventoryHistoryDiffQuery(ctx, owner, deviceID, inventory.Items[1].ObservationID, inventory.Items[0].ObservationID, DepthQuery{Search: "hello", Sort: "identity", Direction: "asc", Filters: map[string]string{"changeKind": "added"}})
	if err != nil || len(queriedDiff.Changes) != 1 || queriedDiff.Changes[0].Identity != "homebrew/core/hello" || !queriedDiff.Changes[0].VersionsComplete {
		t.Fatalf("InventoryHistoryDiffQuery() = %#v, %v", queriedDiff, err)
	}
	reverse, err := service.InventoryHistoryDiff(ctx, owner, deviceID, inventory.Items[0].ObservationID, inventory.Items[1].ObservationID, "")
	if err != nil || changeByPackageIdentity(reverse.Changes, "homebrew/core/hello").ChangeKind != "removed" {
		t.Fatalf("reverse InventoryHistoryDiff() = %#v, %v", reverse, err)
	}
	currentDevices, err := service.PackageCurrentDevices(ctx, owner, "formula", "homebrew/core/hello", "")
	if err != nil || len(currentDevices.Items) != 1 || currentDevices.Items[0].DeviceID != deviceID || !currentDevices.Items[0].FirstObservedAt.Equal(inventory.Items[0].CollectedAt) {
		t.Fatalf("PackageCurrentDevices() = %#v, %v", currentDevices, err)
	}
	queriedCurrent, err := service.PackageCurrentDevicesQuery(ctx, owner, "formula", "homebrew/core/hello", DepthQuery{Search: "depth", Sort: "deviceName", Direction: "asc", Filters: map[string]string{}})
	if err != nil || len(queriedCurrent.Items) != 1 || queriedCurrent.Items[0].DeviceID != deviceID {
		t.Fatalf("PackageCurrentDevicesQuery() = %#v, %v", queriedCurrent, err)
	}
	packageHistory, err := service.PackageHistory(ctx, owner, "formula", "homebrew/core/hello", "")
	if err != nil || len(packageHistory.Items) != 1 || packageHistory.Items[0].ChangeKind != "added" || packageHistory.Items[0].ObservationID != inventory.Items[0].ObservationID {
		t.Fatalf("PackageHistory() = %#v, %v", packageHistory, err)
	}
	queriedPackageHistory, err := service.PackageHistoryQuery(ctx, owner, "formula", "homebrew/core/hello", DepthQuery{Search: "depth", Sort: "occurredAt", Direction: "desc", Filters: map[string]string{"changeKind": "added"}})
	if err != nil || len(queriedPackageHistory.Items) != 1 || queriedPackageHistory.Items[0].ChangeKind != "added" {
		t.Fatalf("PackageHistoryQuery() = %#v, %v", queriedPackageHistory, err)
	}
	if _, err := service.PackageCurrentDevices(ctx, owner, "formula", "not-canonical", ""); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("PackageCurrentDevices() invalid identity error = %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE homebrew_inventory_observations SET package_changes_complete = false WHERE device_id = $1 AND observation_id = $2`, deviceID, inventory.Items[0].ObservationID); err != nil {
		t.Fatalf("mark retained diff incomplete: %v", err)
	}
	incompleteHistory, err := service.InventoryHistory(ctx, owner, deviceID, "")
	if err != nil || incompleteHistory.Items[0].ChangesComplete {
		t.Fatalf("InventoryHistory() incomplete change point = %#v, %v", incompleteHistory, err)
	}
	incompleteDiff, err := service.InventoryHistoryDiff(ctx, owner, deviceID, inventory.Items[1].ObservationID, inventory.Items[0].ObservationID, "")
	if err != nil || incompleteDiff.ChangesComplete || len(incompleteDiff.Changes) != 0 {
		t.Fatalf("InventoryHistoryDiff() incomplete = %#v, %v", incompleteDiff, err)
	}
	compliance, err := service.ComplianceHistory(ctx, owner, deviceID, "")
	if err != nil || len(compliance.Items) != 1 || compliance.Items[0].Status != "non-compliant" || compliance.Items[0].Outcome != "containment-breach" {
		t.Fatalf("ComplianceHistory() = %#v, %v", compliance, err)
	}
	queriedCompliance, err := service.ComplianceHistoryQuery(ctx, owner, deviceID, DepthQuery{Search: "containment", Sort: "acceptedAt", Direction: "desc", Filters: map[string]string{"status": "non-compliant"}})
	if err != nil || len(queriedCompliance.Items) != 1 || queriedCompliance.Items[0].Status != "non-compliant" {
		t.Fatalf("ComplianceHistoryQuery() = %#v, %v", queriedCompliance, err)
	}
	timeline, err := service.Timeline(ctx, owner, deviceID, "")
	if err != nil || len(timeline.Items) != 2 {
		t.Fatalf("Timeline() = %#v, %v", timeline, err)
	}
	timelineKinds := map[string]int{}
	for _, item := range timeline.Items {
		timelineKinds[item.Kind]++
	}
	if timelineKinds["check-in"] != 1 || timelineKinds["enrollment"] != 1 {
		t.Fatalf("Timeline() kinds = %#v", timelineKinds)
	}
	queriedTimeline, err := service.TimelineQuery(ctx, owner, deviceID, DepthQuery{Search: "check", Sort: "occurredAt", Direction: "desc", Filters: map[string]string{"kind": "check-in"}})
	if err != nil || len(queriedTimeline.Items) != 1 || queriedTimeline.Items[0].Kind != "check-in" {
		t.Fatalf("TimelineQuery() = %#v, %v", queriedTimeline, err)
	}

	source, err := os.ReadFile("service.go") // #nosec G304 -- package-local structural authority boundary check.
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"INSERT INTO", "UPDATE ", "DELETE FROM", "device_authority", "operation_targets"} {
		if strings.Contains(string(source), forbidden) {
			t.Fatalf("fleet-depth read service must not touch %q", forbidden)
		}
	}
}

func TestOwnerReadTransactionKeepsRetentionCompletenessAndChangesOnOneSnapshot(t *testing.T) {
	t.Parallel()
	harness := startOwnerReadSchema(t)
	ctx := context.Background()
	owner := seedOwnerReadSession(ctx, t, harness, "owner", "general", "active", false)
	service := newOwnerReadTestService(t, harness, 2)
	deviceID := seedOwnerReadDevice(ctx, t, harness, owner.UserID, "Snapshot Mac", "lab", time.Date(2026, time.January, 1, 1, 0, 0, 0, time.UTC))
	seedOwnerReadInventory(ctx, t, harness, deviceID)
	seedOwnerReadInventoryHistory(ctx, t, harness, deviceID)

	err := service.withAuthorized(ctx, owner, authz.FleetRead, func(tx pgx.Tx) error {
		var complete bool
		if err := tx.QueryRow(ctx, `
			SELECT package_changes_complete
			FROM homebrew_inventory_observations
			WHERE device_id = $1 AND projection_outcome = 'advanced-changed'`, deviceID).Scan(&complete); err != nil || !complete {
			return fmt.Errorf("initial completeness = %t: %w", complete, err)
		}
		writerDone := make(chan error, 1)
		go func() {
			_, err := harness.AdminPool().Exec(ctx, `
				WITH marked AS (
					UPDATE homebrew_inventory_observations
					SET package_changes_complete = false
					WHERE device_id = $1 AND projection_outcome = 'advanced-changed'
				)
				DELETE FROM device_homebrew_inventory_package_changes
				WHERE device_id = $1`, deviceID)
			writerDone <- err
		}()
		if err := <-writerDone; err != nil {
			return err
		}
		var retained int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM device_homebrew_inventory_package_changes WHERE device_id = $1`, deviceID).Scan(&retained); err != nil {
			return err
		}
		if retained == 0 {
			return errors.New("owner read observed retention commit inside one projection")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestInventoryHistoryDiffQueryReverseOrientationFiltersSortAndPaginates(t *testing.T) {
	t.Parallel()
	harness := startOwnerReadSchema(t)
	ctx := context.Background()
	owner := seedOwnerReadSession(ctx, t, harness, "owner", "general", "active", false)
	service := newOwnerReadTestService(t, harness, 1)
	deviceID := seedOwnerReadDevice(ctx, t, harness, owner.UserID, "Reverse Diff Mac", "lab", time.Date(2026, time.January, 1, 1, 0, 0, 0, time.UTC))
	seedOwnerReadInventory(ctx, t, harness, deviceID)
	seedOwnerReadInventoryHistory(ctx, t, harness, deviceID)

	var olderObservationID, newerObservationID string
	if err := harness.ApplicationPool().QueryRow(ctx, `
		SELECT observation_id
		FROM homebrew_inventory_observations
		WHERE device_id = $1 AND projection_outcome = 'baseline'`, deviceID).Scan(&olderObservationID); err != nil {
		t.Fatalf("read older observation: %v", err)
	}
	if err := harness.ApplicationPool().QueryRow(ctx, `
		SELECT observation_id
		FROM homebrew_inventory_observations
		WHERE device_id = $1 AND projection_outcome = 'advanced-changed'`, deviceID).Scan(&newerObservationID); err != nil {
		t.Fatalf("read newer observation: %v", err)
	}

	added, err := service.InventoryHistoryDiffQuery(ctx, owner, deviceID, newerObservationID, olderObservationID, DepthQuery{
		Sort: "changeKind", Direction: "asc", Filters: map[string]string{"changeKind": "added"},
	})
	if err != nil || len(added.Changes) != 1 || added.Changes[0].Identity != "git" || added.Changes[0].ChangeKind != "added" ||
		len(added.Changes[0].BeforeInstalledVersions) != 0 || !reflect.DeepEqual(added.Changes[0].AfterInstalledVersions, []string{"1"}) {
		t.Fatalf("reverse added filter = %#v, %v", added, err)
	}

	query := DepthQuery{Sort: "changeKind", Direction: "asc", Filters: map[string]string{}}
	first, err := service.InventoryHistoryDiffQuery(ctx, owner, deviceID, newerObservationID, olderObservationID, query)
	if err != nil || len(first.Changes) != 1 || first.Changes[0].Identity != "git" || first.Changes[0].ChangeKind != "added" || first.NextCursor == nil {
		t.Fatalf("reverse first changeKind page = %#v, %v", first, err)
	}
	query.Cursor = *first.NextCursor
	second, err := service.InventoryHistoryDiffQuery(ctx, owner, deviceID, newerObservationID, olderObservationID, query)
	if err != nil || len(second.Changes) != 1 || second.Changes[0].Identity != "homebrew/core/zsh" || second.Changes[0].ChangeKind != "changed" || second.NextCursor == nil {
		t.Fatalf("reverse second changeKind page = %#v, %v", second, err)
	}
	query.Cursor = *second.NextCursor
	third, err := service.InventoryHistoryDiffQuery(ctx, owner, deviceID, newerObservationID, olderObservationID, query)
	if err != nil || len(third.Changes) != 1 || third.Changes[0].Identity != "homebrew/core/hello" || third.Changes[0].ChangeKind != "removed" ||
		!reflect.DeepEqual(third.Changes[0].BeforeInstalledVersions, []string{"2.12"}) || len(third.Changes[0].AfterInstalledVersions) != 0 || third.NextCursor != nil {
		t.Fatalf("reverse third changeKind page = %#v, %v", third, err)
	}
}

func changeByPackageIdentity(changes []InventoryPackageChange, identity string) InventoryPackageChange {
	for _, change := range changes {
		if change.Identity == identity {
			return change
		}
	}
	return InventoryPackageChange{}
}

func newOwnerReadTestService(t *testing.T, harness *testdb.Harness, pageItems uint64) *Service {
	t.Helper()
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	return NewService(harness.ApplicationPool(), pageItems, limits.ResponseBytes)
}

// requireStandardConformingStrings pins the only string syntax the queries can
// meet: PostgreSQL 19 refuses to turn standard_conforming_strings off.
func requireStandardConformingStrings(ctx context.Context, t *testing.T, harness *testdb.Harness) {
	t.Helper()
	_, err := harness.AdminPool().Exec(ctx, `ALTER ROLE brewmdm_app SET standard_conforming_strings = off`)
	var refused *pgconn.PgError
	if !errors.As(err, &refused) || refused.Code != "0A000" {
		t.Fatalf("set application role string mode = %v, want the server to refuse it", err)
	}
	var mode string
	if err := harness.ApplicationPool().QueryRow(ctx, `SHOW standard_conforming_strings`).Scan(&mode); err != nil || mode != "on" {
		t.Fatalf("application role string mode = %q, %v", mode, err)
	}
}

func startOwnerReadSchema(t *testing.T) *testdb.Harness {
	t.Helper()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatalf("load owner-read schema: %v", err)
	}
	return testdb.StartWithSchema(t, source)
}

func startAuthoritativeOwnerReadSchema(t *testing.T) *testdb.Harness {
	t.Helper()
	var source appschema.Source
	fragment, err := os.ReadFile("../../db/schema/PLACEHOLDER_mdm_device_facts_v2.sql")
	if os.IsNotExist(err) {
		source, err = dbschema.Source()
	} else if err == nil {
		files := fstest.MapFS{}
		paths, globErr := filepath.Glob("../../db/schema/*.sql")
		if globErr != nil {
			t.Fatal(globErr)
		}
		for _, path := range paths {
			name := filepath.Base(path)
			if name == "PLACEHOLDER_mdm_device_facts_v2.sql" {
				continue
			}
			data, readErr := os.ReadFile(path) // #nosec G304 -- fixed test-owned schema glob.
			if readErr != nil {
				t.Fatal(readErr)
			}
			files[name] = &fstest.MapFile{Data: data}
		}
		if _, exists := files["999_mdm_device_facts_v2.sql"]; exists {
			t.Fatal("duplicate virtual schema key")
		}
		files["999_mdm_device_facts_v2.sql"] = &fstest.MapFile{Data: fragment}
		source, err = appschema.Build(files)
	}
	if err != nil {
		t.Fatalf("load authoritative schema: %v", err)
	}
	return testdb.StartWithSchema(t, source)
}

func seedOwnerReadSession(ctx context.Context, t *testing.T, harness *testdb.Harness, role, scope, state string, revoked bool) auth.Session {
	t.Helper()
	userID, sessionID := uuid.NewString(), uuid.NewString()
	if _, err := harness.ApplicationPool().Exec(ctx, `WITH person AS (INSERT INTO users(id,state) VALUES ($1,$3) RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,$2,false FROM person`, userID, role, state); err != nil {
		t.Fatalf("seed user: %v", err)
	}
	value := sha256.Sum256([]byte(sessionID))
	revokedAt := any(nil)
	if revoked {
		revokedAt = time.Now().UTC()
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO sessions (id, user_id, scope, token_digest, csrf_digest, fresh_at, last_seen_at, idle_expires_at, absolute_expires_at, revoked_at)
		VALUES ($1, $2, $3, $4, $5, clock_timestamp(), clock_timestamp(), 'infinity'::timestamptz, 'infinity'::timestamptz, $6)`,
		sessionID, userID, scope, value[:], append([]byte("csrf"), value[:28]...), revokedAt); err != nil {
		t.Fatalf("seed session: %v", err)
	}
	if scope == "general" {
		testdb.SignIn(ctx, t, harness.ApplicationPool(), sessionID)
	}
	return auth.Session{ID: sessionID, UserID: userID, Scope: authzScope(scope)}
}

func authzScope(value string) authz.SessionScope { return authz.SessionScope(value) }

func seedOwnerReadDevice(ctx context.Context, t *testing.T, harness *testdb.Harness, approverID, name, placement string, createdAt time.Time) string {
	return seedOwnerReadDeviceWithPlatform(ctx, t, harness, approverID, name, placement, "macos", createdAt)
}

func seedOwnerReadPreauthorizedDevice(ctx context.Context, t *testing.T, harness *testdb.Harness, owner auth.Session, name string, createdAt time.Time) string {
	t.Helper()
	authorizationID, batchID, groupID, useID, deviceID := uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New()
	var instanceID uuid.UUID
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT instance_id FROM brewmdm_instance_identity WHERE singleton`).Scan(&instanceID); err != nil {
		t.Fatal(err)
	}
	tx, err := harness.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at) VALUES($1,$2,0,$3,$4,$4)`, groupID, "Pre-authorised devices", owner.UserID, createdAt); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at) VALUES($1,1,$2,$3,$4,$5)`, groupID, "Pre-authorised devices", bytes.Repeat([]byte{0x10}, 32), owner.UserID, createdAt); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `UPDATE device_groups SET current_revision=1 WHERE id=$1`, groupID); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO preauthorized_enrollment_authorizations(id,mint_batch_id,instance_id,lookup_key_version,lookup_mac,minted_by_user_id,minted_by_session_id,endpoint_update_variant,target_group_id,expires_at,use_count,state,bound_device_key_fingerprint,bound_at,reserved_at,consumed_at,created_at) VALUES($1,$2,$3,7,$4,$5,$6,'test',$7,$8,1,'consumed',$9,$10,$10,$10,$10)`, authorizationID, batchID, instanceID, bytes.Repeat([]byte{0x11}, 32), owner.UserID, owner.ID, groupID, createdAt.Add(time.Hour), bytes.Repeat([]byte{0x12}, 32), createdAt); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO preauthorized_enrollment_authorization_uses(id,authorization_id,target_group_id,state,reserved_at,key_possession_verified_at,consumed_at) VALUES($1,$2,$3,'consumed',$4,$4,$4)`, useID, authorizationID, groupID, createdAt); err != nil {
		t.Fatalf("seed pre-authorized authorization use: %#v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,enrollment_approval_source,enrollment_authorization_use_id,authority_version,created_at,last_seen_at,platform,homebrew_prefix) VALUES($1,$2,'test','active',NULL,'preauthorized',$3,1,$4,$4,'macos','/opt/homebrew')`, deviceID, name, useID, createdAt); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE preauthorized_enrollment_authorization_uses SET endpoint_id=$2, target_group_revision=1 WHERE id=$1`, useID, deviceID); err != nil {
		t.Fatal(err)
	}
	return deviceID.String()
}

func seedOwnerReadDeviceWithPlatform(ctx context.Context, t *testing.T, harness *testdb.Harness, approverID, name, placement, platform string, createdAt time.Time) string {
	t.Helper()
	const authorityVersion int64 = 1
	claimID, deviceID, keyID, sessionID := uuid.NewString(), uuid.NewString(), uuid.NewString(), uuid.NewString()
	homebrewPrefix := "/opt/homebrew"
	if platform == "linux" {
		homebrewPrefix = "/home/linuxbrew/.linuxbrew"
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO device_enrollment_claims (id, reserved_device_id, reserved_key_id, secret_digest, locator_digest, public_key, key_fingerprint, proposed_name, proposed_placement, endpoint_update_variant, device_identity_custody, proposed_device_authority_version, status, created_at, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NULLIF($9, ''), 'test', $10, $11, 'consumed', $12, 'infinity'::timestamptz)`,
		claimID, deviceID, keyID, []byte("secret-"+claimID), []byte("locator-"+claimID), []byte("public-"+claimID), []byte("fingerprint-"+claimID), name, placement, enrollmentrecord.DeviceEnrollmentRecordV1DeviceIdentityCustody, authorityVersion, createdAt); err != nil {
		t.Fatalf("seed claim: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO managed_endpoints (id, name, placement, endpoint_update_variant, status, enrollment_approving_owner_user_id, authority_version, created_at, last_seen_at, platform, homebrew_prefix) VALUES ($1, $2, NULLIF($3, ''), 'test', 'active', $4, $5, $6, $6, $7, $8)`, deviceID, name, placement, approverID, authorityVersion, createdAt, platform, homebrewPrefix); err != nil {
		t.Fatalf("seed endpoint: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_keys (id, device_id, generation, public_key, status, created_at) VALUES ($1, $2, 1, $3, 'active', $4)`, keyID, deviceID, []byte("key-"+keyID), createdAt); err != nil {
		t.Fatalf("seed key: %v", err)
	}
	challengeID := uuid.NewString()
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_authentication_challenges (id, device_id, key_id, challenge_digest, body_digest, purpose, platform, homebrew_prefix, status, issued_at, expires_at, consumed_at) VALUES ($1, $2, $3, $4, $5, 'claim-consumption', $6, $7, 'consumed', $8, 'infinity'::timestamptz, $8)`, challengeID, deviceID, keyID, []byte("challenge-"+challengeID), []byte("body-"+challengeID), platform, homebrewPrefix, createdAt); err != nil {
		t.Fatalf("seed challenge: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_sessions (id, device_id, key_id, authentication_challenge_id, token_digest, status, created_at, last_seen_at, idle_expires_at, absolute_expires_at) VALUES ($1, $2, $3, $4, $5, 'active', $6, $6, 'infinity'::timestamptz, 'infinity'::timestamptz)`, sessionID, deviceID, keyID, challengeID, []byte("token-"+sessionID), createdAt); err != nil {
		t.Fatalf("seed device session: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_authority_receipts (idempotency_digest, operation, claim_id, device_id, key_id, session_id, device_authority_version, expected_policy_key_epoch, request_fingerprint, receipt, created_at) VALUES ($1, 'claim-consumption', $2, $3, $4, $5, $6, 1, $7, '{}'::jsonb, $8)`, []byte("idempotency-"+claimID), claimID, deviceID, keyID, sessionID, authorityVersion, []byte("request-"+claimID), createdAt); err != nil {
		t.Fatalf("seed receipt: %v", err)
	}
	return deviceID
}

func seedOwnerReadDeviceSession(ctx context.Context, t *testing.T, harness *testdb.Harness, deviceID string, createdAt time.Time) string {
	t.Helper()
	var keyID string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT id FROM device_keys WHERE device_id = $1 AND status = 'active'`, deviceID).Scan(&keyID); err != nil {
		t.Fatalf("read active device key: %v", err)
	}
	challengeID, sessionID := uuid.NewString(), uuid.NewString()
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_authentication_challenges (id, device_id, key_id, challenge_digest, body_digest, purpose, status, issued_at, expires_at, consumed_at) VALUES ($1, $2, $3, $4, $5, 'device-session', 'consumed', $6, 'infinity'::timestamptz, $6)`, challengeID, deviceID, keyID, []byte("challenge-"+challengeID), []byte("body-"+challengeID), createdAt); err != nil {
		t.Fatalf("seed device session challenge: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_sessions (id, device_id, key_id, authentication_challenge_id, token_digest, status, created_at, last_seen_at, idle_expires_at, absolute_expires_at) VALUES ($1, $2, $3, $4, $5, 'active', $6, $6, 'infinity'::timestamptz, 'infinity'::timestamptz)`, sessionID, deviceID, keyID, challengeID, []byte("token-"+sessionID), createdAt); err != nil {
		t.Fatalf("seed device session: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_authority_receipts (idempotency_digest, operation, device_id, key_id, session_id, request_fingerprint, receipt, created_at) VALUES ($1, 'device-session', $2, $3, $4, $5, '{}'::jsonb, $6)`, []byte("idempotency-"+sessionID), deviceID, keyID, sessionID, []byte("request-"+sessionID), createdAt); err != nil {
		t.Fatalf("seed device session receipt: %v", err)
	}
	return sessionID
}

func seedOwnerReadInventory(ctx context.Context, t *testing.T, harness *testdb.Harness, deviceID string) {
	t.Helper()
	seedOwnerReadInventoryWithAgentVersion(ctx, t, harness, deviceID, "agent")
}

func seedOwnerReadInventoryWithAgentVersion(ctx context.Context, t *testing.T, harness *testdb.Harness, deviceID, agentVersion string) {
	t.Helper()
	observationID := uuid.NewString()
	now := time.Date(2026, time.January, 4, 1, 0, 0, 0, time.UTC)
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO homebrew_inventory_evidence_descriptors (device_id, evidence_digest, codec, raw_byte_length, created_at) VALUES ($1, $2, 'gzip', 1, $3)`, deviceID, []byte("evidence"), now); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO homebrew_inventory_observations (device_id, observation_id, collected_at, accepted_at, last_seen_collected_at, last_seen_accepted_at, agent_version, homebrew_version, content_hash, evidence_digest, became_current, projection_outcome) VALUES ($1, $2, $3, $3, $3, $3, $4, 'brew', 'hash', $5, true, 'baseline')`, deviceID, observationID, now, agentVersion, []byte("evidence")); err != nil {
		t.Fatal(err)
	}
	const catalogueMetadata = `[{"kind":"formula","identity":"homebrew/core/tree","displayName":"tree","description":null,"homepage":null,"availableVersion":"2.3.2","availability":{"platform":"macos","architecture":"arm64","status":"no-bottle","bottleTag":null}},{"kind":"formula","identity":"homebrew/core/hello","displayName":"hello","description":null,"homepage":null,"availableVersion":"2.12.1","availability":{"platform":"macos","architecture":"arm64","status":"no-bottle","bottleTag":null}}]`
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_homebrew_inventory_heads (device_id, observation_id, history_observation_id, collected_at, content_hash, catalogue_metadata, accepted_at) VALUES ($1, $2, $2, $3, 'hash', $4::jsonb, $3)`, deviceID, observationID, now, catalogueMetadata); err != nil {
		t.Fatal(err)
	}
	rows := []struct{ kind, tap, token, facts string }{
		{"formula", "", "git", `{"installed":[{"version":"1"}],"currentVersion":"2","outdated":true}`},
		{"formula", "homebrew/core", "zsh", `{"installed":[{"version":"5"}],"currentVersion":null,"outdated":false}`},
		{"cask", "", "iterm2", `{"installedVersion":"3","currentVersion":null,"outdated":false}`},
	}
	for _, row := range rows {
		if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_homebrew_inventory_current_packages (device_id, kind, tap_key, token, observation_id, first_observed_at, facts) VALUES ($1, $2, $3, $4, $5, $7, $6::jsonb)`, deviceID, row.kind, row.tap, row.token, observationID, row.facts, now); err != nil {
			t.Fatal(err)
		}
	}
}

func seedOwnerReadInventoryHistory(ctx context.Context, t *testing.T, harness *testdb.Harness, deviceID string) {
	t.Helper()
	var previousObservationID string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT observation_id FROM device_homebrew_inventory_heads WHERE device_id = $1`, deviceID).Scan(&previousObservationID); err != nil {
		t.Fatal(err)
	}
	observationID := uuid.NewString()
	acceptedAt := time.Date(2026, time.January, 5, 1, 0, 0, 0, time.UTC)
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO homebrew_inventory_evidence_descriptors (device_id, evidence_digest, codec, raw_byte_length, created_at) VALUES ($1, $2, 'gzip', 1, $3)`, deviceID, []byte("new-evidence"), acceptedAt); err != nil {
		t.Fatal(err)
	}
	// The authoritative schema checks the observation and its change rows at commit.
	tx, err := harness.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `INSERT INTO homebrew_inventory_observations (device_id, observation_id, collected_at, accepted_at, last_seen_collected_at, last_seen_accepted_at, agent_version, homebrew_version, workbrew_version, content_hash, evidence_digest, became_current, projection_outcome) VALUES ($1, $2, $3, $3, $3, $3, 'agent-next', 'brew-next', '5.0', 'new-hash', $4, true, 'advanced-changed')`, deviceID, observationID, acceptedAt, []byte("new-evidence")); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `UPDATE homebrew_inventory_observations SET last_seen_collected_at = $3, last_seen_accepted_at = $3 WHERE device_id = $1 AND observation_id = $2`, deviceID, observationID, acceptedAt.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO device_homebrew_inventory_package_changes (
			device_id, after_observation_id, kind, tap_key, token, change_kind,
			before_observation_id, before_facts, after_facts
		) VALUES
			($1, $2, 'formula', 'homebrew/core', 'zsh', 'changed', $3, '{"installed":[{"version":"5"}]}'::jsonb, '{"installed":[{"version":"6"}]}'::jsonb),
			($1, $2, 'formula', 'homebrew/core', 'hello', 'added', NULL, NULL, '{"installed":[{"version":"2.12"}]}'::jsonb),
			($1, $2, 'formula', '', 'git', 'removed', $3, '{"installed":[{"version":"1"}]}'::jsonb, NULL)
	`, deviceID, observationID, previousObservationID); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `DELETE FROM device_homebrew_inventory_current_packages WHERE device_id = $1 AND kind = 'formula' AND tap_key = '' AND token = 'git'`, deviceID); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE device_homebrew_inventory_current_packages SET observation_id = $2, facts = '{"installed":[{"version":"6"}]}'::jsonb WHERE device_id = $1 AND kind = 'formula' AND tap_key = 'homebrew/core' AND token = 'zsh'`, deviceID, observationID); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_homebrew_inventory_current_packages (device_id, kind, tap_key, token, observation_id, first_observed_at, facts) VALUES ($1, 'formula', 'homebrew/core', 'hello', $2, $3, '{"installed":[{"version":"2.12"}]}'::jsonb)`, deviceID, observationID, acceptedAt); err != nil {
		t.Fatal(err)
	}
	unchangedID := uuid.NewString()
	unchangedAt := acceptedAt.Add(time.Hour)
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO homebrew_inventory_evidence_descriptors (device_id, evidence_digest, codec, raw_byte_length, created_at) VALUES ($1, $2, 'gzip', 1, $3)`, deviceID, []byte("unchanged-evidence"), unchangedAt); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO homebrew_inventory_observations (device_id, observation_id, collected_at, accepted_at, last_seen_collected_at, last_seen_accepted_at, agent_version, homebrew_version, workbrew_version, content_hash, evidence_digest, became_current, projection_outcome) VALUES ($1, $2, $3, $3, $3, $3, 'agent-next', 'brew-next', '5.0', 'new-hash', $4, true, 'advanced-unchanged')`, deviceID, unchangedID, unchangedAt, []byte("unchanged-evidence")); err != nil {
		t.Fatal(err)
	}
	outOfOrderID := uuid.NewString()
	outOfOrderAt := acceptedAt.Add(2 * time.Hour)
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO homebrew_inventory_evidence_descriptors (device_id, evidence_digest, codec, raw_byte_length, created_at) VALUES ($1, $2, 'gzip', 1, $3)`, deviceID, []byte("out-of-order-evidence"), outOfOrderAt); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO homebrew_inventory_observations (device_id, observation_id, collected_at, accepted_at, last_seen_collected_at, last_seen_accepted_at, agent_version, homebrew_version, workbrew_version, content_hash, evidence_digest, became_current, projection_outcome) VALUES ($1, $2, $3, $4, $3, $4, 'agent-old', 'brew-old', NULL, 'old-hash', $5, false, 'out-of-order')`, deviceID, outOfOrderID, acceptedAt.Add(-48*time.Hour), outOfOrderAt, []byte("out-of-order-evidence")); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE device_homebrew_inventory_heads SET observation_id = $2, history_observation_id = $3, collected_at = $4, content_hash = 'new-hash', accepted_at = $4 WHERE device_id = $1`, deviceID, unchangedID, observationID, unchangedAt); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE device_sessions SET last_seen_at = $2 WHERE device_id = $1`, deviceID, unchangedAt); err != nil {
		t.Fatal(err)
	}
}

func seedOwnerReadComplianceHistory(ctx context.Context, t *testing.T, harness *testdb.Harness, deviceID string) {
	t.Helper()
	acceptedAt := time.Date(2026, time.January, 6, 1, 0, 0, 0, time.UTC)
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO homebrew_containment_reports (device_id, execution_id, request_digest, operation, target_kind, target_identity, effective_revision, authenticated_envelope_digest, plan_digest, pre_state_digest, outcome, compliance_status, accepted_at) VALUES ($1, $2, $3, 'install', 'formula', 'homebrew/core/git', 1, 'envelope', 'plan', 'pre-state', 'containment-breach', 'non-compliant', $4)`, deviceID, uuid.NewString(), make([]byte, 32), acceptedAt); err != nil {
		t.Fatal(err)
	}
}

func seedOwnerReadPolicy(ctx context.Context, t *testing.T, harness *testdb.Harness, ownerID string) {
	t.Helper()
	licences := []string{"Apache-2.0", "GPL-3.0-only"}
	// Stored as an administrator may have written them. Homebrew reports both as
	// homebrew/core, the name the console must show.
	packages := []protocol.EffectivePolicyBundleV2PackageReference{{Kind: "formula", Identity: "homebrew/homebrew-core/example"}}
	taps := []string{"homebrew/homebrew-core"}
	payload := protocol.EffectivePolicyPayloadV2{SchemaRevision: "brewmdm.effective-policy/v2", Formulae: protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Allowlist, Allowed: []string{"homebrew/core/git"}}, Casks: protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Open}, ForbiddenLicences: &licences, ForbiddenPackages: &packages, AllowedTaps: &taps}
	canonical, err := protocol.CanonicalizeEffectivePolicyPayloadV2(payload)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(canonical)
	var instanceID string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT instance_id::text FROM brewmdm_instance_identity WHERE singleton`).Scan(&instanceID); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO policy_signing_roots (epoch, instance_id, public_key, public_key_fingerprint, wrapping_key_version, nonce, ciphertext, tag, state, created_at) VALUES (1, $1, $2, $3, 1, $4, $5, $6, 'active', clock_timestamp())`, instanceID, make([]byte, 65), make([]byte, 32), make([]byte, 12), make([]byte, 32), make([]byte, 16)); err != nil {
		t.Fatal(err)
	}
	policyID := uuid.NewString()
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO policy_baselines (id, revision, activated_by_owner_user_id, activated_at, signing_epoch, canonical_payload, canonical_payload_digest) VALUES ($1, 1, $2, clock_timestamp(), 1, $3, $4)`, policyID, ownerID, canonical, digest[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE policy_state SET current_baseline_revision = 1, active_signing_epoch = 1 WHERE singleton`); err != nil {
		t.Fatal(err)
	}
}

func base64URL(value string) string { return base64.RawURLEncoding.EncodeToString([]byte(value)) }

// Construct a parseable channel-associated signer, not device-recorded evidence.
func seedCanonicalStatusSigner(ctx context.Context, t *testing.T, h *testdb.Harness, channel string) []byte {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	certificate := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, certificate, certificate, public, private)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(der)
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_certificate_auth_associations(device_channel_id,certificate_sha256) VALUES($1,$2)`, channel, digest[:]); err != nil {
		t.Fatal(err)
	}
	return der
}
