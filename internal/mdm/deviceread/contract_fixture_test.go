package deviceread_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/commandorigin"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deviceread"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// The contract tests in this package call the service as its HTTP routes do.
// Each expected result names its source: Apple's published schema or guidance,
// a page under docs/, the published API schema, or an issue's acceptance
// criterion. "Unconfirmed" marks
// a result for which this package's code is the only source.
//
// "Apple schema" is apple/device-management at the revision pinned by
// schema.AppleDeviceManagementRevision.

// allRights is every access right Apple defines for an MDM payload.
const allRights = 8191

type contract struct {
	t       *testing.T
	h       *testdb.Harness
	service *deviceread.Service
	queue   *command.PostgresQueue
	owner   auth.Session
	limits  adminapi.Limits
}

func newContract(t *testing.T) *contract {
	t.Helper()
	h := deviceread.StartHarness(t)
	service, err := deviceread.NewService(h.ApplicationPool(), deviceread.ProfileIdentity{Identifier: "com.example.enrolment", UUID: uuid.NewString()}, 100)
	if err != nil {
		t.Fatal(err)
	}
	c := &contract{t: t, h: h, service: service, queue: command.NewPostgresQueue(h.ApplicationPool()), limits: adminapi.Limits{PageItems: 20, CursorUTF8Bytes: 256, ResponseBytes: 1 << 20}}
	c.owner = c.session("owner")
	return c
}

func (c *contract) exec(query string, args ...any) {
	c.t.Helper()
	if _, err := c.h.MigrationPool().Exec(c.t.Context(), query, args...); err != nil {
		c.t.Fatalf("%s: %v", query, err)
	}
}

// session signs a new person in through the provider.
func (c *contract) session(role string) auth.Session {
	c.t.Helper()
	user, session := uuid.New(), uuid.New()
	digest := func(kind string) []byte { sum := sha256.Sum256([]byte(kind + session.String())); return sum[:] }
	c.exec(`WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
 INSERT INTO access_assignments(user_id,role,limited) SELECT id,$2,false FROM person`, user, role)
	c.exec(`INSERT INTO sessions (id, user_id, scope, token_digest, csrf_digest, fresh_at, idle_expires_at, absolute_expires_at) VALUES ($1, $2, 'general', $3, $4, clock_timestamp(), clock_timestamp()+interval '1 hour', clock_timestamp()+interval '1 hour')`, session, user, digest("token"), digest("csrf"))
	testdb.SignIn(c.t.Context(), c.t, c.h.MigrationPool(), session)
	return auth.Session{ID: session.String(), UserID: user.String(), Scope: authz.GeneralSession}
}

type device struct {
	id      uuid.UUID
	channel string
}

type deviceSpec struct {
	id           string // the enrolment UUID, when a test needs a known order
	platform     string // macos when empty
	family       string
	os           string
	version      string
	serial       string
	kind         string // device when empty
	supervised   any
	ade          bool
	sharedIPad   bool
	appleSilicon any
}

func (c *contract) device(spec deviceSpec) device {
	c.t.Helper()
	if spec.platform == "" {
		spec.platform, spec.family, spec.os = "macos", "Mac", "macOS"
	}
	if spec.version == "" {
		spec.version = "27.0"
	}
	if spec.kind == "" {
		spec.kind = "device"
	}
	d := device{id: uuid.New(), channel: "channel-" + uuid.NewString()}
	if spec.id != "" {
		d.id = uuid.MustParse(spec.id)
	}
	c.exec(`INSERT INTO mdm_devices (device_channel_id, serial_number, operating_system, os_version, platform, model_family, shared_ipad, apple_silicon, authentication_generation) VALUES ($1, NULLIF($2,''), $3, $4, $5, $6, $7, $8, gen_random_uuid())`, d.channel, spec.serial, spec.os, spec.version, spec.platform, spec.family, spec.sharedIPad, spec.appleSilicon)
	c.exec(`INSERT INTO mdm_enrolments (id, normalised_id, device_channel_id, enrolment_type, topic, push_magic, token_hex, enabled, token_update_tally, supervised, ade) VALUES ($1, $2, $2, $3, 'com.example.mdm', 'magic', 'aa', true, 1, $4, $5)`, d.id, d.channel, spec.kind, spec.supervised, spec.ade)
	if spec.kind == "device" {
		c.exec(`INSERT INTO mdm_issued_access_rights (enrolment_id, rights_mask) VALUES ($1, $2)`, d.id, allRights)
	}
	return d
}

func iPhone(version string, supervised any) deviceSpec {
	return deviceSpec{platform: "ios", family: "iPhone", os: "iOS", version: version, supervised: supervised}
}

func iPad(version string, shared bool) deviceSpec {
	return deviceSpec{platform: "ios", family: "iPad", os: "iPadOS", version: version, supervised: true, sharedIPad: shared}
}

func (c *contract) disable(d device) {
	c.t.Helper()
	c.exec(`UPDATE mdm_enrolments SET enabled=false, token_update_tally=0, topic=NULL, push_magic=NULL, token_hex=NULL WHERE id=$1`, d.id)
}

func (c *contract) checkOut(d device) {
	c.t.Helper()
	c.disable(d)
	c.exec(`UPDATE mdm_enrolments SET checked_out=true WHERE id=$1`, d.id)
}

func (c *contract) retire(d device) {
	c.t.Helper()
	receipt := uuid.New()
	digest := sha256.Sum256(receipt[:])
	c.disable(d)
	c.exec(`INSERT INTO mdm_enrolment_retirement_receipts (id, idempotency_digest, actor_user_id, request_fingerprint, target_enrolment_id, device_channel_id, retired_at, enrolment_count, identity_count, lineage_count, parked_command_count) VALUES ($1, $2, $3, $2, $4, $5, clock_timestamp(), 1, 1, 1, 0)`, receipt, digest[:], c.owner.UserID, d.id, d.channel)
	c.exec(`INSERT INTO mdm_retirement_enrolments (retirement_id, enrolment_id) VALUES ($1, $2)`, receipt, d.id)
	c.exec(`INSERT INTO mdm_retired_device_channels (device_channel_id, retirement_id, retired_at) VALUES ($1, $2, clock_timestamp())`, d.channel, receipt)
}

func (c *contract) correlate(d device, status string) {
	c.t.Helper()
	var endpoint any
	confidence := "none"
	if status == "verified" || status == "high" {
		id := uuid.New()
		c.exec(`INSERT INTO managed_endpoints (id, name, endpoint_update_variant, status, created_at, enrollment_approving_owner_user_id, platform, homebrew_prefix) VALUES ($1, 'mac-'||$1::uuid::text, 'production', 'active', clock_timestamp(), $2, 'macos', '/opt/homebrew')`, id, c.owner.UserID)
		endpoint, confidence = id, status
	}
	c.exec(`INSERT INTO mdm_agent_device_correlations (id, device_channel_id, agent_device_id, status, confidence, evidence, evidence_digest, evaluated_at) VALUES (gen_random_uuid(), $1, $2, $3, $4, '{}', $5, clock_timestamp())`, d.channel, endpoint, status, confidence, bytes.Repeat([]byte{1}, 32))
}

// queueCommand queues a command and lets the device collect it.
func (c *contract) queueCommand(d device, requestType, payload string) string {
	c.t.Helper()
	id := uuid.NewString()
	raw := plist("<key>Command</key><dict><key>RequestType</key><string>" + requestType + "</string>" + payload + "</dict><key>CommandUUID</key><string>" + id + "</string>")
	if err := c.queue.Enqueue(c.t.Context(), commandorigin.Automatic("fixture"), command.QueueCommand{EnrolmentID: d.id, UUID: id, RequestType: requestType, Raw: raw, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		c.t.Fatal(err)
	}
	return id
}

func (c *contract) poll(d device, commandUUID, status, body string) {
	c.t.Helper()
	result := command.Result{CommandUUID: commandUUID, Status: status}
	if commandUUID != "" {
		result.Raw = plist("<key>CommandUUID</key><string>" + commandUUID + "</string><key>Status</key><string>" + status + "</string>" + body)
	}
	if _, err := c.queue.ReportAndNext(c.t.Context(), d.id, result); err != nil {
		c.t.Fatal(err)
	}
}

// answer has the device collect one command and acknowledge it with body.
func (c *contract) answer(d device, requestType, body string) string {
	c.t.Helper()
	id := c.queueCommand(d, requestType, "")
	c.poll(d, "", "Idle", "")
	c.poll(d, id, "Acknowledged", body)
	return id
}

func plist(body string) []byte {
	return []byte(`<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd"><plist version="1.0"><dict>` + body + `</dict></plist>`)
}

func (c *contract) list(state deviceread.EnrolmentListState, search string) []uuid.UUID {
	c.t.Helper()
	page, err := c.service.SearchEnrolments(c.t.Context(), c.owner, "", state, search, c.limits)
	if err != nil {
		c.t.Fatalf("list %q %q: %v", state, search, err)
	}
	return listed(page)
}

func listed(page deviceread.EnrolmentPage) []uuid.UUID {
	ids := make([]uuid.UUID, 0, len(page.Enrolments))
	for _, enrolment := range page.Enrolments {
		ids = append(ids, uuid.MustParse(enrolment.EnrolmentID))
	}
	return ids
}

func (c *contract) summary(d device) deviceread.EnrolmentSummary {
	c.t.Helper()
	page, err := c.service.Enrolments(c.t.Context(), c.owner, "", deviceread.EnrolmentListAll, c.limits)
	if err != nil {
		c.t.Fatal(err)
	}
	for _, enrolment := range page.Enrolments {
		if enrolment.EnrolmentID == d.id.String() {
			return enrolment
		}
	}
	c.t.Fatalf("enrolment %s is not listed", d.id)
	return deviceread.EnrolmentSummary{}
}

func (c *contract) detail(d device) deviceread.EnrolmentDetail {
	c.t.Helper()
	detail, err := c.service.Enrolment(c.t.Context(), c.owner, d.id.String())
	if err != nil {
		c.t.Fatal(err)
	}
	return detail
}

func wantDevices(t *testing.T, what string, got []uuid.UUID, want ...device) {
	t.Helper()
	ids := make([]uuid.UUID, 0, len(want))
	for _, d := range want {
		ids = append(ids, d.id)
	}
	slices.SortFunc(ids, func(a, b uuid.UUID) int { return bytes.Compare(a[:], b[:]) })
	if !slices.Equal(got, ids) {
		t.Errorf("%s = %v, want %v", what, got, ids)
	}
}

func wantValue[T comparable](t *testing.T, what string, got *T, want T) {
	t.Helper()
	if got == nil {
		t.Errorf("%s = null, want %v", what, want)
	} else if *got != want {
		t.Errorf("%s = %v, want %v", what, *got, want)
	}
}

func wantNull[T any](t *testing.T, what string, got *T) {
	t.Helper()
	if got != nil {
		t.Errorf("%s = %v, want null", what, *got)
	}
}

func wantError(t *testing.T, what string, got, want error) {
	t.Helper()
	if !errors.Is(got, want) {
		t.Errorf("%s error = %v, want %v", what, got, want)
	}
}

func enrolmentID(n int) string { return fmt.Sprintf("%08x-0000-4000-8000-000000000000", n) }

func (c *contract) read(read func(context.Context, pgx.Tx) error) {
	c.t.Helper()
	if err := pgx.BeginFunc(c.t.Context(), c.h.ApplicationPool(), func(tx pgx.Tx) error { return read(c.t.Context(), tx) }); err != nil {
		c.t.Fatal(err)
	}
}

func containsAny(text string, secrets ...string) string {
	for _, secret := range secrets {
		if strings.Contains(text, secret) {
			return secret
		}
	}
	return ""
}
