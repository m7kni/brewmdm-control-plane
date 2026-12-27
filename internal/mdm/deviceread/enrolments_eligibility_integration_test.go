package deviceread_test

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deviceread"
)

type eligibilityQueryLog struct {
	mu      sync.Mutex
	queries []string
}

func (log *eligibilityQueryLog) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	log.mu.Lock()
	log.queries = append(log.queries, data.SQL)
	log.mu.Unlock()
	return ctx
}

func (*eligibilityQueryLog) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func (log *eligibilityQueryLog) reset() []string {
	log.mu.Lock()
	defer log.mu.Unlock()
	out := slices.Clone(log.queries)
	log.queries = nil
	return out
}

func TestEnrolmentEligibilityMatchesFullDetailAndSkipsHeavyTables(t *testing.T) {
	t.Parallel()
	c := newContract(t)
	c.service.WithEnrolmentRuntime(true, true).WithDestructiveRuntime(true).WithSettingsCommandsRuntime(true).WithLostModeRuntime(true)

	supervisedPhone := c.device(deviceSpec{platform: "ios", family: "iPhone", os: "iOS", version: "26.1", serial: "SN-ELIG-IOS-1", supervised: true, ade: true})
	c.exec(`INSERT INTO mdm_device_escrow (id, device_channel_id, token_kind, dek_generation, aad_version, nonce, ciphertext, tag) VALUES (gen_random_uuid(), $1, 'unlock', 1, 1, decode(repeat('00',12),'hex'), 'x', decode(repeat('00',16),'hex'))`, supervisedPhone.channel)
	c.answer(supervisedPhone, "DeviceInformation", `<key>QueryResponses</key><dict><key>DeviceName</key><string>Lab Phone</string><key>IsMDMLostModeEnabled</key><false/></dict>`)
	parkedUUID := c.queueCommand(supervisedPhone, "EnableLostMode", "")
	c.exec(`UPDATE mdm_enrolment_queue SET state='parked', parked_at=clock_timestamp(), park_reason='lost-mode', updated_at=clock_timestamp() WHERE enrolment_id=$1 AND command_id=(SELECT id FROM mdm_commands WHERE command_uuid=$2)`, supervisedPhone.id, parkedUUID)
	c.exec(`INSERT INTO mdm_device_certificates (enrolment_id, source, item_key, state, common_name, subject, issuer, serial_number, not_before, not_after, is_identity, sha256_fingerprint, command_id, observed_at)
		SELECT $1, 'certificate-list', '0', 'parsed', 'Leaf', 'CN=Leaf', 'CN=CA', '01', now() - interval '1 day', now() + interval '30 day', true, repeat('a', 64), id, now()
		FROM mdm_commands WHERE command_uuid=$2`, supervisedPhone.id, c.answer(supervisedPhone, "CertificateList", ""))

	unsupervisedPhone := c.device(deviceSpec{platform: "ios", family: "iPhone", os: "iOS", version: "26.1", serial: "SN-ELIG-IOS-2", supervised: false})
	userEnrolledPhone := c.device(deviceSpec{platform: "ios", family: "iPhone", os: "iOS", version: "26.1", kind: "user-enrollment-device", supervised: false})
	sharedIPad := c.device(iPad("26.1", true))
	appleSiliconMac := c.device(deviceSpec{serial: "SN-ELIG-MAC-1", supervised: true, ade: true, appleSilicon: true})
	intelMac := c.device(deviceSpec{version: "26.0", serial: "SN-ELIG-MAC-2", supervised: true, appleSilicon: false})
	disabledMac := c.device(deviceSpec{serial: "SN-ELIG-MAC-DIS", supervised: true})
	c.disable(disabledMac)
	checkedOutMac := c.device(deviceSpec{serial: "SN-ELIG-MAC-OUT", supervised: true})
	c.checkOut(checkedOutMac)
	retiredMac := c.device(deviceSpec{serial: "SN-ELIG-MAC-RET", supervised: true})
	c.retire(retiredMac)

	correlatedIn := c.device(deviceSpec{serial: "SN-ELIG-CORR-IN", supervised: true})
	c.correlate(correlatedIn, "verified")
	correlatedOut := c.device(deviceSpec{serial: "SN-ELIG-CORR-OUT", supervised: true})
	c.correlate(correlatedOut, "verified")
	highOut := c.device(deviceSpec{serial: "SN-ELIG-HIGH-OUT", supervised: true})
	c.correlate(highOut, "high")

	scopedOperator := c.session("operator")
	scopeGroup := uuid.New()
	if err := pgx.BeginFunc(t.Context(), c.h.ApplicationPool(), func(tx pgx.Tx) error {
		for _, stmt := range []struct {
			sql  string
			args []any
		}{
			{`INSERT INTO device_groups (id, name, current_revision, created_by_user_id, created_at, updated_at) VALUES ($1, 'Eligibility Scope', 1, $2, now(), now())`, []any{scopeGroup, c.owner.UserID}},
			{`INSERT INTO device_group_revisions (group_id, revision, name_snapshot, membership_digest, created_by_user_id, created_at) VALUES ($1, 1, 'Eligibility Scope', $2, $3, now())`, []any{scopeGroup, make([]byte, 32), c.owner.UserID}},
			{`INSERT INTO device_group_enrolment_membership_spans (group_id, added_revision, enrolment_id) VALUES ($1, 1, $2)`, []any{scopeGroup, supervisedPhone.id}},
			{`INSERT INTO device_group_membership_spans (group_id, added_revision, endpoint_id)
				SELECT $1, 1, agent_device_id FROM mdm_agent_device_correlations WHERE device_channel_id=$2`, []any{scopeGroup, correlatedIn.channel}},
			{`UPDATE access_assignments SET limited=true,set_by_user_id=$2,set_at=now() WHERE user_id=$1`, []any{scopedOperator.UserID, c.owner.UserID}},
			{`INSERT INTO access_assignment_groups(assignment_id,group_id) VALUES((SELECT id FROM access_assignments WHERE user_id=$1),$2)`, []any{scopedOperator.UserID, scopeGroup}},
		} {
			if _, err := tx.Exec(t.Context(), stmt.sql, stmt.args...); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	revokedAdmin := c.session("admin")
	c.exec(`UPDATE sessions SET revoked_at=clock_timestamp() WHERE id=$1`, revokedAdmin.ID)
	readGrantSession := c.owner
	readGrantSession.ReadGrant = &auth.ReadGrant{}

	sessions := map[string]auth.Session{
		"owner":           c.owner,
		"admin":           c.session("admin"),
		"operator":        c.session("operator"),
		"auditor":         c.session("auditor"),
		"scoped-operator": scopedOperator,
		"revoked-admin":   revokedAdmin,
		"read-grant":      readGrantSession,
	}
	targets := map[string]string{
		"supervised-phone":   supervisedPhone.id.String(),
		"unsupervised-phone": unsupervisedPhone.id.String(),
		"user-enrolled":      userEnrolledPhone.id.String(),
		"shared-ipad":        sharedIPad.id.String(),
		"apple-silicon-mac":  appleSiliconMac.id.String(),
		"intel-mac":          intelMac.id.String(),
		"disabled-mac":       disabledMac.id.String(),
		"checked-out-mac":    checkedOutMac.id.String(),
		"retired-mac":        retiredMac.id.String(),
		"correlated-in":      correlatedIn.id.String(),
		"correlated-out":     correlatedOut.id.String(),
		"high-out":           highOut.id.String(),
		"missing":            uuid.NewString(),
		"invalid-id":         "not-a-uuid",
	}

	for roleName, session := range sessions {
		for targetName, id := range targets {
			for _, remoteOps := range []bool{false, true} {
				runtime := deviceread.EnrolmentRuntime{RemoteOperations: remoteOps}
				detail, detailErr := c.service.EnrolmentWithRuntime(t.Context(), session, id, runtime)
				elig, eligErr := c.service.EnrolmentEligibilityWithRuntime(t.Context(), session, id, runtime)
				if (detailErr == nil) != (eligErr == nil) {
					t.Fatalf("%s/%s remoteOps=%t: error mismatch detail=%v elig=%v", roleName, targetName, remoteOps, detailErr, eligErr)
				}
				if detailErr != nil {
					for _, sentinel := range []error{deviceread.ErrNotFound, deviceread.ErrForbidden, deviceread.ErrInvalidInput} {
						if errors.Is(detailErr, sentinel) != errors.Is(eligErr, sentinel) {
							t.Fatalf("%s/%s remoteOps=%t: sentinel mismatch detail=%v elig=%v", roleName, targetName, remoteOps, detailErr, eligErr)
						}
					}
					continue
				}
				if !reflect.DeepEqual(elig.Enrolment, detail.Enrolment) {
					t.Errorf("%s/%s remoteOps=%t: enrolment mismatch:\n got  %+v\n want %+v", roleName, targetName, remoteOps, elig.Enrolment, detail.Enrolment)
				}
				if !reflect.DeepEqual(elig.Actions, detail.Actions) {
					t.Errorf("%s/%s remoteOps=%t: actions mismatch:\n got  %+v\n want %+v", roleName, targetName, remoteOps, elig.Actions, detail.Actions)
				}
				if (elig.LostMode == nil) != (detail.LostMode == nil) {
					t.Errorf("%s/%s remoteOps=%t: lostMode nilness mismatch: elig=%v detail=%v", roleName, targetName, remoteOps, elig.LostMode, detail.LostMode)
					continue
				}
				if elig.LostMode != nil {
					if !reflect.DeepEqual(elig.LostMode.Actions, detail.LostMode.Actions) {
						t.Errorf("%s/%s remoteOps=%t: lostMode actions mismatch:\n got  %+v\n want %+v", roleName, targetName, remoteOps, elig.LostMode.Actions, detail.LostMode.Actions)
					}
					if len(elig.LostMode.Parked) != 0 {
						t.Errorf("%s/%s remoteOps=%t: eligibility read returned parked Lost Mode commands: %+v", roleName, targetName, remoteOps, elig.LostMode.Parked)
					}
				}
			}
		}
	}

	// Verify parked Lost Mode commands are populated on the full read (proving the fixture exercised parked skipping).
	fullPhone, err := c.service.EnrolmentWithRuntime(t.Context(), c.owner, supervisedPhone.id.String(), deviceread.EnrolmentRuntime{RemoteOperations: true})
	if err != nil || fullPhone.LostMode == nil || len(fullPhone.LostMode.Parked) != 1 {
		t.Fatalf("full detail lostMode parked = %+v, err=%v", fullPhone.LostMode, err)
	}

	// Verify the eligibility read skips inventory, certificates, command queue/results, history and declarative channels.
	tracer := &eligibilityQueryLog{}
	cfg := c.h.ApplicationPool().Config().Copy()
	cfg.ConnConfig.Tracer = tracer
	tracedPool, err := pgxpool.NewWithConfig(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer tracedPool.Close()
	tracedService, err := deviceread.NewService(tracedPool, deviceread.ProfileIdentity{Identifier: "com.example.enrolment", UUID: uuid.NewString()}, 100)
	if err != nil {
		t.Fatal(err)
	}
	tracedService.WithEnrolmentRuntime(true, true).WithDestructiveRuntime(true).WithSettingsCommandsRuntime(true).WithLostModeRuntime(true)

	runtime := deviceread.EnrolmentRuntime{RemoteOperations: true}
	tracer.reset()
	if _, err := tracedService.EnrolmentWithRuntime(t.Context(), c.owner, supervisedPhone.id.String(), runtime); err != nil {
		t.Fatal(err)
	}
	fullQueries := tracer.reset()

	if _, err := tracedService.EnrolmentEligibilityWithRuntime(t.Context(), c.owner, supervisedPhone.id.String(), runtime); err != nil {
		t.Fatal(err)
	}
	eligQueries := tracer.reset()

	if len(eligQueries) >= len(fullQueries) {
		t.Fatalf("eligibility read executed %d queries, full executed %d", len(eligQueries), len(fullQueries))
	}
	for _, sql := range eligQueries {
		for _, skippedPattern := range []string{
			"mdm_device_certificates",
			"mdm_device_channel_release_receipts",
			"mdm_signed_checkout_events",
			"mdm_declaration_assignments",
			"InstalledApplicationList",
			"q.park_reason='lost-mode'",
			"f.request_type='DeviceInformation' AND f.path=ANY",
			"GROUP BY c.request_type",
			"mdm_app_sessions",
			"mdm_checkin_warnings",
		} {
			if strings.Contains(sql, skippedPattern) {
				t.Errorf("eligibility read ran skipped query (%s) in SQL: %s", skippedPattern, sql)
			}
		}
	}
}
