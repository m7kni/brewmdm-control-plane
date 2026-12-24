package advisory

import (
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/notification"
)

// A group-scoped risk acceptance covers an MDM application finding, which is
// keyed by enrolment id, for an agentless group member. Its expiry notice
// reaches the same finding (#3427).
func TestGroupRiskAcceptanceMatchesAndExpiresForAnMDMAppFinding(t *testing.T) {
	t.Parallel()
	h := startAdvisoryReadSchema(t)
	ctx, pool := t.Context(), h.ApplicationPool()
	owner := seedAdvisoryReadSession(ctx, t, h)
	group, enrolment, refresh, grant := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	steps := []struct {
		sql  string
		args []any
	}{
		{`WITH created AS (
INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at)
VALUES ($1,'Fixture group',1,$2,clock_timestamp()-interval '3 hours',clock_timestamp()-interval '3 hours') RETURNING id
) INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at)
SELECT id,1,'Fixture group',decode(repeat('12',32),'hex'),$2,clock_timestamp()-interval '3 hours' FROM created`, []any{group, owner.UserID}},
		{`INSERT INTO mdm_devices(device_channel_id,platform,model_family,authentication_generation) VALUES('fixture-mdm-app','macos','Mac',gen_random_uuid())`, nil},
		{`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally) VALUES($1,'fixture-mdm-app','fixture-mdm-app','device','fixture','fixture','a0',true,1)`, []any{enrolment}},
		{`INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,enrolment_id) VALUES($1,1,$2)`, []any{group, enrolment}},
		{`INSERT INTO advisory_refreshes(id,provider,provider_state,inventory_as_of,provider_as_of,completed_at) VALUES($1,'osv','available',clock_timestamp()-interval '2 hours',clock_timestamp()-interval '2 hours',clock_timestamp()-interval '2 hours')`, []any{refresh}},
		{`INSERT INTO advisory_finding_transitions(refresh_id,device_id,kind,tap_key,token,advisory_id,transition_kind,installed_versions,occurred_at,first_detection_known)
VALUES($1,$2,'mdm-app','','org.example.app','CVE-2099-3427','detected','["1"]'::jsonb,clock_timestamp()-interval '2 hours',true)`, []any{refresh, enrolment}},
		{`INSERT INTO advisory_risk_acceptances(id,advisory_id,group_id,reason,accepted_at,expires_at)
VALUES ($1,'CVE-2099-3427',$2,'fixture',clock_timestamp()-interval '150 minutes',clock_timestamp()-interval '1 hour')`, []any{grant, group}},
	}
	for _, step := range steps {
		if _, err := h.MigrationPool().Exec(ctx, step.sql, step.args...); err != nil {
			t.Fatal(err)
		}
	}
	var matches bool
	if err := pool.QueryRow(ctx, `SELECT advisory_risk_scope_matches(NULL,NULL,$1,$2,'mdm-app','','org.example.app',clock_timestamp()-interval '90 minutes')`, group, enrolment).Scan(&matches); err != nil || !matches {
		t.Fatalf("group scope matches an agentless member's MDM app finding = %t, err = %v; want true", matches, err)
	}
	service := &Service{pool: pool}
	publisher := &notificationPublisherStub{}
	if err := service.AttachPublisher(publisher); err != nil {
		t.Fatal(err)
	}
	if err := service.publishRiskExpiries(ctx, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if len(publisher.events) != 1 || publisher.events[0] != notification.VulnerabilityRiskExpired || publisher.ids[0] != grant {
		t.Fatalf("expiry notice for an MDM app finding: events = %v, records = %v; want one for %s", publisher.events, publisher.ids, grant)
	}
}

// MDM app risk-acceptance expiry notices only count active device-channel
// enrolments, matching how endpoint findings skip endpoints revoked by expiry.
func TestMDMAppRiskExpirySkipsDisabledAndCheckedOutEnrolments(t *testing.T) {
	t.Parallel()
	h := startAdvisoryReadSchema(t)
	ctx, pool := t.Context(), h.ApplicationPool()
	owner := seedAdvisoryReadSession(ctx, t, h)
	var now time.Time
	if err := pool.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		t.Fatal(err)
	}
	revAt := now.Add(-3 * time.Hour)
	detectedAt := now.Add(-2 * time.Hour)
	acceptedAt := now.Add(-150 * time.Minute)
	expiresAt := now.Add(-1 * time.Hour)
	refresh := uuid.New()
	if _, err := h.MigrationPool().Exec(ctx,
		`INSERT INTO advisory_refreshes(id,provider,provider_state,inventory_as_of,provider_as_of,completed_at)
		 VALUES($1,'nvd','available',$2,$2,$2)`, refresh, detectedAt); err != nil {
		t.Fatal(err)
	}
	seedGroup := func(name string) uuid.UUID {
		t.Helper()
		group := uuid.New()
		if _, err := h.MigrationPool().Exec(ctx, `WITH created AS (
			INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at)
			VALUES ($1,$2,1,$3,$4,$4) RETURNING id
		) INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at)
		SELECT id,1,$2,decode(repeat('12',32),'hex'),$3,$4 FROM created`, group, name, owner.UserID, revAt); err != nil {
			t.Fatal(err)
		}
		return group
	}
	type enrolmentCase struct {
		name        string
		userChannel string
		enabled     bool
		checkedOut  bool
		wantNotify  bool
		grant       uuid.UUID
	}
	cases := []enrolmentCase{
		{name: "disabled", enabled: false, checkedOut: false, wantNotify: false, grant: uuid.New()},
		{name: "checked-out", enabled: false, checkedOut: true, wantNotify: false, grant: uuid.New()},
		{name: "checked-out-while-enabled", enabled: true, checkedOut: true, wantNotify: false, grant: uuid.New()},
		{name: "user-channel", userChannel: "user-fixture", enabled: true, checkedOut: false, wantNotify: false, grant: uuid.New()},
		{name: "active", enabled: true, checkedOut: false, wantNotify: true, grant: uuid.New()},
	}
	for _, tc := range cases {
		group := seedGroup("Fixture " + tc.name)
		enrolment := uuid.New()
		channel := "fixture-" + tc.name
		normalised := channel
		enrolmentType := "device"
		var userChannel *string
		if tc.userChannel != "" {
			normalised = channel + ":" + tc.userChannel
			enrolmentType = "user"
			u := tc.userChannel
			userChannel = &u
		}
		var topic, pushMagic, tokenHex *string
		tally := 0
		if tc.enabled {
			topicVal := "fixture"
			magicVal := "fixture"
			tokenVal := "a0"
			topic, pushMagic, tokenHex = &topicVal, &magicVal, &tokenVal
			tally = 1
		}
		if _, err := h.MigrationPool().Exec(ctx,
			`INSERT INTO mdm_devices(device_channel_id,platform,model_family,authentication_generation) VALUES($1,'macos','Mac',gen_random_uuid())`,
			channel); err != nil {
			t.Fatal(err)
		}
		if userChannel != nil {
			if _, err := h.MigrationPool().Exec(ctx,
				`INSERT INTO mdm_users(user_channel_id,device_channel_id) VALUES($1,$2)`,
				*userChannel, channel); err != nil {
				t.Fatal(err)
			}
		}
		for _, step := range []struct {
			sql  string
			args []any
		}{
			{`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,user_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,checked_out,token_update_tally)
			  VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
				[]any{enrolment, normalised, channel, userChannel, enrolmentType, topic, pushMagic, tokenHex, tc.enabled, tc.checkedOut, tally}},
			{`INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,enrolment_id) VALUES($1,1,$2)`, []any{group, enrolment}},
			{`INSERT INTO advisory_finding_transitions(refresh_id,device_id,kind,tap_key,token,advisory_id,transition_kind,installed_versions,occurred_at,first_detection_known)
			  VALUES($1,$2,'mdm-app','','org.example.app','CVE-2099-3427','detected','["1"]'::jsonb,$3,true)`, []any{refresh, enrolment, detectedAt}},
			{`INSERT INTO advisory_risk_acceptances(id,advisory_id,group_id,reason,accepted_at,expires_at)
			  VALUES($1,'CVE-2099-3427',$2,'fixture',$3,$4)`, []any{tc.grant, group, acceptedAt, expiresAt}},
		} {
			if _, err := h.MigrationPool().Exec(ctx, step.sql, step.args...); err != nil {
				t.Fatal(err)
			}
		}
	}
	// Keep endpoint findings aligned: an endpoint revoked by expiry does not
	// notify, while one revoked only after expiry still does.
	type endpointCase struct {
		name       string
		revokedAt  time.Time
		wantNotify bool
		grant      uuid.UUID
	}
	endpointCases := []endpointCase{
		{name: "revoked-before-expiry", revokedAt: now.Add(-90 * time.Minute), wantNotify: false, grant: uuid.New()},
		{name: "revoked-after-expiry", revokedAt: now.Add(-30 * time.Minute), wantNotify: true, grant: uuid.New()},
	}
	for _, tc := range endpointCases {
		group := seedGroup("Fixture " + tc.name)
		endpoint := uuid.New()
		for _, step := range []struct {
			sql  string
			args []any
		}{
			{`INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,revoked_at,platform,homebrew_prefix)
			  VALUES($1,$2,'test','revoked',$3,$4,$5,'macos','/opt/homebrew')`, []any{endpoint, tc.name, owner.UserID, revAt, tc.revokedAt}},
			{`INSERT INTO device_group_membership_spans(group_id,added_revision,endpoint_id) VALUES($1,1,$2)`, []any{group, endpoint}},
			{`INSERT INTO advisory_finding_transitions(refresh_id,device_id,kind,tap_key,token,advisory_id,transition_kind,installed_versions,occurred_at,first_detection_known)
			  VALUES($1,$2,'formula','homebrew/core','curl','CVE-2099-3427','detected','["8.10.1"]'::jsonb,$3,true)`, []any{refresh, endpoint, detectedAt}},
			{`INSERT INTO advisory_risk_acceptances(id,advisory_id,group_id,reason,accepted_at,expires_at)
			  VALUES($1,'CVE-2099-3427',$2,'fixture',$3,$4)`, []any{tc.grant, group, acceptedAt, expiresAt}},
		} {
			if _, err := h.MigrationPool().Exec(ctx, step.sql, step.args...); err != nil {
				t.Fatal(err)
			}
		}
	}
	service := &Service{pool: pool}
	publisher := &notificationPublisherStub{}
	if err := service.AttachPublisher(publisher); err != nil {
		t.Fatal(err)
	}
	if err := service.publishRiskExpiries(ctx, now); err != nil {
		t.Fatal(err)
	}
	notified := map[uuid.UUID]int{}
	for i, event := range publisher.events {
		if event != notification.VulnerabilityRiskExpired {
			t.Fatalf("event[%d] = %q; want %q", i, event, notification.VulnerabilityRiskExpired)
		}
		notified[publisher.ids[i]]++
	}
	for _, tc := range cases {
		var processed, expiryNotified bool
		if err := pool.QueryRow(ctx, `SELECT expiry_processed, expiry_notified FROM advisory_risk_acceptances WHERE id=$1`, tc.grant).Scan(&processed, &expiryNotified); err != nil {
			t.Fatalf("%s: read grant state: %v", tc.name, err)
		}
		wantCount := 0
		if tc.wantNotify {
			wantCount = 1
		}
		if !processed || expiryNotified != tc.wantNotify || notified[tc.grant] != wantCount {
			t.Errorf("%s enrolment: processed=%t expiry_notified=%t published=%d; want processed=true expiry_notified=%t published=%d",
				tc.name, processed, expiryNotified, notified[tc.grant], tc.wantNotify, wantCount)
		}
	}
	for _, tc := range endpointCases {
		var processed, expiryNotified bool
		if err := pool.QueryRow(ctx, `SELECT expiry_processed, expiry_notified FROM advisory_risk_acceptances WHERE id=$1`, tc.grant).Scan(&processed, &expiryNotified); err != nil {
			t.Fatalf("%s: read grant state: %v", tc.name, err)
		}
		wantCount := 0
		if tc.wantNotify {
			wantCount = 1
		}
		if !processed || expiryNotified != tc.wantNotify || notified[tc.grant] != wantCount {
			t.Errorf("%s endpoint: processed=%t expiry_notified=%t published=%d; want processed=true expiry_notified=%t published=%d",
				tc.name, processed, expiryNotified, notified[tc.grant], tc.wantNotify, wantCount)
		}
	}
}

// A group-scoped risk acceptance covers an MDM application finding when the
// enrolment is linked by a verified correlation to an agent endpoint in that
// group, tracks group revision history, rejects weaker correlation states,
// suppresses critical alerts, and notifies on expiry (#3427).
func TestGroupRiskAcceptanceMatchesCorrelatedAgentMemberMDMAppFinding(t *testing.T) {
	t.Parallel()
	h := startAdvisoryReadSchema(t)
	ctx, pool := t.Context(), h.ApplicationPool()
	owner := seedAdvisoryReadSession(ctx, t, h)
	var now time.Time
	if err := pool.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		t.Fatal(err)
	}
	beforeRev1 := now.Add(-4 * time.Hour)
	rev1At := now.Add(-3 * time.Hour)
	duringRev1 := now.Add(-2 * time.Hour)
	rev2At := now.Add(-1 * time.Hour)
	duringRev2 := now.Add(-30 * time.Minute)

	group, otherGroup := uuid.New(), uuid.New()
	endpointVerified, endpointHigh, endpointOutside := uuid.New(), uuid.New(), uuid.New()
	enrolmentVerified := uuid.New()
	enrolmentHigh := uuid.New()
	enrolmentOutside := uuid.New()
	enrolmentUncorrelated := uuid.New()
	enrolmentConflict := uuid.New()
	command, queue := uuid.New(), uuid.New()

	for _, ep := range []struct {
		id   uuid.UUID
		name string
	}{
		{endpointVerified, "corr-verified-endpoint"},
		{endpointHigh, "corr-high-endpoint"},
		{endpointOutside, "corr-outside-endpoint"},
	} {
		if _, err := h.MigrationPool().Exec(ctx,
			`INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix)
			 VALUES($1,$2,'test','active',$3,$4,'macos','/opt/homebrew')`,
			ep.id, ep.name, owner.UserID, rev1At); err != nil {
			t.Fatal(err)
		}
	}
	for _, step := range []struct {
		sql  string
		args []any
	}{
		{`WITH created AS (
			INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at)
			VALUES ($1,'Correlated group',1,$2,$3,$3) RETURNING id
		) INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at)
		SELECT id,1,'Correlated group',decode(repeat('12',32),'hex'),$2,$3 FROM created`, []any{group, owner.UserID, rev1At}},
		{`INSERT INTO device_group_membership_spans(group_id,added_revision,endpoint_id) VALUES ($1,1,$2),($1,1,$3)`, []any{group, endpointVerified, endpointHigh}},
		{`INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at,previous_revision)
		  VALUES ($1,2,'Correlated group',decode(repeat('34',32),'hex'),$2,$3,1)`, []any{group, owner.UserID, rev2At}},
		{`SELECT end_device_group_memberships($1,2,NULL,NULL)`, []any{group}},
		{`INSERT INTO device_group_membership_spans(group_id,added_revision,endpoint_id) VALUES ($1,2,$2)`, []any{group, endpointVerified}},
		{`UPDATE device_groups SET current_revision=2, updated_at=$2 WHERE id=$1`, []any{group, rev2At}},
		{`WITH created AS (
			INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at)
			VALUES ($1,'Other group',1,$2,$3,$3) RETURNING id
		) INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at)
		SELECT id,1,'Other group',decode(repeat('56',32),'hex'),$2,$3 FROM created`, []any{otherGroup, owner.UserID, rev1At}},
		{`INSERT INTO device_group_membership_spans(group_id,added_revision,endpoint_id) VALUES ($1,1,$2)`, []any{otherGroup, endpointOutside}},
	} {
		if _, err := h.MigrationPool().Exec(ctx, step.sql, step.args...); err != nil {
			t.Fatal(err)
		}
	}
	for _, dev := range []struct {
		channel    string
		enrolment  uuid.UUID
		agent      *uuid.UUID
		status     string
		confidence string
	}{
		{"fixture-corr-verified", enrolmentVerified, &endpointVerified, "verified", "verified"},
		{"fixture-corr-high", enrolmentHigh, &endpointHigh, "high", "high"},
		{"fixture-corr-outside", enrolmentOutside, &endpointOutside, "verified", "verified"},
		{"fixture-corr-uncorrelated", enrolmentUncorrelated, nil, "uncorrelated", "none"},
		{"fixture-corr-conflict", enrolmentConflict, nil, "conflict", "none"},
	} {
		for _, step := range []struct {
			sql  string
			args []any
		}{
			{`INSERT INTO mdm_devices(device_channel_id,platform,model_family,authentication_generation) VALUES($1,'macos','Mac',gen_random_uuid())`, []any{dev.channel}},
			{`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally)
			  VALUES($1,$2,$2,'device','fixture','fixture','a0',true,1)`, []any{dev.enrolment, dev.channel}},
			{`INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at)
			  VALUES($1,$2,$3,$4,$5,'{}'::jsonb,decode(repeat('78',32),'hex'),$6)`,
				[]any{uuid.New(), dev.channel, dev.agent, dev.status, dev.confidence, rev1At}},
		} {
			if _, err := h.MigrationPool().Exec(ctx, step.sql, step.args...); err != nil {
				t.Fatal(err)
			}
		}
	}

	formulaKind := "formula"
	formulaIdentity := "org.mozilla.firefox"
	for _, tc := range []struct {
		name        string
		scopeKind   *string
		scopeIdent  *string
		enrolment   uuid.UUID
		findingKind string
		asOf        time.Time
		want        bool
	}{
		{name: "verified member at rev1", enrolment: enrolmentVerified, findingKind: mdmAppKind, asOf: duringRev1, want: true},
		{name: "high member at rev1", enrolment: enrolmentHigh, findingKind: mdmAppKind, asOf: duringRev1, want: false},
		{name: "outside member at rev1", enrolment: enrolmentOutside, findingKind: mdmAppKind, asOf: duringRev1, want: false},
		{name: "uncorrelated enrolment at rev1", enrolment: enrolmentUncorrelated, findingKind: mdmAppKind, asOf: duringRev1, want: false},
		{name: "conflict enrolment at rev1", enrolment: enrolmentConflict, findingKind: mdmAppKind, asOf: duringRev1, want: false},
		{name: "verified member before rev1", enrolment: enrolmentVerified, findingKind: mdmAppKind, asOf: beforeRev1, want: false},
		{name: "verified member retained at rev2", enrolment: enrolmentVerified, findingKind: mdmAppKind, asOf: duringRev2, want: true},
		{name: "high member removed at rev2", enrolment: enrolmentHigh, findingKind: mdmAppKind, asOf: duringRev2, want: false},
		{name: "formula scope rejects mdm-app", scopeKind: &formulaKind, scopeIdent: &formulaIdentity, enrolment: enrolmentVerified, findingKind: mdmAppKind, asOf: duringRev2, want: false},
		{name: "correlation branch ignores formula finding", enrolment: enrolmentVerified, findingKind: "formula", asOf: duringRev2, want: false},
	} {
		var matches bool
		if err := pool.QueryRow(ctx,
			`SELECT advisory_risk_scope_matches($1,$2,$3,$4,$5,'','org.mozilla.firefox',$6)`,
			tc.scopeKind, tc.scopeIdent, group, tc.enrolment, tc.findingKind, tc.asOf).Scan(&matches); err != nil {
			t.Fatalf("%s: query scope match: %v", tc.name, err)
		}
		if matches != tc.want {
			t.Errorf("%s: advisory_risk_scope_matches = %t; want %t", tc.name, matches, tc.want)
		}
	}

	// Exercise real AcceptRisk validation, critical-alert suppression, and expiry
	// through the correlated agent-member branch.
	for _, step := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES($1,$2,'InstalledApplicationList','fixture',clock_timestamp()+interval '1 hour')`, []any{command, command.String()}},
		{`INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state) VALUES($1,$2,$3,1,'acknowledged')`, []any{queue, enrolmentVerified, command}},
		{`INSERT INTO mdm_command_results(queue_id,enrolment_id,command_id,status,raw_payload) VALUES($1,$2,$3,'Acknowledged','fixture')`, []any{queue, enrolmentVerified, command}},
		{`INSERT INTO mdm_inventory_facts(enrolment_id,command_id,request_type,path,value,observed_at)
		  SELECT $1,$2,'InstalledApplicationList','InstalledApplicationList/InstalledApplicationList/'||(a.ordinality-1)||'/'||f.key,f.value,clock_timestamp()
		  FROM jsonb_array_elements($3::jsonb) WITH ORDINALITY a(item,ordinality) CROSS JOIN LATERAL jsonb_each(a.item) f`,
			[]any{enrolmentVerified, command, `[{"Identifier":"org.mozilla.firefox","ShortVersion":"2.9"}]`}},
	} {
		if _, err := pool.Exec(ctx, step.sql, step.args...); err != nil {
			t.Fatal(err)
		}
	}
	service := NewService(pool, NewCuratedMapper(), &mdmAppFixtureProvider{})
	publisher := &notificationPublisherStub{}
	if err := service.AttachPublisher(publisher); err != nil {
		t.Fatal(err)
	}
	if receipt, err := service.Refresh(ctx); err != nil || receipt.FindingCount != 1 {
		t.Fatalf("first Refresh() = %#v, %v; want one finding", receipt, err)
	}
	if len(publisher.events) != 1 || publisher.events[0] != notification.VulnerabilityCriticalFound {
		t.Fatalf("initial refresh events = %v; want one critical notification", publisher.events)
	}

	expiresAt := now.Add(time.Hour).UTC().Truncate(time.Microsecond)
	if _, err := service.AcceptRisk(ctx, owner, RiskAcceptance{
		AdvisoryID: "CVE-2099-1020",
		GroupID:    otherGroup.String(),
		Reason:     "wrong group",
		ExpiresAt:  expiresAt,
	}); !errors.Is(err, ErrRiskScope) {
		t.Fatalf("AcceptRisk(unrelated group) = %v; want ErrRiskScope", err)
	}
	grantID, err := service.AcceptRisk(ctx, owner, RiskAcceptance{
		AdvisoryID: "CVE-2099-1020",
		GroupID:    group.String(),
		Reason:     "accepted for correlated group member",
		ExpiresAt:  expiresAt,
	})
	if err != nil {
		t.Fatalf("AcceptRisk(correlated group) = %v; want nil", err)
	}
	publisher.events, publisher.ids = nil, nil
	if receipt, err := service.Refresh(ctx); err != nil || receipt.FindingCount != 1 {
		t.Fatalf("accepted Refresh() = %#v, %v; want one finding", receipt, err)
	}
	if len(publisher.events) != 0 {
		t.Fatalf("accepted refresh events = %v; want critical alert suppressed", publisher.events)
	}
	if err := service.publishRiskExpiries(ctx, expiresAt.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if len(publisher.events) != 1 || publisher.events[0] != notification.VulnerabilityRiskExpired || publisher.ids[0].String() != grantID {
		t.Fatalf("correlated expiry events = %v, ids = %v; want one expiry notice for %s", publisher.events, publisher.ids, grantID)
	}
}
