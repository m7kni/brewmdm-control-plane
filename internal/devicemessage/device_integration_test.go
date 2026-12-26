package devicemessage

import (
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	wire "github.com/m7kni/brewmdm-protocol/go/companionnotices"
)

func startNoticeFixture(t *testing.T) *testdb.Harness {
	t.Helper()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	return testdb.StartWithSchema(t, source)
}

func TestSyntheticNoticeQueryAndReceiptStayWithTheDeviceSession(t *testing.T) {
	h := startNoticeFixture(t)
	ctx := t.Context()
	service, err := NewService(h.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := h.MigrationPool().Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	owner, message := uuid.New(), uuid.New()
	exec(`WITH person AS (INSERT INTO users(id,state) VALUES ($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, owner)
	deviceID, deviceToken := seedNoticeDevice(exec, owner, "Notice device", "macos", "/opt/homebrew")
	_, otherToken := seedNoticeDevice(exec, owner, "Other device", "macos", "/opt/homebrew")
	linuxID, linuxToken := seedNoticeDevice(exec, owner, "Linux fixture", "linux", "/home/linuxbrew/.linuxbrew")
	digest := sha256.Sum256([]byte(message.String()))
	exec(`INSERT INTO device_messages (id,target_kind,target_id,target_name,title,body,recipient_count,members_without_agent,created_by_user_id,created_by_session_id,created_at,expires_at,idempotency_digest,request_fingerprint)
		VALUES ($1,'device',$2,'Notice device','Maintenance','Synthetic notice',1,0,$3,gen_random_uuid(),clock_timestamp(),clock_timestamp()+interval '1 hour',$4,$4)`, message, deviceID, owner, digest[:])
	exec(`INSERT INTO device_message_recipients (message_id,device_id) VALUES ($1,$2)`, message, deviceID)

	operation := uuid.New()
	exec(`INSERT INTO operations (id,creator_kind,creator_user_id,command_kind,package_kind,package_identity,
		target_snapshot_digest,target_snapshot_json,request_digest,request_json,protocol_version,created_at,expires_at)
		VALUES ($1,'console-user',$2,'homebrew-install','formula','homebrew/core/synthetic',
		sha256('snapshot'),'{}',sha256('request'),'{}',1,now(),now()+interval '1 hour')`, operation, owner)
	exec(`INSERT INTO operation_targets (operation_id,endpoint_id,active_key_id,active_key_fingerprint,authority_version,
		policy_effective_revision,policy_envelope_digest,state,next_eligible_at,created_at)
		SELECT $1,device_id,id,sha256('key'),1,0,sha256('policy'),'queued',now(),now() FROM device_keys WHERE device_id=$2`, operation, deviceID)

	const localUID = 501
	readNotices := func(token endpoint.SessionTokenDigest, uid int64) wire.CompanionNoticesQueryResponseV1 {
		t.Helper()
		raw, err := service.Notices(ctx, token, uid)
		if err != nil {
			t.Fatalf("read notices: %v", err)
		}
		packet, err := wire.DecodeQueryResponseV1(raw)
		if err != nil {
			t.Fatalf("decode notices: %v", err)
		}
		return packet
	}
	reportReceipt := func(token endpoint.SessionTokenDigest, input ReceiptInput) wire.CompanionNoticesReceiptV1 {
		t.Helper()
		raw, err := service.Report(ctx, token, input)
		if err != nil {
			t.Fatalf("report receipt: %v", err)
		}
		packet, err := wire.DecodeReceiptResponseV1(raw)
		if err != nil {
			t.Fatalf("decode receipt: %v", err)
		}
		return packet.Receipt
	}

	input := ReceiptInput{MessageID: message.String(), Event: EventAcknowledged, LocalUID: localUID}
	if _, err := service.Report(ctx, deviceToken, input); !errors.Is(err, ErrNotFound) {
		t.Fatalf("receipt before query = %v, want not found", err)
	}
	if notices := readNotices(otherToken, localUID); len(notices.Messages) != 0 || len(notices.PendingChanges.Operations) != 0 {
		t.Fatalf("other device query = %d messages", len(notices.Messages))
	}
	notices := readNotices(deviceToken, localUID)
	if len(notices.Messages) != 1 || notices.Messages[0].ID != message.String() || notices.Messages[0].Acknowledged {
		t.Fatalf("recipient query = %+v", notices)
	}
	if ops := notices.PendingChanges.Operations; len(ops) != 1 || ops[0].ID != operation.String() || ops[0].Action != "install" || ops[0].State != "queued" || ops[0].PackageIdentity != "homebrew/core/synthetic" {
		t.Fatalf("pending operations = %+v", ops)
	}
	if _, err := service.Report(ctx, otherToken, input); !errors.Is(err, ErrNotFound) {
		t.Fatalf("receipt from other device = %v, want not found", err)
	}
	// Seed a delivered row directly so this assertion cannot pass just because
	// a sender normally omits non-Mac recipients.
	exec(`INSERT INTO device_message_recipients (message_id,device_id,delivered_at) VALUES ($1,$2,clock_timestamp())`, message, linuxID)
	if got, err := service.Notices(ctx, linuxToken, localUID); !errors.Is(err, ErrForbidden) || len(got) != 0 {
		t.Errorf("Linux query = %d bytes, %v; want forbidden without body", len(got), err)
	}
	if _, err := service.Report(ctx, linuxToken, input); !errors.Is(err, ErrForbidden) {
		t.Errorf("Linux acknowledgement = %v, want forbidden", err)
	}
	first := reportReceipt(deviceToken, input)
	if first.MessageID != message.String() || first.AcknowledgedAt == nil || first.DisplayedAt == "" {
		t.Fatalf("acknowledgement = %+v", first)
	}
	input.Event = EventDisplayed
	replay := reportReceipt(deviceToken, input)
	if replay.AcknowledgedAt == nil || *replay.AcknowledgedAt != *first.AcknowledgedAt || replay.DisplayedAt != first.DisplayedAt {
		t.Fatalf("display after acknowledgement = %+v; want original receipt %+v", replay, first)
	}
	for _, uid := range []int64{localUID, localUID + 1} {
		notices := readNotices(deviceToken, uid)
		if len(notices.Messages) != 1 || notices.Messages[0].Acknowledged != (uid == localUID) {
			t.Fatalf("recipient query for local uid %d = %+v", uid, notices)
		}
	}
}

func seedNoticeDevice(exec func(string, ...any), owner uuid.UUID, name, platform, prefix string) (uuid.UUID, endpoint.SessionTokenDigest) {
	id, key, challenge := uuid.New(), uuid.New(), uuid.New()
	digest := sha256.Sum256([]byte(id.String()))
	exec(`INSERT INTO managed_endpoints (id,name,endpoint_update_variant,status,created_at,enrollment_approving_owner_user_id,platform,homebrew_prefix)
		VALUES ($1,$2,'test','active',clock_timestamp(),$3,$4,$5)`, id, name, owner, platform, prefix)
	exec(`INSERT INTO device_keys (id,device_id,generation,public_key,status,created_at)
		VALUES ($1,$2,1,'key','active',clock_timestamp())`, key, id)
	exec(`INSERT INTO device_authentication_challenges (id,device_id,key_id,challenge_digest,body_digest,purpose,status,issued_at,expires_at,consumed_at)
		VALUES ($1,$2,$3,'challenge','body','device-session','consumed',clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp())`, challenge, id, key)
	exec(`INSERT INTO device_sessions (id,device_id,key_id,authentication_challenge_id,token_digest,status,created_at,last_seen_at,idle_expires_at,absolute_expires_at)
		VALUES (gen_random_uuid(),$1,$2,$3,$4,'active',clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '2 hours')`, id, key, challenge, digest[:])
	return id, digest[:]
}

func seedNoticeSession(t *testing.T, h *testdb.Harness, role string) auth.Session {
	t.Helper()
	ctx := t.Context()
	userID := uuid.New()
	pool := h.ApplicationPool()
	if _, err := pool.Exec(ctx, `WITH person AS (INSERT INTO users(id,state,created_at) VALUES ($1,'active',clock_timestamp()) RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,$2,false FROM person`, userID, role); err != nil {
		t.Fatal(err)
	}
	var identityID uuid.UUID
	if err := pool.QueryRow(ctx, `INSERT INTO oidc_identities (connection_id,issuer,subject,user_id)
		SELECT id,issuer,$1,$2 FROM oidc_connections WHERE state='active' RETURNING id`, "subject-"+userID.String(), userID).Scan(&identityID); err != nil {
		t.Fatal(err)
	}
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	minted, err := auth.MintOIDCGeneralSessionV1(ctx, tx, userID, identityID, rand.Reader)
	if err != nil {
		_ = tx.Rollback(ctx)
		t.Fatal(err)
	}
	clear(minted.Credentials.SessionToken)
	clear(minted.Credentials.CSRFToken)
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	return minted.Session
}

func TestSendAndListDeviceMessagesTrackDeliveryAndReceipts(t *testing.T) {
	h := startNoticeFixture(t)
	ctx := t.Context()
	service, err := NewService(h.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := h.MigrationPool().Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO oidc_connections (issuer,client_id,client_secret_reference,client_secret_version_locator,
		token_endpoint_auth_method,redirect_uri,discovery_document_uri,discovery_document_digest,
		authorization_endpoint,token_endpoint,jwks_uri,config_revision,config_digest,trust_digest)
		VALUES ('https://issuer.example.test','client','secret://oidc/fixture','version/1','client_secret_basic',
		'https://control.example.test/callback','https://issuer.example.test/discovery',sha256('discovery'),
		'https://issuer.example.test/authorize','https://issuer.example.test/token','https://issuer.example.test/keys',
		1,sha256('config'),sha256('trust'))`)
	ownerSession := seedNoticeSession(t, h, "owner")
	auditorSession := seedNoticeSession(t, h, "auditor")
	ownerID := uuid.MustParse(ownerSession.UserID)
	macID, macToken := seedNoticeDevice(exec, ownerID, "Receipt Mac", "macos", "/opt/homebrew")
	linuxID, _ := seedNoticeDevice(exec, ownerID, "Linux peer", "linux", "/home/linuxbrew/.linuxbrew")
	groupID := uuid.New()
	exec(`WITH g AS (INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at)
		VALUES($1,'Mixed group',1,$2,now(),now()) RETURNING id)
		INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at)
		SELECT id,1,'Mixed group',sha256('one'),$2,now() FROM g`, groupID, ownerID)
	exec(`INSERT INTO device_group_membership_spans(group_id,added_revision,endpoint_id) VALUES($1,1,$2),($1,1,$3)`, groupID, macID, linuxID)

	deadline := "Friday at 17:00"
	direct, err := service.Send(ctx, ownerSession, Target{Kind: "device", ID: macID.String()}, SendInput{
		Title: "Maintenance", Body: "Restart before the weekend.", DeadlineText: &deadline,
	}, "direct-send-key-1")
	if err != nil || direct.Recipients != 1 || direct.ExcludedMembers != 0 {
		t.Fatalf("direct send = %+v, %v", direct, err)
	}
	replay, err := service.Send(ctx, ownerSession, Target{Kind: "device", ID: macID.String()}, SendInput{
		Title: "Maintenance", Body: "Restart before the weekend.", DeadlineText: &deadline,
	}, "direct-send-key-1")
	if err != nil || replay != direct {
		t.Fatalf("replayed send = %+v, %v, want %+v", replay, err, direct)
	}
	if _, err := service.Send(ctx, ownerSession, Target{Kind: "device", ID: macID.String()}, SendInput{
		Title: "Changed title", Body: "Restart before the weekend.",
	}, "direct-send-key-1"); !errors.Is(err, ErrSendConflict) {
		t.Fatalf("idempotency conflict = %v, want ErrSendConflict", err)
	}
	for name, bad := range map[string]SendInput{
		"blank title":      {Title: "   ", Body: "Body"},
		"nul byte":         {Title: "Title\x00", Body: "Body"},
		"over-bound title": {Title: strings.Repeat("a", wire.CompanionNoticesV1TitleMaximumCharacters+1), Body: "Body"},
		"over-bound body":  {Title: "Title", Body: strings.Repeat("b", wire.CompanionNoticesV1BodyMaximumCharacters+1)},
	} {
		if _, err := service.Send(ctx, ownerSession, Target{Kind: "device", ID: macID.String()}, bad, "invalid-"+name); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s = %v, want ErrInvalid", name, err)
		}
	}
	groupSend, err := service.Send(ctx, ownerSession, Target{Kind: "group", ID: groupID.String()}, SendInput{
		Title: "Group update", Body: "Install updates soon.",
	}, "group-send-key-1")
	if err != nil || groupSend.Recipients != 1 || groupSend.ExcludedMembers != 1 {
		t.Fatalf("group send = %+v, %v; want 1 Mac recipient and 1 excluded non-Mac", groupSend, err)
	}
	if _, err := service.Send(ctx, auditorSession, Target{Kind: "device", ID: macID.String()}, SendInput{
		Title: "Denied", Body: "Auditor cannot send.",
	}, "auditor-send-key"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("auditor send = %v, want ErrForbidden", err)
	}

	beforeDelivery, err := service.ListForDevice(ctx, auditorSession, macID.String())
	if err != nil || len(beforeDelivery) != 2 {
		t.Fatalf("list before delivery = %+v, %v", beforeDelivery, err)
	}
	for _, record := range beforeDelivery {
		if record.DeliveredAt != nil || len(record.Receipts) != 0 {
			t.Fatalf("record before delivery should be undelivered with no receipts: %+v", record)
		}
	}
	if _, err := service.Notices(ctx, macToken, 501); err != nil {
		t.Fatalf("device query: %v", err)
	}
	if _, err := service.Report(ctx, macToken, ReceiptInput{MessageID: direct.ID, Event: EventDisplayed, LocalUID: 501}); err != nil {
		t.Fatalf("report display: %v", err)
	}
	if _, err := service.Report(ctx, macToken, ReceiptInput{MessageID: direct.ID, Event: EventAcknowledged, LocalUID: 501}); err != nil {
		t.Fatalf("report ack: %v", err)
	}
	if _, err := service.Report(ctx, macToken, ReceiptInput{MessageID: direct.ID, Event: EventDisplayed, LocalUID: 502}); err != nil {
		t.Fatalf("report second user display: %v", err)
	}

	afterReceipts, err := service.ListForDevice(ctx, ownerSession, macID.String())
	if err != nil || len(afterReceipts) != 2 {
		t.Fatalf("list after receipts = %+v, %v", afterReceipts, err)
	}
	var foundDirect, foundGroup bool
	for _, record := range afterReceipts {
		if record.DeliveredAt == nil {
			t.Fatalf("record %s missing deliveredAt", record.ID)
		}
		switch record.ID {
		case direct.ID:
			foundDirect = true
			if record.DeadlineText == nil || *record.DeadlineText != deadline || len(record.Receipts) != 2 {
				t.Fatalf("direct record = %+v", record)
			}
			if record.Receipts[0].LocalUID != 501 || record.Receipts[0].AcknowledgedAt == nil {
				t.Fatalf("uid 501 receipt = %+v", record.Receipts[0])
			}
			if record.Receipts[1].LocalUID != 502 || record.Receipts[1].AcknowledgedAt != nil {
				t.Fatalf("uid 502 receipt = %+v", record.Receipts[1])
			}
		case groupSend.ID:
			foundGroup = true
			if record.ExcludedMembers != 1 || len(record.Receipts) != 0 {
				t.Fatalf("group record = %+v", record)
			}
		}
	}
	if !foundDirect || !foundGroup {
		t.Fatalf("missing expected messages: direct=%t group=%t", foundDirect, foundGroup)
	}
	t.Run("one audit event per send", func(t *testing.T) {
		for _, messageID := range []string{direct.ID, groupSend.ID} {
			var total, attributed int
			if err := h.ApplicationPool().QueryRow(t.Context(), `SELECT count(*), count(*) FILTER (WHERE actor_user_id=$2)
				FROM audit_events WHERE event_type='device-message.sent' AND subject_id=$1`, uuid.MustParse(messageID), ownerID).Scan(&total, &attributed); err != nil {
				t.Fatal(err)
			}
			if total != 1 || attributed != 1 {
				t.Errorf("message %s has %d send audit events (%d attributed to the Owner), want one attributed event", messageID, total, attributed)
			}
		}
	})
	t.Run("only immutable target facts accompany the send", func(t *testing.T) {
		var exact, total int
		if err := h.ApplicationPool().QueryRow(t.Context(), `SELECT count(*) FILTER (WHERE actor_device_id IS NULL AND (
			(subject_id=$1 AND occurred_at=$2 AND data=jsonb_build_object('schemaVersion',1,'targetKind','device','targetId',$3::uuid)) OR
			(subject_id=$4 AND occurred_at=$5 AND data=jsonb_build_object('schemaVersion',1,'targetKind','group','targetId',$6::uuid))
		)), count(*) FROM audit_events WHERE event_type='device-message.sent'`,
			uuid.MustParse(direct.ID), direct.SentAt, macID, uuid.MustParse(groupSend.ID), groupSend.SentAt, groupID).Scan(&exact, &total); err != nil {
			t.Fatal(err)
		}
		if exact != 2 || total != 2 {
			t.Errorf("got %d exact send events out of %d, want only the device and group sends", exact, total)
		}
	})
	t.Run("audit refusal rolls back the send", func(t *testing.T) {
		ctx := t.Context()
		if _, err := h.MigrationPool().Exec(ctx, `ALTER TABLE audit_events ADD CONSTRAINT refuse_notice_send_audit
			CHECK (event_type <> 'device-message.sent') NOT VALID`); err != nil {
			t.Fatal(err)
		}
		_, err := service.Send(ctx, ownerSession, Target{Kind: "device", ID: macID.String()}, SendInput{
			Title: "Another notice", Body: "Synthetic message for rollback proof.",
		}, "audit-refusal-send-key")
		var pgErr *pgconn.PgError
		if !errors.Is(err, ErrUnavailable) || !errors.As(err, &pgErr) || pgErr.ConstraintName != "refuse_notice_send_audit" {
			t.Errorf("send with refused audit = %v, want unavailable due to the fixture constraint", err)
		}
		var messages, recipients int
		if err := h.MigrationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM device_messages),
			(SELECT count(*) FROM device_message_recipients)`).Scan(&messages, &recipients); err != nil {
			t.Fatal(err)
		}
		if messages != 2 || recipients != 2 {
			t.Errorf("after audit refusal: %d messages and %d recipients, want only the two earlier sends and recipients", messages, recipients)
		}
	})
	t.Run("missing audit result is not a concurrent replay", func(t *testing.T) {
		ctx := t.Context()
		if _, err := h.MigrationPool().Exec(ctx, `CREATE FUNCTION skip_send_event() RETURNS trigger LANGUAGE plpgsql AS $$
			BEGIN RETURN NULL; END; $$;
			CREATE TRIGGER skip_send_event BEFORE INSERT ON audit_events FOR EACH ROW
			WHEN (NEW.event_type='device-message.sent') EXECUTE FUNCTION skip_send_event()`); err != nil {
			t.Fatal(err)
		}
		_, err := service.Send(ctx, ownerSession, Target{Kind: "group", ID: groupID.String()}, SendInput{
			Title: "Group notice", Body: "Synthetic group message.",
		}, "audit-missing-send-key")
		if !errors.Is(err, ErrUnavailable) || !errors.Is(err, pgx.ErrNoRows) {
			t.Errorf("send without audit result = %v, want unavailable due to missing row", err)
		}
		var messages, recipients int
		if err := h.MigrationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM device_messages),
			(SELECT count(*) FROM device_message_recipients)`).Scan(&messages, &recipients); err != nil {
			t.Fatal(err)
		}
		if messages != 2 || recipients != 2 {
			t.Errorf("after skipped audit: %d messages and %d recipients, want two of each", messages, recipients)
		}
	})
	if _, err := service.ListForDevice(ctx, ownerSession, uuid.NewString()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("list unknown device = %v, want ErrNotFound", err)
	}
	if _, err := service.ListForDevice(ctx, auth.Session{UserID: ownerSession.UserID, ReadGrant: &auth.ReadGrant{}}, macID.String()); !errors.Is(err, ErrForbidden) {
		t.Fatalf("list with ReadGrant = %v, want ErrForbidden", err)
	}
}

func TestAgentNoticeSendLinksBothFactsToTheAdmittedUse(t *testing.T) {
	h := startNoticeFixture(t)
	service, err := NewService(h.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := h.MigrationPool().Exec(t.Context(), sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	issuer, token, use := uuid.New(), uuid.New(), uuid.New()
	exec(`WITH person AS (INSERT INTO users(id,state) VALUES ($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, issuer)
	testdb.EnsureIdentity(t.Context(), t, h.ApplicationPool(), issuer)
	macID, _ := seedNoticeDevice(exec, issuer, "Notice device", "macos", "/opt/homebrew")
	exec(`INSERT INTO api_tokens(id,name,token_digest,created_by_user_id,created_at,expires_at)
		VALUES($1,'notice agent',sha256('notice fixture'),$2,clock_timestamp(),clock_timestamp()+interval '1 hour')`, token, issuer)
	exec(`INSERT INTO api_token_scopes(token_id,scope) VALUES($1,'agent:operations')`, token)
	exec(`INSERT INTO api_token_audit_events(id,operation,actor_kind,actor_user_id,actor_token_id,subject_token_id,scopes,request_operation,occurred_at)
		VALUES($1,'use','api-token',$2,$3,$3,ARRAY['agent:operations'],'POST /api/v1/device-messages/{targetKind}/{targetId}',clock_timestamp())`, use, issuer, token)
	actor := auth.Session{UserID: issuer.String(), AgentGrant: &auth.AgentGrant{TokenID: token, UseID: use, Capability: authz.OperationsCreate}}
	ctx := auth.WithAdmittedAgent(t.Context(), actor)
	sent, err := service.Send(ctx, actor, Target{Kind: "device", ID: macID.String()}, SendInput{Title: "Update", Body: "Restart soon."}, "agent-send-key")
	if err != nil {
		t.Fatal(err)
	}
	var linked int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM audit_events a
		JOIN api_agent_domain_events d ON d.event_id=a.id
		JOIN api_agent_resource_effects r ON r.use_event_id=d.use_event_id AND r.resource_id=a.subject_id
		WHERE a.event_type='device-message.sent' AND a.actor_user_id=$1 AND a.subject_id=$2 AND d.use_event_id=$3`,
		issuer, uuid.MustParse(sent.ID), use).Scan(&linked); err != nil || linked != 1 {
		t.Fatalf("linked send events = %d, %v, want one event for the issuing user and admitted use", linked, err)
	}
}

func TestNoticesKeepOSUpdatePendingUntilCurrentGenerationReportsTarget(t *testing.T) {
	h := startNoticeFixture(t)
	ctx := t.Context()
	service, err := NewService(h.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := h.MigrationPool().Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	owner := uuid.New()
	exec(`WITH person AS (INSERT INTO users(id,state) VALUES ($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, owner)
	deviceID, token := seedNoticeDevice(exec, owner, "Update notice device", "macos", "/opt/homebrew")
	channel := uuid.NewString()
	enrolment, oldGeneration, newGeneration := uuid.New(), uuid.New(), uuid.New()
	const targetVersion, deadline = "27.1", "2026-12-01T18:00:00"
	exec(`INSERT INTO mdm_devices (device_channel_id,platform,model_family,operating_system,os_version,authentication_generation)
		VALUES ($1,'macos','Mac','macOS',$2,$3)`, channel, targetVersion, oldGeneration)
	exec(`INSERT INTO mdm_enrolments (id,normalised_id,device_channel_id,enrolment_type,supervised,enabled,topic,push_magic,token_hex,token_update_tally)
		VALUES ($1,$2,$2,'device',true,true,'com.example.test','magic','aa',1)`, enrolment, channel)
	evidence := sha256.Sum256([]byte(channel))
	exec(`INSERT INTO mdm_agent_device_correlations (id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at)
		VALUES (gen_random_uuid(),$1,$2,'verified','verified','{}'::jsonb,$3,clock_timestamp())`, channel, deviceID, evidence[:])

	declaration, revision := uuid.New(), uuid.New()
	exec(`INSERT INTO mdm_declarations (id,declaration_class,declaration_type,identifier)
		VALUES ($1,'configuration','com.apple.configuration.softwareupdate.enforcement.specific','test.example.update-notice')`, declaration)
	exec(`INSERT INTO mdm_declaration_revisions (id,declaration_id,payload)
		VALUES ($1,$2,jsonb_build_object('TargetOSVersion',$3::text,'TargetLocalDateTime',$4::text))`, revision, declaration, targetVersion, deadline)
	exec(`UPDATE mdm_declarations SET current_revision_id=$2 WHERE id=$1`, declaration, revision)
	exec(`INSERT INTO mdm_declaration_assignments (id,declaration_id,enrolment_id)
		VALUES (gen_random_uuid(),$1,$2)`, declaration, enrolment)

	recordOS := func(generation uuid.UUID, version string) {
		t.Helper()
		report := uuid.New()
		exec(`INSERT INTO mdm_declaration_status_reports (id,enrolment_id,report,report_digest,authentication_generation)
			SELECT $1,$2,body,sha256(convert_to(body::text,'UTF8')),$3 FROM (
				SELECT jsonb_build_object('StatusItems',jsonb_build_object('device.operating-system.version',$4::text)) AS body
			) fixture`, report, enrolment, generation, version)
		exec(`INSERT INTO mdm_declaration_status_facts (enrolment_id,status_item,path,value,observed_at,report_id)
			VALUES ($1,'device.operating-system.version','device.operating-system.version',to_jsonb($2::text),clock_timestamp(),$3)
			ON CONFLICT (enrolment_id,path) DO UPDATE SET value=EXCLUDED.value,observed_at=EXCLUDED.observed_at,report_id=EXCLUDED.report_id`, enrolment, version, report)
	}
	assertUpdates := func(phase string, want ...wire.CompanionNoticesOSUpdateV1) {
		t.Helper()
		raw, err := service.Notices(ctx, token, 501)
		if err != nil {
			t.Fatalf("%s: read notices: %v", phase, err)
		}
		packet, err := wire.DecodeQueryResponseV1(raw)
		if err != nil {
			t.Fatalf("%s: decode notices: %v", phase, err)
		}
		got := packet.PendingChanges
		if got.OSUpdateState != wire.CompanionNoticesOSUpdateStateV1Known || !slices.Equal(got.OSUpdates, want) {
			t.Fatalf("%s: OS updates = %s %+v, want %s %+v", phase, got.OSUpdateState, got.OSUpdates, wire.CompanionNoticesOSUpdateStateV1Known, want)
		}
	}

	recordOS(oldGeneration, targetVersion)
	assertUpdates("target reported before reauthentication")
	// Change only the generation. Both the old matching fact and the matching
	// inventory scalar remain, but neither proves what is installed now.
	exec(`UPDATE mdm_devices SET authentication_generation=$2 WHERE device_channel_id=$1`, channel, newGeneration)
	pending := wire.CompanionNoticesOSUpdateV1{TargetOSVersion: targetVersion, DeadlineLocal: deadline}
	assertUpdates("no current-generation report", pending)
	recordOS(newGeneration, "27.0")
	assertUpdates("current generation below target", pending)
	recordOS(newGeneration, targetVersion)
	assertUpdates("target reported by current generation")
}

func TestNoticeOSFactsDoNotSurviveReauthentication(t *testing.T) {
	h := startNoticeFixture(t)
	ctx := t.Context()
	pool := h.MigrationPool()
	channel := uuid.NewString()
	enrolment, generation, report := uuid.New(), uuid.New(), uuid.New()
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO mdm_devices (device_channel_id,platform,model_family,operating_system,os_version,authentication_generation)
		VALUES ($1,'macos','Mac','macOS','27.0',$2)`, channel, generation)
	exec(`INSERT INTO mdm_enrolments (id,normalised_id,device_channel_id,enrolment_type,supervised,enabled,topic,push_magic,token_hex,token_update_tally)
		VALUES ($1,$2,$2,'device',true,true,'com.example.test','magic','aa',1)`, enrolment, channel)
	reportDigest := sha256.Sum256([]byte(`{}`))
	exec(`INSERT INTO mdm_declaration_status_reports (id,enrolment_id,report,report_digest,authentication_generation)
		VALUES ($1,$2,'{}'::jsonb,$3,$4)`, report, enrolment, reportDigest[:], generation)
	exec(`INSERT INTO mdm_declaration_status_facts (enrolment_id,status_item,path,value,observed_at,report_id)
		VALUES ($1,'device.operating-system.version','device.operating-system.version','"27.1"'::jsonb,clock_timestamp(),$2)`, enrolment, report)

	read := func(want string) {
		t.Helper()
		err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
			version, build, err := reportedOS(ctx, tx, enrolment)
			if err == nil && (version != want || build != "") {
				t.Errorf("reported OS = %q (%q), want %q with no build", version, build, want)
			}
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	read("27.1")
	exec(`UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id=$1`, channel)
	read("")
}
