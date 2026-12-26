package declarative

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

type operatorAppenderFunc func(context.Context, audit.Transaction, audit.Entry) error

func (appendEntry operatorAppenderFunc) Append(ctx context.Context, tx audit.Transaction, entry audit.Entry) error {
	return appendEntry(ctx, tx, entry)
}

// Compare full persisted rows, including selected revisions, manifest generations,
// timestamps, outbox and push dispatch. Counts alone miss partially applied edits.
func operatorEffects(t *testing.T, fixture operatorFixture) map[string]string {
	t.Helper()
	result := make(map[string]string)
	for _, table := range []string{
		"mdm_declarations", "mdm_declaration_revisions", "mdm_declaration_assignments",
		"mdm_enrolment_declarative_state", "mdm_enrolment_declaration_manifests",
		"mdm_commands", "mdm_enrolment_queue", "mdm_push_dispatch",
		"mdm_automatic_declarative_sync_coverage", "mdm_automatic_declarative_syncs",
		"audit_events", "outbox_events", "mdm_declaration_operator_receipts",
	} {
		var rows string
		query := `SELECT COALESCE(jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)::text), '[]'::jsonb)::text FROM ` + pgx.Identifier{table}.Sanitize() + ` AS r`
		if err := fixture.harness.AdminPool().QueryRow(context.Background(), query).Scan(&rows); err != nil {
			t.Fatal(err)
		}
		result[table] = rows
	}
	return result
}

func requireOperatorEffectsUnchanged(t *testing.T, fixture operatorFixture, before map[string]string) {
	t.Helper()
	after := operatorEffects(t, fixture)
	for table, rows := range before {
		if after[table] != rows {
			t.Errorf("%s changed across refused/rolled-back mutation: before=%s after=%s", table, rows, after[table])
		}
	}
}

func seedOperatorDeclaration(t *testing.T, fixture operatorFixture) uuid.UUID {
	t.Helper()
	id, err := NewPostgresEngine(fixture.harness.ApplicationPool(), false).Save(context.Background(), SaveRequest{
		DeclarationClass: "activation", DeclarationType: "com.apple.activation.simple",
		Identifier: "com.example.rescue", Payload: []byte(`{"StandardConfigurations":[]}`), EnrolmentIDs: []uuid.UUID{fixture.enrolmentA},
	})
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func operatorMutations(fixture operatorFixture, declaration uuid.UUID) map[string]func(*OperatorService, string) (OperatorResult, error) {
	ctx := context.Background()
	return map[string]func(*OperatorService, string) (OperatorResult, error){
		"save": func(service *OperatorService, key string) (OperatorResult, error) {
			return service.Save(ctx, fixture.session, OperatorSaveRequest{DeclarationClass: "activation", DeclarationType: "com.apple.activation.simple", Identifier: "com.example.new", Payload: []byte(`{"StandardConfigurations":[]}`), EnrolmentIDs: []string{fixture.enrolmentB.String()}}, key)
		},
		"revise": func(service *OperatorService, key string) (OperatorResult, error) {
			return service.Save(ctx, fixture.session, OperatorSaveRequest{DeclarationID: declaration.String(), DeclarationClass: "activation", DeclarationType: "com.apple.activation.simple", Identifier: "com.example.rescue", Payload: []byte(`{"StandardConfigurations":["changed"]}`), EnrolmentIDs: []string{fixture.enrolmentB.String()}}, key)
		},
		"assign": func(service *OperatorService, key string) (OperatorResult, error) {
			return service.Assign(ctx, fixture.session, declaration.String(), fixture.enrolmentB.String(), key)
		},
		"unassign": func(service *OperatorService, key string) (OperatorResult, error) {
			return service.Unassign(ctx, fixture.session, declaration.String(), fixture.enrolmentA.String(), key)
		},
		"enable": func(service *OperatorService, key string) (OperatorResult, error) {
			return service.Enable(ctx, fixture.session, fixture.enrolmentB.String(), key)
		},
	}
}

// Constructed from Apple's pinned app.settings schema, not device-recorded.
func TestOperatorAppSettingsNestedValidation(t *testing.T) {
	t.Parallel()
	fixture := newOperatorFixture(t, true)
	ctx := context.Background()
	if _, err := fixture.harness.AdminPool().Exec(ctx, `UPDATE mdm_devices SET os_version='27.0'`); err != nil {
		t.Fatal(err)
	}
	service := newOperatorFixtureService(fixture)
	before := operatorEffects(t, fixture)
	request := OperatorSaveRequest{DeclarationClass: "configuration", DeclarationType: "com.apple.configuration.app.settings", Identifier: "com.example.binary-policy", Payload: []byte(`{"Allowed":{"DeniedBinaries":[{"PathPrefix":"/"}]}}`), EnrolmentIDs: []string{fixture.enrolmentA.String()}}
	if _, err := service.Save(ctx, fixture.session, request, "nested-policy-save-key"); !errors.Is(err, ErrOperatorInvalidRequest) {
		t.Errorf("PathPrefix-only Save error = %v, want validation refusal", err)
	}
	requireOperatorEffectsUnchanged(t, fixture, before)

	request.Identifier = "com.example.valid-binary-policy"
	request.Payload = []byte(`{"Allowed":{"DeniedBinaries":[{"SigningID":"com.example.tool","PathPrefix":"/opt/example"}]}}`)
	result, err := service.Save(ctx, fixture.session, request, "nested-policy-valid-save-key")
	if err != nil {
		t.Fatalf("valid flat binary rule Save: %v", err)
	}
	var saved struct {
		DeclarationID string `json:"declarationId"`
	}
	if err := json.Unmarshal(result.Body, &saved); err != nil || saved.DeclarationID == "" {
		t.Fatalf("saved body=%s error=%v", result.Body, err)
	}
	// Reproduce a legacy row accepted before nested validation existed. Assign
	// must revalidate persisted material, not trust its historical Save.
	var validRevision uuid.UUID
	if err := fixture.harness.AdminPool().QueryRow(ctx, `SELECT current_revision_id FROM mdm_declarations WHERE id=$1`, saved.DeclarationID).Scan(&validRevision); err != nil {
		t.Fatal(err)
	}
	legacyRevision := uuid.New()
	queries := mdmdb.New(fixture.harness.AdminPool())
	if _, err := queries.CreateMDMDeclarationRevision(ctx, mdmdb.CreateMDMDeclarationRevisionParams{ID: pgconv.ZeroToNullUUID(legacyRevision), DeclarationID: pgconv.ZeroToNullUUID(uuid.MustParse(saved.DeclarationID)), Payload: []byte(`{"Allowed":{"DeniedBinaries":[{"PathPrefix":"/"}]}}`)}); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.harness.AdminPool().Exec(ctx, `UPDATE mdm_declarations SET current_revision_id=$1 WHERE id=$2`, legacyRevision, saved.DeclarationID); err != nil {
		t.Fatal(err)
	}
	before = operatorEffects(t, fixture)
	if _, err := service.Assign(ctx, fixture.session, saved.DeclarationID, fixture.enrolmentB.String(), "nested-policy-assign-key"); !errors.Is(err, ErrOperatorInvalidRequest) {
		t.Errorf("legacy PathPrefix-only Assign error = %v, want validation refusal", err)
	}
	requireOperatorEffectsUnchanged(t, fixture, before)
	if _, err := fixture.harness.AdminPool().Exec(ctx, `UPDATE mdm_declarations SET current_revision_id=$1 WHERE id=$2`, validRevision, saved.DeclarationID); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Assign(ctx, fixture.session, saved.DeclarationID, fixture.enrolmentB.String(), "nested-policy-assign-key"); err != nil {
		t.Fatalf("valid Assign same-key retry: %v", err)
	}
}

func TestOperatorMutationRollbackAndFreshAuthority(t *testing.T) {
	t.Parallel()
	t.Run("audit failure rolls back every effect and permits same-key retry", func(t *testing.T) {
		for _, operation := range []string{"save", "revise", "assign", "unassign", "enable"} {
			t.Run(operation, func(t *testing.T) {
				fixture := newOperatorFixture(t, true)
				declaration := seedOperatorDeclaration(t, fixture)
				mutation := operatorMutations(fixture, declaration)[operation]
				before := operatorEffects(t, fixture)
				appends := 0
				failing := NewOperatorService(fixture.harness.ApplicationPool(), operatorAppenderFunc(func(ctx context.Context, tx audit.Transaction, entry audit.Entry) error {
					if err := audit.NewPostgresAppender().Append(ctx, tx, entry); err != nil {
						return err
					}
					appends++
					return errors.New("injected failure after real audit and outbox insert")
				}), false)
				key := "rollback-retry-key-" + operation
				if _, err := mutation(failing, key); !errors.Is(err, ErrOperatorUnavailable) || appends != 1 {
					t.Fatalf("mutation error=%v successful appends=%d, want unavailable after one real append", err, appends)
				}
				requireOperatorEffectsUnchanged(t, fixture, before)
				if _, err := mutation(newOperatorFixtureService(fixture), key); err != nil {
					t.Fatalf("same-key retry after rollback: %v", err)
				}
				if reflect.DeepEqual(before, operatorEffects(t, fixture)) {
					t.Fatal("successful retry persisted no effects")
				}
				var receipts int
				if err := fixture.harness.ApplicationPool().QueryRow(context.Background(), `SELECT count(*) FROM mdm_declaration_operator_receipts`).Scan(&receipts); err != nil || receipts != 1 {
					t.Fatalf("retry receipts=%d error=%v, want one", receipts, err)
				}
			})
		}
	})
	t.Run("authority changes after preliminary gate also refuse replay", func(t *testing.T) {
		for _, change := range []struct{ name, query string }{
			{"revoked", `UPDATE sessions SET revoked_at=clock_timestamp() WHERE id=$1`},
			{"disabled identity", `UPDATE oidc_identities SET state='disabled',disabled_at=clock_timestamp() WHERE id=(SELECT oidc_identity_id FROM sessions WHERE id=$1)`},
			{"lost capability", `UPDATE access_assignments SET role='auditor' WHERE user_id=(SELECT user_id FROM sessions WHERE id=$1)`},
		} {
			t.Run(change.name, func(t *testing.T) {
				fixture := newOperatorFixture(t, true)
				declaration := seedOperatorDeclaration(t, fixture)
				service := newOperatorFixtureService(fixture)
				ctx := context.Background()
				const replayKey = "authority-replay-key"
				if _, err := service.Enable(ctx, fixture.session, fixture.enrolmentA.String(), replayKey); err != nil {
					t.Fatal(err)
				}
				if err := service.AuthorizeMutation(ctx, fixture.session); err != nil {
					t.Fatalf("preliminary route authority: %v", err)
				}
				if _, err := fixture.harness.AdminPool().Exec(ctx, change.query, fixture.session.ID); err != nil {
					t.Fatal(err)
				}
				before := operatorEffects(t, fixture)
				for operation, mutation := range operatorMutations(fixture, declaration) {
					if _, err := mutation(service, "authority-new-key-"+operation); !errors.Is(err, ErrOperatorForbidden) {
						t.Errorf("%s effect authority=%v, want forbidden", operation, err)
					}
				}
				if _, err := service.Enable(ctx, fixture.session, fixture.enrolmentA.String(), replayKey); !errors.Is(err, ErrOperatorForbidden) {
					t.Errorf("receipt replay authority=%v, want forbidden", err)
				}
				requireOperatorEffectsUnchanged(t, fixture, before)
			})
		}
	})
	// #1550: declaration authoring and assignment are routine and run on a
	// sign-in whose proof is a day old. The one-way DDM enable is routine too,
	// its receipt replay included.
	t.Run("a stale proof keeps routine authoring and the DDM enable", func(t *testing.T) {
		fixture := newOperatorFixture(t, true)
		declaration := seedOperatorDeclaration(t, fixture)
		service := newOperatorFixtureService(fixture)
		ctx := context.Background()
		const replayKey = "authority-replay-key"
		if _, err := service.Enable(ctx, fixture.session, fixture.enrolmentA.String(), replayKey); err != nil {
			t.Fatal(err)
		}
		if _, err := fixture.harness.AdminPool().Exec(ctx, `UPDATE sessions SET fresh_at=clock_timestamp()-interval '1 day' WHERE id=$1`, fixture.session.ID); err != nil {
			t.Fatal(err)
		}
		if err := service.AuthorizeMutation(ctx, fixture.session); err != nil {
			t.Fatalf("routine route authority a day after sign-in: %v", err)
		}
		if _, err := service.Enable(ctx, fixture.session, fixture.enrolmentA.String(), replayKey); err != nil {
			t.Errorf("DDM enable receipt replay a day after sign-in = %v, want the routine replay", err)
		}
		if _, err := service.Enable(ctx, fixture.session, fixture.enrolmentB.String(), "stale-enable-new-key"); err != nil {
			t.Errorf("DDM enable a day after sign-in = %v, want routine success", err)
		}
		mutations := operatorMutations(fixture, declaration)
		if _, err := mutations["save"](service, "stale-routine-save"); err != nil {
			t.Errorf("declaration save a day after sign-in = %v, want allowed", err)
		}
	})
}

func TestOperatorReplayRechecksFreshnessAfterReceiptLock(t *testing.T) {
	t.Parallel()
	fixture := newOperatorFixture(t, false)
	service := newOperatorFixtureService(fixture)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	const key = "receipt-lock-expiry-key"
	if _, err := service.Enable(ctx, fixture.session, fixture.enrolmentA.String(), key); err != nil {
		t.Fatal(err)
	}
	before := operatorEffects(t, fixture)
	tx, err := fixture.harness.AdminPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	digest := operatorIdempotencyDigest(uuid.MustParse(fixture.session.UserID), key)
	if err := mdmdb.New(tx).LockMDMDeclarationOperatorReceipt(ctx, digest[:]); err != nil {
		t.Fatal(err)
	}
	// Real database time crosses the session's idle expiry while the effect
	// transaction waits. No mock clock or replacement authorization policy.
	// The enable is routine (#1550), so only the session's expiry refuses it.
	var expiresAt time.Time
	if err := fixture.harness.AdminPool().QueryRow(ctx, `UPDATE sessions SET idle_expires_at=clock_timestamp()+interval '2 seconds' WHERE id=$1 RETURNING idle_expires_at`, fixture.session.ID).Scan(&expiresAt); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := service.Enable(ctx, fixture.session, fixture.enrolmentA.String(), key)
		done <- err
	}()
	blockerPID := tx.Conn().PgConn().PID()
	waitOperatorCondition(ctx, t, func() bool {
		var waiting bool
		if err := fixture.harness.AdminPool().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE $1::int=ANY(pg_blocking_pids(pid)))`, blockerPID).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		return waiting
	})
	var fresh bool
	if err := fixture.harness.AdminPool().QueryRow(ctx, `SELECT clock_timestamp() < $1`, expiresAt).Scan(&fresh); err != nil || !fresh {
		t.Fatalf("request must reach blocked receipt while fresh: fresh=%t err=%v", fresh, err)
	}
	waitOperatorCondition(ctx, t, func() bool {
		var expired bool
		if err := fixture.harness.AdminPool().QueryRow(ctx, `SELECT clock_timestamp() >= $1`, expiresAt).Scan(&expired); err != nil {
			t.Fatal(err)
		}
		return expired
	})
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if !errors.Is(err, ErrOperatorForbidden) {
			t.Fatalf("receipt replay after the session expired while blocked=%v, want forbidden", err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	requireOperatorEffectsUnchanged(t, fixture, before)
}

func waitOperatorCondition(ctx context.Context, t *testing.T, condition func() bool) {
	t.Helper()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for !condition() {
		select {
		case <-ticker.C:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
}

func TestOperatorUniqueViolationClassification(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		constraint string
		want       error
	}{
		{"mdm_declarations_identifier_key", ErrOperatorConflict},
		{"mdm_declaration_revisions_declaration_id_payload_digest_key", ErrOperatorConflict},
		{"mdm_commands_command_uuid_key", ErrOperatorUnavailable},
		{"mdm_declaration_revisions_pkey", ErrOperatorUnavailable},
		{"", ErrOperatorUnavailable},
	} {
		if err := classifyOperatorMutation(&pgconn.PgError{Code: "23505", ConstraintName: test.constraint}); !errors.Is(err, test.want) {
			t.Errorf("constraint %q classification=%v, want %v", test.constraint, err, test.want)
		}
	}
}

func TestOperatorUnexpectedUniqueViolationRollsBack(t *testing.T) {
	t.Parallel()
	fixture := newOperatorFixture(t, false)
	service := newOperatorFixtureService(fixture)
	ctx := context.Background()
	if _, err := service.Enable(ctx, fixture.session, fixture.enrolmentA.String(), "unique-existing-key"); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.harness.AdminPool().Exec(ctx, `CREATE UNIQUE INDEX operator_test_unexpected_unique ON mdm_commands(request_type)`); err != nil {
		t.Fatal(err)
	}
	before := operatorEffects(t, fixture)
	if _, err := service.Enable(ctx, fixture.session, fixture.enrolmentA.String(), "unique-next-command-key"); !errors.Is(err, ErrOperatorUnavailable) {
		t.Errorf("unexpected database uniqueness error=%v, want unavailable", err)
	}
	requireOperatorEffectsUnchanged(t, fixture, before)
}

func TestOperatorTargetsMustBeActiveAndSchemaCompatible(t *testing.T) {
	t.Parallel()
	fixture := newOperatorFixture(t, true)
	declaration := seedOperatorDeclaration(t, fixture)
	service := newOperatorFixtureService(fixture)
	ctx := context.Background()
	if _, err := fixture.harness.AdminPool().Exec(ctx, `UPDATE mdm_enrolments SET enabled=false, token_update_tally=0, topic=NULL, push_magic=NULL, token_hex=NULL`); err != nil {
		t.Fatal(err)
	}
	before := operatorEffects(t, fixture)
	for operation, mutation := range operatorMutations(fixture, declaration) {
		if _, err := mutation(service, "inactive-target-key-"+operation); !errors.Is(err, ErrOperatorConflict) {
			t.Errorf("%s inactive target error=%v, want conflict", operation, err)
		}
	}
	requireOperatorEffectsUnchanged(t, fixture, before)
	if _, err := fixture.harness.AdminPool().Exec(ctx, `UPDATE mdm_enrolments SET enabled=true, token_update_tally=1, topic='com.example.operator', push_magic='magic', token_hex='aa'`); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.harness.AdminPool().Exec(ctx, `UPDATE mdm_devices SET os_version='1.0'`); err != nil {
		t.Fatal(err)
	}
	// B has no assignments: command-schema validation must still run.
	if _, err := service.Enable(ctx, fixture.session, fixture.enrolmentB.String(), "unsupported-empty-enable-key"); !errors.Is(err, ErrOperatorInvalidRequest) {
		t.Errorf("empty unsupported target enable=%v, want invalid request", err)
	}
	requireOperatorEffectsUnchanged(t, fixture, before)
}
