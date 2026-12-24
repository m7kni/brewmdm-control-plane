package schema

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

var ErrSchemaMismatch = errors.New("schema digest or migration ledger mismatch: deploy a compatible forward migration")

// ErrSchemaAdvanced means a peer committed a verified later prefix while we waited.
var ErrSchemaAdvanced = errors.New("schema advanced during migration preflight: retry with a fresh plan")

// Apply creates the authoritative schema in an empty public schema, or walks
// the attached immutable migration chain from a known schema prefix.
func Apply(ctx context.Context, pool *pgxpool.Pool, source Source) error {
	return ApplyWithBounds(ctx, pool, source, Bounds{Lock: 5 * time.Second, Statement: 60 * time.Second, Apply: 120 * time.Second})
}

// Bounds are the general interruption budgets for one schema application.
// Lock and Statement must fit PostgreSQL's positive integer millisecond settings.
type Bounds struct {
	Lock, Statement, Apply time.Duration
}

// ApplyWithBounds applies the same chain as Apply with explicit budgets. The
// pending chain is one atomic transaction unless a pending step carries the
// transaction-budget directive; see withMigrationTransaction.
// Invalid budgets refuse before acquiring a connection; zero never disables a timeout.
func ApplyWithBounds(ctx context.Context, pool *pgxpool.Pool, source Source, bounds Bounds) error {
	_, err := ApplyWithReport(ctx, pool, source, bounds)
	return err
}

func applyWithObservation(ctx context.Context, pool *pgxpool.Pool, source Source, bounds Bounds, report *ApplyReport, assetKeys brewcrypto.KeyCustody) error {
	if bounds.Lock < time.Millisecond || bounds.Statement < time.Millisecond || bounds.Apply <= 0 ||
		bounds.Lock > 2147483647*time.Millisecond || bounds.Statement > 2147483647*time.Millisecond {
		return errors.New("schema interruption budgets must be positive and fit PostgreSQL timeout settings")
	}
	if pool == nil {
		return errors.New("schema pool and source are required")
	}
	// One finite deadline covers source validation, pool acquisition, every
	// transaction of the pending chain and its commit. An earlier caller deadline wins.
	ctx, cancel := context.WithTimeout(ctx, bounds.Apply)
	defer cancel()
	validated, err := cloneAndValidateSource(source)
	if err != nil {
		if source.Steps != nil && !errors.Is(err, ErrSchemaMismatch) {
			return fmt.Errorf("%w: invalid migration source: %w", ErrSchemaMismatch, err)
		}
		return err
	}
	source = validated
	return withMigrationTransaction(ctx, pool, source, bounds, report, func(tx pgx.Tx, through int) error {
		var stateExists bool
		if err := tx.QueryRow(ctx, "SELECT to_regclass('public.brewmdm_schema_state') IS NOT NULL").Scan(&stateExists); err != nil {
			return fmt.Errorf("inspect schema state: %w", err)
		}
		if stateExists {
			var digest string
			if err := tx.QueryRow(ctx, "SELECT digest FROM public.brewmdm_schema_state WHERE singleton").Scan(&digest); err != nil {
				return schemaReadError("schema digest", err)
			}
			report.observeBefore(source, digest)
			if source.Steps == nil {
				if digest != source.HexDigest() {
					return ErrSchemaMismatch
				}
				err := verifyIdentity(ctx, tx)
				if err == nil {
					report.pendingAfter = source.HexDigest()
				}
				return err
			}
			err := applyMigrationChain(ctx, tx, source, digest, through, assetKeys)
			if err == nil {
				prefix, _ := migrationPrefix(source.Steps, digest)
				report.pendingAfter = source.Steps[through-1].ToDigest
				report.pendingSteps = through - prefix
			}
			return err
		}

		var nonEmpty bool
		if err := tx.QueryRow(ctx, `
			WITH public_namespace AS (
				SELECT oid FROM pg_catalog.pg_namespace WHERE nspname = 'public'
			), public_objects AS (
				SELECT relnamespace AS namespace_oid FROM pg_catalog.pg_class
				UNION ALL SELECT pronamespace FROM pg_catalog.pg_proc
				UNION ALL SELECT typnamespace FROM pg_catalog.pg_type
				UNION ALL SELECT connamespace FROM pg_catalog.pg_constraint
				UNION ALL SELECT oprnamespace FROM pg_catalog.pg_operator
				UNION ALL SELECT opcnamespace FROM pg_catalog.pg_opclass
				UNION ALL SELECT opfnamespace FROM pg_catalog.pg_opfamily
				UNION ALL SELECT collnamespace FROM pg_catalog.pg_collation
				UNION ALL SELECT connamespace FROM pg_catalog.pg_conversion
				UNION ALL SELECT stxnamespace FROM pg_catalog.pg_statistic_ext
				UNION ALL SELECT cfgnamespace FROM pg_catalog.pg_ts_config
				UNION ALL SELECT dictnamespace FROM pg_catalog.pg_ts_dict
				UNION ALL SELECT prsnamespace FROM pg_catalog.pg_ts_parser
				UNION ALL SELECT tmplnamespace FROM pg_catalog.pg_ts_template
			)
			SELECT EXISTS (
				SELECT 1 FROM public_objects
				WHERE namespace_oid = (SELECT oid FROM public_namespace)
			)`).Scan(&nonEmpty); err != nil {
			return fmt.Errorf("inspect empty schema: %w", err)
		}
		if nonEmpty {
			return ErrSchemaMismatch
		}
		report.observeBefore(source, "")
		if _, err := tx.Exec(ctx, string(source.SQL)); err != nil {
			return fmt.Errorf("apply authoritative schema: %w", err)
		}
		if _, err := tx.Exec(ctx, "INSERT INTO public.brewmdm_schema_state (singleton, digest) VALUES (true, $1)", source.HexDigest()); err != nil {
			return fmt.Errorf("record schema digest: %w", err)
		}
		if source.Steps != nil {
			if err := recordFreshLedger(ctx, tx, source.Steps); err != nil {
				return err
			}
			if err := verifyLedgerPrefix(ctx, tx, source.Steps); err != nil {
				return err
			}
		}
		err := verifyIdentity(ctx, tx)
		if err == nil {
			report.pendingAfter = source.HexDigest()
		}
		return err
	})
}

// migrationBudget is an opt-in header in the SQL body, immediately after the
// three immutable chain headers. Its bytes remain covered by the step digest.
func migrationBudget(step Step) (bool, error) {
	const budgetKeyword = "brewmdm-transaction-budget"
	const directive = "-- " + budgetKeyword + ": bounded"
	marked := false
	for index, line := range strings.Split(string(step.SQL), "\n") {
		if !strings.Contains(strings.ToLower(line), budgetKeyword) {
			continue
		}
		// Step.SQL starts after the three canonical immutable metadata lines.
		// Reject every token occurrence except the exact first-body-line marker,
		// even inside SQL strings or comments. Never silently select no budget.
		if index != 0 || line != directive || marked {
			return false, fmt.Errorf("migration %s line %d: invalid transaction budget directive; want single %q immediately after metadata headers", step.ID, index+4, directive)
		}
		marked = true
	}
	return marked, nil
}

// Unmarked chains use the configured general pool/transaction budgets. A source with a
// budget directive uses a separate pgx connection, never a pooled connection.
//
// A budget directive bounds only its own step. When a marked step is pending, the
// pending chain is split at each marked step: every maximal run of unmarked steps
// commits as one transaction under the general budgets, and each marked step
// commits alone in its own transaction under the bounded budgets. The marked
// step's locks are therefore released at its own commit, so the bounded
// transaction still covers every moment those locks are held. Each transaction
// records its ledger rows and digest with its DDL, so an interrupted chain stops
// at a committed ledger digest the next start walks forward from; no step is ever
// partly applied. Without a pending marked step the whole pending chain remains
// one transaction.
//
// Each transaction's budgets are installed and verified before its BEGIN, and its
// expected digest is rechecked under the transaction advisory lock: a racing
// schema change fails closed rather than applying a different chain under the
// wrong budget.
func withMigrationTransaction(ctx context.Context, pool *pgxpool.Pool, source Source, bounds Bounds, report *ApplyReport, apply func(tx pgx.Tx, through int) error) error {
	marked := false
	for _, step := range source.Steps {
		budget, err := migrationBudget(step)
		if err != nil {
			return err
		}
		marked = marked || budget
	}
	if !marked {
		err := store.WithTx(ctx, pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, "SELECT set_config('lock_timeout', $1, true), set_config('statement_timeout', $2, true)", fmt.Sprintf("%dms", bounds.Lock.Milliseconds()), fmt.Sprintf("%dms", bounds.Statement.Milliseconds())); err != nil {
				return fmt.Errorf("set schema interruption budgets: %w", err)
			}
			if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1, $2)", int32(0x4252), int32(0x574d)); err != nil {
				return fmt.Errorf("lock schema application: %w", err)
			}
			return apply(tx, len(source.Steps))
		})
		if err == nil {
			report.committed()
		}
		return err
	}
	config := pool.Config().ConnConfig.Copy()
	conn, err := pgx.ConnectConfig(ctx, config)
	if err != nil {
		return fmt.Errorf("connect dedicated migration session: %w", err)
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = conn.Close(cleanup)
	}()
	digest, err := migrationSessionDigest(ctx, conn)
	if err != nil {
		return err
	}
	segments := []migrationSegment{{through: len(source.Steps)}}
	if digest != "" {
		prefix, err := migrationPrefix(source.Steps, digest)
		if err != nil {
			return err
		}
		segments, err = migrationSegments(source.Steps, prefix)
		if err != nil {
			return err
		}
	}
	for _, segment := range segments {
		target := source.Steps[segment.through-1].ToDigest
		if err := applyDedicatedMigration(ctx, conn, bounds, segment, digest, source.Steps, apply); err != nil {
			return err
		}
		report.committed()
		digest = target
	}
	return nil
}

// migrationSegment is one dedicated-session transaction: it applies pending
// steps up to, but not including, index through.
type migrationSegment struct {
	through  int
	budgeted bool
}

// migrationSegments splits the pending steps after prefix so each marked step is
// its own budgeted segment and each run of unmarked steps is one general segment.
// Without a pending marked step it returns the single whole-chain segment.
func migrationSegments(steps []Step, prefix int) ([]migrationSegment, error) {
	var segments []migrationSegment
	pendingMarked := false
	for index := prefix; index < len(steps); index++ {
		budget, err := migrationBudget(steps[index])
		if err != nil {
			return nil, err
		}
		switch {
		case budget:
			pendingMarked = true
			segments = append(segments, migrationSegment{through: index + 1, budgeted: true})
		case len(segments) > 0 && !segments[len(segments)-1].budgeted:
			segments[len(segments)-1].through = index + 1
		default:
			segments = append(segments, migrationSegment{through: index + 1})
		}
	}
	if !pendingMarked {
		return []migrationSegment{{through: len(steps)}}, nil
	}
	return segments, nil
}

// applyDedicatedMigration runs one segment in its own transaction on the
// dedicated session. A budgeted segment gets the bounded lock, statement and
// transaction timeouts; any other segment gets the general budgets and no
// transaction timeout.
func applyDedicatedMigration(ctx context.Context, conn *pgx.Conn, bounds Bounds, segment migrationSegment, digest string, steps []Step, apply func(tx pgx.Tx, through int) error) error {
	lock, statement := bounds.Lock, bounds.Statement
	transaction := time.Duration(0)
	if segment.budgeted {
		lock = min(lock, 250*time.Millisecond)
		statement = min(statement, time.Second)
		transaction = 2 * time.Second
	}
	// Install and verify before BEGIN; the common callback must not replace these.
	for _, setting := range []struct {
		name  string
		value time.Duration
	}{
		{"lock_timeout", lock}, {"statement_timeout", statement}, {"transaction_timeout", transaction},
	} {
		if _, err := conn.Exec(ctx, "SELECT set_config($1, $2, false)", setting.name, fmt.Sprintf("%dms", setting.value.Milliseconds())); err != nil {
			return fmt.Errorf("configure migration %s: %w", setting.name, err)
		}
		var actual string
		if err := conn.QueryRow(ctx, "SHOW "+setting.name).Scan(&actual); err != nil {
			return fmt.Errorf("verify migration %s: %w", setting.name, err)
		}
		var matches bool
		if err := conn.QueryRow(ctx, "SELECT $1::interval = $2::interval", actual, fmt.Sprintf("%d milliseconds", setting.value.Milliseconds())).Scan(&matches); err != nil {
			return fmt.Errorf("verify migration %s value: %w", setting.name, err)
		}
		if !matches {
			return fmt.Errorf("migration %s = %q, want %s", setting.name, actual, setting.value)
		}
	}
	tx, err := conn.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return fmt.Errorf("begin dedicated migration: %w", err)
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = tx.Rollback(cleanup)
	}()
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1, $2)", int32(0x4252), int32(0x574d)); err != nil {
		return fmt.Errorf("lock dedicated migration: %w", err)
	}
	actual, err := migrationSessionDigest(ctx, tx)
	if err != nil {
		return err
	}
	// A peer can finish this exact segment while we queue. The normal
	// apply path verifies the ledger at that digest without replaying DDL.
	// Any other change would invalidate our choice of transaction budgets.
	if actual != digest && actual != steps[segment.through-1].ToDigest {
		// The initial digest is either absent or already checked when planning.
		before, _ := migrationPrefix(steps, digest)
		after, err := migrationPrefix(steps, actual)
		if err != nil || after <= before {
			return ErrSchemaMismatch
		}
		if err := verifyLedgerPrefix(ctx, tx, steps[:after]); err != nil {
			return err
		}
		return ErrSchemaAdvanced
	}
	if err := apply(tx, segment.through); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit dedicated migration: %w", err)
	}
	return nil
}

func migrationSessionDigest(ctx context.Context, query interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}) (string, error) {
	var exists bool
	if err := query.QueryRow(ctx, "SELECT to_regclass('public.brewmdm_schema_state') IS NOT NULL").Scan(&exists); err != nil {
		return "", fmt.Errorf("inspect migration budget state: %w", err)
	}
	if !exists {
		return "", nil
	}
	var digest string
	if err := query.QueryRow(ctx, "SELECT digest FROM public.brewmdm_schema_state WHERE singleton").Scan(&digest); err != nil {
		return "", schemaReadError("schema digest", err)
	}
	return digest, nil
}

// applyMigrationChain applies the pending steps before index through, records
// each in the ledger and digest, and verifies the ledger covers exactly
// source.Steps[:through].
func applyMigrationChain(ctx context.Context, tx pgx.Tx, source Source, digest string, through int, assetKeys brewcrypto.KeyCustody) error {
	prefix, err := migrationPrefix(source.Steps, digest)
	if err != nil {
		return err
	}
	if through < prefix || through > len(source.Steps) {
		return ErrSchemaMismatch
	}
	ledgerExists, err := relationExists(ctx, tx, "brewmdm_schema_migrations")
	if err != nil {
		return fmt.Errorf("inspect migration ledger: %w", err)
	}
	if !ledgerExists && prefix != 0 {
		return ErrSchemaMismatch
	}
	if ledgerExists {
		if err := verifyLedgerPrefix(ctx, tx, source.Steps[:prefix]); err != nil {
			return err
		}
	}
	if prefix == len(source.Steps) {
		return verifyIdentity(ctx, tx)
	}

	for _, step := range source.Steps[prefix:through] {
		if err := executeMigrationBatch(ctx, tx, step); err != nil {
			return err
		}
		if strings.HasPrefix(string(step.SQL), hostedCredentialAssetMigration) {
			if err := sealHostedCredentialAssets(ctx, tx, assetKeys); err != nil {
				return fmt.Errorf("seal hosted credential assets in migration %s: %w", step.ID, err)
			}
		}
		if _, err := tx.Exec(ctx, `
INSERT INTO public.brewmdm_schema_migrations
    (id, from_digest, to_digest, content_digest)
VALUES ($1, $2, $3, $4)`, step.ID, step.FromDigest, step.ToDigest, hex.EncodeToString(step.Digest[:])); err != nil {
			return fmt.Errorf("record migration %s: %w", step.ID, err)
		}
		tag, err := tx.Exec(ctx, "UPDATE public.brewmdm_schema_state SET digest = $1, applied_at = clock_timestamp() WHERE singleton", step.ToDigest)
		if err != nil {
			return fmt.Errorf("update schema digest after migration %s: %w", step.ID, err)
		}
		if tag.RowsAffected() != 1 {
			return ErrSchemaMismatch
		}
	}
	if err := verifyLedgerPrefix(ctx, tx, source.Steps[:through]); err != nil {
		return err
	}
	return verifyIdentity(ctx, tx)
}

func recordFreshLedger(ctx context.Context, tx pgx.Tx, steps []Step) error {
	for _, step := range steps {
		if _, err := tx.Exec(ctx, `
INSERT INTO public.brewmdm_schema_migrations
    (id, from_digest, to_digest, content_digest)
VALUES ($1, $2, $3, $4)`, step.ID, step.FromDigest, step.ToDigest, hex.EncodeToString(step.Digest[:])); err != nil {
			return fmt.Errorf("record fresh migration %s: %w", step.ID, err)
		}
	}
	return nil
}

func migrationPrefix(steps []Step, digest string) (int, error) {
	if len(steps) == 0 {
		return 0, ErrSchemaMismatch
	}
	if digest == steps[0].FromDigest {
		return 0, nil
	}
	for index, step := range steps {
		if digest == step.ToDigest {
			return index + 1, nil
		}
	}
	return 0, ErrSchemaMismatch
}

func relationExists(ctx context.Context, tx pgx.Tx, relation string) (bool, error) {
	var exists bool
	if err := tx.QueryRow(ctx, "SELECT to_regclass($1) IS NOT NULL", "public."+relation).Scan(&exists); err != nil {
		return false, err
	}
	return exists, nil
}

// A missing row, relation or column is a broken schema. Keep operational
// failures (including lock timeouts during row iteration) distinguishable.
func schemaReadError(what string, err error) error {
	var pg *pgconn.PgError
	if errors.Is(err, pgx.ErrNoRows) || (errors.As(err, &pg) && (pg.Code == "42P01" || pg.Code == "42703")) {
		return ErrSchemaMismatch
	}
	return fmt.Errorf("read %s: %w", what, err)
}

func verifyLedgerPrefix(ctx context.Context, tx pgx.Tx, expected []Step) error {
	rows, err := tx.Query(ctx, `
SELECT id, from_digest, to_digest, content_digest
FROM public.brewmdm_schema_migrations
ORDER BY id`)
	if err != nil {
		return schemaReadError("migration ledger", err)
	}
	defer rows.Close()
	index := 0
	for rows.Next() {
		var id, fromDigest, toDigest, contentDigest string
		if err := rows.Scan(&id, &fromDigest, &toDigest, &contentDigest); err != nil {
			return ErrSchemaMismatch
		}
		if index >= len(expected) {
			return ErrSchemaMismatch
		}
		step := expected[index]
		if id != step.ID || fromDigest != step.FromDigest || toDigest != step.ToDigest || contentDigest != hex.EncodeToString(step.Digest[:]) {
			return ErrSchemaMismatch
		}
		index++
	}
	if err := rows.Err(); err != nil {
		return schemaReadError("migration ledger", err)
	}
	if index != len(expected) {
		return ErrSchemaMismatch
	}
	return nil
}

func executeMigrationBatch(ctx context.Context, tx pgx.Tx, step Step) error {
	var quoted string
	if err := tx.QueryRow(ctx, "SELECT quote_literal($1::text)", string(step.SQL)).Scan(&quoted); err != nil {
		return fmt.Errorf("quote migration %s: %w", step.ID, err)
	}
	delimiter := migrationDelimiter(quoted)
	statement := "DO " + delimiter + "\nBEGIN\n    EXECUTE " + quoted + ";\nEND\n" + delimiter + ";"
	if _, err := tx.Exec(ctx, statement); err != nil {
		return fmt.Errorf("apply migration %s: %w", step.ID, err)
	}
	return nil
}

func migrationDelimiter(quoted string) string {
	for index := 0; ; index++ {
		candidate := "$brewmdm$"
		if index > 0 {
			candidate = fmt.Sprintf("$brewmdm%d$", index)
		}
		if !strings.Contains(quoted, candidate) {
			return candidate
		}
	}
}

func verifyIdentity(ctx context.Context, tx pgx.Tx) error {
	var count int
	if err := tx.QueryRow(ctx, "SELECT count(*) FROM public.brewmdm_instance_identity WHERE singleton AND instance_id IS NOT NULL").Scan(&count); err != nil {
		return fmt.Errorf("read instance identity: %w", err)
	}
	if count != 1 {
		return errors.New("instance identity invariant failed")
	}
	return nil
}
