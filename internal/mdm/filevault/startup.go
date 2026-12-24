package filevault

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5/pgxpool"
)

// CheckLegacyRawSecrets refuses to start ingestion if command/result storage
// still contains a pre-redaction CMS. The one P7 sealed command marker is safe.
func CheckLegacyRawSecrets(ctx context.Context, pool *pgxpool.Pool, required bool) error {
	if pool == nil {
		return errors.New("FileVault legacy-result check has no database")
	}
	var installed bool
	if err := pool.QueryRow(ctx, `SELECT to_regclass('mdm_filevault_prk_escrow') IS NOT NULL`).Scan(&installed); err != nil {
		return err
	}
	if !installed {
		if required {
			return errors.New("FileVault escrow schema is unavailable")
		}
		return nil
	} // Partial-schema protocol tests have no FileVault tables.
	// Partial indexes evaluate the same predicate on every insert or payload
	// update. Empty indexes make a clean startup cheap while later contamination
	// remains visible without a persisted clean-scan flag.
	const query = `SELECT
    EXISTS (SELECT 1 FROM mdm_command_results
        WHERE brewmdm_filevault_legacy_marker(raw_payload, ''::text)) OR
    EXISTS (SELECT 1 FROM mdm_command_result_history
        WHERE brewmdm_filevault_legacy_marker(raw_payload, ''::text)) OR
    EXISTS (SELECT 1 FROM mdm_commands
        WHERE brewmdm_filevault_legacy_marker(raw_payload, request_type::text))`
	var found bool
	if err := pool.QueryRow(ctx, query).Scan(&found); err != nil {
		return err
	}
	if found {
		return errors.New("FileVault secret markers remain in legacy command storage")
	}
	return nil
}
