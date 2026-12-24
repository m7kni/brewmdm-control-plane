package deviceauthority

import (
	"context"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
)

// The owner read is a snapshot. Creation and delivery take the session
// lock and bind the executor to the operation key in their own transaction.
const linuxFormulaSession = `WITH eligible AS (
		SELECT s.id FROM device_sessions s
		JOIN device_authentication_challenges c ON c.id=s.authentication_challenge_id
			AND c.device_id=s.device_id AND c.key_id=s.key_id AND c.reader_capabilities=s.reader_capabilities
		JOIN device_keys k ON k.device_id=s.device_id AND k.id=s.key_id AND k.status='active'
		WHERE s.device_id=$1
			AND s.status='active' AND s.idle_expires_at>clock_timestamp() AND s.absolute_expires_at>clock_timestamp()
			AND s.reader_capabilities=$2::text[] AND c.purpose='device-session' AND c.status='consumed' AND c.consumed_at IS NOT NULL
`

func HasLinuxFormulaExecutor(ctx context.Context, tx pgx.Tx, device uuid.UUID) (bool, error) {
	var ready bool
	err := tx.QueryRow(ctx, linuxFormulaSession+`) SELECT EXISTS (SELECT 1 FROM eligible)`, device, deviceauthv2.LinuxFormulaReaderCapabilitiesV11()).Scan(&ready)
	return ready, err
}

func LockLinuxFormulaExecutor(ctx context.Context, tx pgx.Tx, device, key uuid.UUID, session *uuid.UUID) error {
	var id uuid.UUID
	return tx.QueryRow(ctx, linuxFormulaSession+`
			AND s.key_id=$3 AND ($4::uuid IS NULL OR s.id=$4)
		ORDER BY s.id LIMIT 1 FOR UPDATE OF s
	) SELECT id FROM eligible`, device, deviceauthv2.LinuxFormulaReaderCapabilitiesV11(), key, session).Scan(&id)
}
