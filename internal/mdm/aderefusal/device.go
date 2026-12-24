package aderefusal

import (
	"context"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/authenticatemessage"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/machineinfo"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

// Refusal evidence is best effort and never part of the admission transaction.
// Use the database statement time so an older writer cannot win a lock race.
const insertDevice = `INSERT INTO mdm_ade_device_refusals(server_id,serial_number,stage,cause,refused_at) `
const latestOnly = ` ON CONFLICT(server_id,serial_number) DO UPDATE
 SET stage=excluded.stage,cause=excluded.cause,refused_at=excluded.refused_at
 WHERE mdm_ade_device_refusals.refused_at < excluded.refused_at`

// Do not keep a device waiting for the reporting database. Bound both the
// number of outstanding writes and their lifetime. Only scalar query arguments
// cross this boundary, never request bodies, verifier proofs or credentials.
var writers = make(chan struct{}, 16)

func submit(pool *pgxpool.Pool, query string, args ...any) {
	select {
	case writers <- struct{}{}:
	default:
		return
	}
	go func() {
		defer func() { <-writers }()
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_, _ = pool.Exec(ctx, insertDevice+query+latestOnly, args...)
	}()
}

// RecordEnrol requires both the verified claim and a current local assignment.
// The caller has already returned from the issuer and all its transactions.
func RecordEnrol(ctx context.Context, pool *pgxpool.Pool, verifier *machineinfo.Verifier, claims machineinfo.VerifiedClaims, cause obs.Cause) {
	if cause == "" || cause == obs.CauseADEEnrolPlatformSSORequired || strings.HasPrefix(string(cause), "machineinfo-") {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 250*time.Millisecond)
	defer cancel()
	if verifier.Recheck(ctx, claims) != nil {
		return
	}
	submit(pool, `SELECT d.server_id,d.serial_number,'enroll',$2,statement_timestamp()
 FROM mdm_ade_devices d JOIN mdm_instance_credentials c ON c.server_uuid=d.server_id
 WHERE c.credential_kind='ade-token' AND c.secret_reference='postgres:mdm-ade-token'
 AND d.serial_number=$1 AND NOT d.deleted`, claims.Serial(), string(cause))
}

// RecordBridge runs after rollback. Only the challenge selected through the
// issued identity may identify the subject. Never select by a claimed channel.
func RecordBridge(pool *pgxpool.Pool, challenge [32]byte, stage, channel string, raw []byte, failure error) {
	cause, ok := obs.BridgeCauseOf(failure)
	if !ok || challenge == [32]byte{} {
		return
	}
	var identity authenticatemessage.Identity
	var err error
	switch stage {
	case "authenticate":
		identity, err = authenticatemessage.Decode(raw, channel)
	case "activate":
		identity, err = authenticatemessage.DecodeTokenUpdate(raw, channel)
	case "scep":
	default:
		return
	}
	if err != nil {
		return
	}
	submit(pool, `SELECT p.server_id,p.serial_number,$2,$3,statement_timestamp()
 FROM mdm_ade_profile_provenance p WHERE p.challenge_sha256=$1
 AND ($2='scep' OR p.claimed_udid=$4) AND ($5::text IS NULL OR p.serial_number=$5)`, challenge[:], stage, string(cause), channel, identity.SerialNumber)
}
