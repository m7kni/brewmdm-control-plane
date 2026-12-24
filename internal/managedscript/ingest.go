package managedscript

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"math"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/deviceauthority"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// Ingress accepts the bounded record a device reports for one run. A result is
// evidence: it is matched to the entry a signed policy issued to this device
// and never grants or extends authority.
type Ingress struct {
	pool *pgxpool.Pool
}

func NewIngress(pool *pgxpool.Pool) *Ingress { return &Ingress{pool: pool} }

// Result is what a device's accepted report leaves behind.
type Result struct {
	Status     string // committed or replayed
	RunID      string
	ReceivedAt time.Time
}

type parsedResult struct {
	purpose        string // storage vocabulary: library or attribute
	observation    *protocol.ManagedScriptResultV1
	outcomeKind    string
	instance       uuid.UUID
	device         uuid.UUID
	script         uuid.UUID
	run            uuid.UUID
	effective      int64
	scriptRevision int64
	startedAt      time.Time
	duration       int
	exit           *int
	signal         *int
	reason         *string
	stdout, stderr *protocol.ManagedScriptStreamV1
	digest         [sha256.Size]byte
}

func canonicalID(value string) (uuid.UUID, bool) { return canonicalid.Parse(value) }

// parseResult applies every check that needs no stored state through the
// strict protocol decoder: ingress budget, UTF-8 without BOM, closed exact-case
// members without duplicates, and the manifest's numeric bounds.
func parseResult(raw []byte) (parsedResult, error) {
	var parsed parsedResult
	p := limits.Protocol
	if len(raw) == 0 || len(raw) > p.ResultIngressBytes {
		return parsed, ErrInvalid
	}
	decoded, err := protocol.DecodeManagedScriptResultV1(raw)
	if err != nil || decoded.Purpose != "admin" || decoded.Attribute != nil {
		return parsed, ErrInvalid
	}
	return parseRun(raw, decoded)
}

func parseRun(raw []byte, decoded protocol.ManagedScriptResultV1) (parsedResult, error) {
	var parsed parsedResult
	p := limits.Protocol
	switch decoded.Purpose {
	case protocol.ManagedScriptV1PurposeAdmin:
		parsed.purpose = "library"
	case protocol.ManagedScriptV1PurposeAttribute:
		parsed.purpose = "attribute"
		parsed.observation = &decoded
	default:
		return parsed, ErrInvalid
	}
	var ok [4]bool
	parsed.instance, ok[0] = canonicalID(decoded.InstanceID)
	parsed.device, ok[1] = canonicalID(decoded.DeviceID)
	parsed.script, ok[2] = canonicalID(decoded.ScriptID)
	parsed.run, ok[3] = canonicalID(decoded.RunID)
	if !ok[0] || !ok[1] || !ok[2] || !ok[3] ||
		!atMost(decoded.DurationMilliseconds, p.DurationMillisecondsMaximum) ||
		decoded.StartedAt > uint64(math.MaxInt32)*1000 {
		return parsed, ErrInvalid
	}
	parsed.effective = int64(decoded.EffectiveRevision)             // #nosec G115 -- DecodeManagedScriptResultV1 bounds to safe integer.
	parsed.scriptRevision = int64(decoded.ScriptRevision)           // #nosec G115 -- DecodeManagedScriptResultV1 bounds to positive safe integer.
	parsed.startedAt = time.Unix(int64(decoded.StartedAt), 0).UTC() // #nosec G115 -- bounded above.
	parsed.duration = int(decoded.DurationMilliseconds)             // #nosec G115 -- bounded by the manifest above.
	parsed.outcomeKind = decoded.Outcome.Kind
	switch decoded.Outcome.Kind {
	case protocol.ManagedScriptResultV1OutcomeExited:
		if decoded.Outcome.ExitCode == nil || !atMost(*decoded.Outcome.ExitCode, p.ExitCodeMaximum) {
			return parsed, ErrInvalid
		}
		code := int(*decoded.Outcome.ExitCode) // #nosec G115 -- bounded by the manifest.
		parsed.exit = &code
	case protocol.ManagedScriptResultV1OutcomeSignalled:
		if decoded.Outcome.Signal == nil || !atMost(*decoded.Outcome.Signal, p.SignalMaximum) {
			return parsed, ErrInvalid
		}
		signal := int(*decoded.Outcome.Signal) // #nosec G115 -- bounded by the manifest.
		parsed.signal = &signal
	case protocol.ManagedScriptResultV1OutcomeRefused:
		reason := decoded.Outcome.Reason
		parsed.reason = &reason
	}
	parsed.stdout = decoded.Stdout
	parsed.stderr = decoded.Stderr
	parsed.digest = sha256.Sum256(raw)
	return parsed, nil
}

// atMost reports whether a decoded wire value is within a manifest limit; a
// negative limit admits nothing.
func atMost(value uint64, limit int) bool {
	if limit < 0 {
		return false
	}
	return value <= uint64(limit)
}

// Accept records one run reported over the authenticated device channel.
func (ingress *Ingress) Accept(ctx context.Context, sessionToken endpoint.SessionTokenDigest, raw []byte) (Result, error) {
	if ingress == nil || ingress.pool == nil || ctx == nil || len(sessionToken) == 0 {
		return Result{}, ErrUnavailable
	}
	parsed, err := parseResult(raw)
	if err != nil {
		// The legacy parser admits administrator reports only. Attribute
		// evidence uses the same strict decoder and its own ingress budget.
		decoded, decodeErr := protocol.DecodeManagedScriptResultV1(raw)
		if decodeErr != nil || decoded.Purpose != protocol.ManagedScriptV1PurposeAttribute {
			return Result{}, ErrInvalid
		}
		parsed, err = parseRun(raw, decoded)
		if err != nil {
			return Result{}, err
		}
	}
	var result Result
	err = store.WithTx(ctx, ingress.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		// Match policy publication order: policy state before the endpoint.
		var epoch int64
		if err := tx.QueryRow(ctx, `SELECT active_signing_epoch FROM policy_state WHERE singleton FOR SHARE`).Scan(&epoch); err != nil {
			return ErrUnavailable
		}
		session, err := deviceauthority.ResolveActiveSession(ctx, tx, sessionToken)
		if err != nil {
			if errors.Is(err, deviceauthority.ErrUnauthorized) {
				return ErrUnauthorized
			}
			return ErrUnavailable
		}
		device, deviceErr := canonicalid.Read(session.DeviceID)
		var instance uuid.UUID
		if deviceErr != nil || tx.QueryRow(ctx, `SELECT instance_id FROM brewmdm_instance_identity WHERE singleton`).Scan(&instance) != nil {
			return ErrUnavailable
		}
		// The report names its own instance and device; both must be the ones the
		// authenticated channel belongs to.
		if parsed.device != device || parsed.instance != instance {
			return ErrUnauthorized
		}
		// Both result formats share one run ID namespace under the endpoint
		// lock. A retransmission is a read, even after the head has moved.
		var existing, body []byte
		var purpose string
		err = tx.QueryRow(ctx, `SELECT request_digest, received_at, 'library', NULL::bytea FROM managed_script_runs WHERE device_id=$1 AND run_id=$2
			UNION ALL SELECT result_digest,received_at,purpose,result_body FROM managed_script_attempts WHERE device_id=$1 AND run_id=$2`, device, parsed.run).Scan(&existing, &result.ReceivedAt, &purpose, &body)
		if err == nil {
			if purpose != parsed.purpose || !bytes.Equal(existing, parsed.digest[:]) || (body != nil && !bytes.Equal(body, raw)) {
				return ErrConflict
			}
			result.Status, result.RunID, result.ReceivedAt = "replayed", parsed.run.String(), result.ReceivedAt.UTC()
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return ErrUnavailable
		}
		if parsed.observation != nil {
			result, err = acceptObservation(ctx, tx, session, parsed, raw)
			return err
		}
		// The authenticated issuance, not a claim in the report, selects the
		// evidence store. A missing or revoked permit never falls back.
		var scriptsTier bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT FROM policy_reader_issuances WHERE device_id=$1 AND effective_revision=$2 AND tier IN ('scripts','combined'))`, device, parsed.effective).Scan(&scriptsTier); err != nil {
			return ErrUnavailable
		}
		if scriptsTier {
			result, err = acceptAdministrator(ctx, tx, session, parsed, raw)
			return err
		}
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		// Match the report to the issued entry: effective revision, delivery id and
		// the revision the entry carried, together.
		var wireRevision, libraryRevision int64
		var library uuid.UUID
		var request *uuid.UUID
		var trigger string
		var outputCap int
		err = tx.QueryRow(ctx, `SELECT i.wire_script_revision, i.script_id, i.script_revision, i.request_id, i.trigger, r.output_bytes_per_stream
			FROM managed_script_issuances i JOIN managed_script_revisions r ON r.script_id=i.script_id AND r.revision=i.script_revision
			WHERE i.device_id=$1 AND i.effective_revision=$2 AND i.delivery_id=$3 AND r.execution_context<>'daemon-non-root'`, device, parsed.effective, parsed.script).Scan(&wireRevision, &library, &libraryRevision, &request, &trigger, &outputCap)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrInvalid
		}
		if err != nil {
			return ErrUnavailable
		}
		if wireRevision != parsed.scriptRevision || wireRevision != libraryRevision {
			return ErrInvalid
		}
		for _, stream := range []*protocol.ManagedScriptStreamV1{parsed.stdout, parsed.stderr} {
			if stream != nil && len(stream.MaskedText) > min(outputCap, limits.Protocol.OutputBytesPerStreamMaximum) {
				return ErrInvalid
			}
		}
		var stdout, stderr *string
		var stdoutTruncated, stderrTruncated *bool
		if parsed.stdout != nil {
			stdout, stdoutTruncated = &parsed.stdout.MaskedText, &parsed.stdout.Truncated
			stderr, stderrTruncated = &parsed.stderr.MaskedText, &parsed.stderr.Truncated
		}
		if _, err := tx.Exec(ctx, `INSERT INTO managed_script_runs(run_id,device_id,effective_revision,delivery_id,script_id,script_revision,trigger,request_id,started_at,duration_milliseconds,outcome,exit_code,signal,refusal_reason,stdout_text,stdout_truncated,stderr_text,stderr_truncated,request_digest,received_at)
			VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20)`,
			parsed.run, device, parsed.effective, parsed.script, library, libraryRevision, trigger, request, parsed.startedAt, parsed.duration, parsed.outcomeKind,
			parsed.exit, parsed.signal, parsed.reason, stdout, stdoutTruncated, stderr, stderrTruncated, parsed.digest[:], now); err != nil {
			return ErrUnavailable
		}
		if err := lockScript(ctx, tx, library); err != nil {
			return err
		}
		if request != nil {
			if _, err := tx.Exec(ctx, `UPDATE managed_script_run_requests SET completed_at=$2,closed_reason='answered' WHERE id=$1 AND completed_at IS NULL`, *request, now); err != nil {
				return ErrUnavailable
			}
		}
		if parsed.exit == nil || *parsed.exit != 0 {
			if err := queueRetry(ctx, tx, device, library, libraryRevision, trigger, now); err != nil {
				return err
			}
		}
		result.Status, result.RunID, result.ReceivedAt = "committed", parsed.run.String(), now.UTC()
		return nil
	})
	if err != nil {
		return Result{}, err
	}
	return result, nil
}

// lockScript orders a report against a change to the script's assignments. Take
// it before any request row, as that change does, so the two cannot deadlock.
func lockScript(ctx context.Context, tx pgx.Tx, script uuid.UUID) error {
	if _, err := tx.Exec(ctx, `SELECT 1 FROM managed_scripts WHERE id=$1 FOR SHARE`, script); err != nil {
		return ErrUnavailable
	}
	return nil
}

// queueRetry queues the server-side retry that the assignment's retry count
// allows after a failed scheduled run. The signed entry has no retry field, so a
// retry is a fresh once-only delivery of the same revision. A run that someone
// requested by hand is never retried, and a streak of failures ends at the count.
// Only a run that started can end a streak early.
// Every result format shares it. A retry also needs a live approval.
// The caller holds the script lock.
func queueRetry(ctx context.Context, tx pgx.Tx, device, script uuid.UUID, revision int64, trigger string, now time.Time) error {
	if trigger == TriggerRunNow {
		return nil
	}
	var allowed, streak int
	var pending bool
	if err := tx.QueryRow(ctx, `SELECT COALESCE(max(a.retry_count), 0) FROM managed_script_assignments a
		JOIN managed_scripts s ON s.id=a.script_id AND s.archived_at IS NULL
		JOIN device_groups g ON g.id=a.group_id
		JOIN device_group_memberships m ON m.group_id=g.id AND m.revision=g.current_revision AND m.endpoint_id=$1
		WHERE a.script_id=$2 AND a.removed_at IS NULL AND a.frequency IN ('once', 'recurring') AND a.approved_revision=$3`, device, script, revision).Scan(&allowed); err != nil {
		return ErrUnavailable
	}
	if allowed == 0 {
		return nil
	}
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM (`+runHistory+`) x
		WHERE x.device_id=$1 AND x.script_id=$2 AND x.script_revision=$3 AND x.trigger IN ('assignment', 'retry') AND x.failed
		AND x.received_at > COALESCE((SELECT max(y.received_at) FROM (`+runHistory+`) y WHERE y.device_id=$1 AND y.script_id=$2 AND y.script_revision=$3 AND y.trigger IN ('assignment', 'retry') AND NOT y.failed AND y.outcome<>'not-started'), '-infinity'::timestamptz)`,
		device, script, revision).Scan(&streak); err != nil {
		return ErrUnavailable
	}
	if streak > allowed {
		return nil
	}
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM managed_script_run_requests WHERE device_id=$1 AND script_id=$2 AND origin='retry' AND completed_at IS NULL AND expires_at > $3 AND script_revision=$4)`, device, script, now.Add(requestLead()), revision).Scan(&pending); err != nil {
		return ErrUnavailable
	}
	if pending {
		return nil
	}
	expires := now.Add(time.Duration(limits.RunNowWindowSeconds) * time.Second)
	if _, err := tx.Exec(ctx, `INSERT INTO managed_script_run_requests(id,script_id,script_revision,device_id,origin,requested_at,expires_at) VALUES($1,$2,$3,$4,'retry',$5,$6)`,
		uuid.New(), script, revision, device, now, expires); err != nil {
		return ErrUnavailable
	}
	return nil
}
