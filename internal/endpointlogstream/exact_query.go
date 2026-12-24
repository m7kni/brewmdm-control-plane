package endpointlogstream

import (
	"bytes"
	"context"
	"crypto/sha256"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	contract "github.com/m7kni/brewmdm-protocol/go/endpointlogstream"
)

// ExactQueryCauses returns the request-only selectors for retained resolve
// response evidence. Matching records still use the coarse V1 cause.
func ExactQueryCauses() []string {
	return []string{"resolve-content-type", "resolve-content-encoding", "resolve-cache-control", "resolve-wire-contract"}
}

// Apply the limit to the device/window index scan, not to a predicate that
// could skip arbitrarily many unrelated rows before finding a match.
const exactRecordPrefixSQL = `SELECT batch_id,occurred_at,
	component='daemon' AND event='endpoint-update-poll-failed' AND
	stage IS NOT DISTINCT FROM 'resolve' AND cause IS NOT DISTINCT FROM 'invalid-response' AND disposition IS NULL
FROM endpoint_log_stream_records
WHERE instance_id=$1 AND device_id=$2 AND occurred_at >= $3 AND occurred_at < $4
ORDER BY occurred_at DESC LIMIT $5`

type exactProjection map[uuid.UUID]map[int64]int

func readExactProjection(ctx context.Context, tx pgx.Tx, instanceID string, q Query) (exactProjection, error) {
	rows, err := tx.Query(ctx, exactRecordPrefixSQL, instanceID, q.DeviceID, q.From.UTC(), q.To.UTC(), endpointLogQueryMaximumRecords+1)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	projection := make(exactProjection)
	for n := 0; rows.Next(); n++ {
		if n == endpointLogQueryMaximumRecords {
			return nil, ErrUnavailable
		}
		var batch uuid.UUID
		var occurred time.Time
		var eligible bool
		if err := rows.Scan(&batch, &occurred, &eligible); err != nil {
			return nil, ErrUnavailable
		}
		if eligible {
			if projection[batch] == nil {
				projection[batch] = make(map[int64]int)
			}
			projection[batch][occurred.UnixMicro()]++
		}
	}
	if rows.Err() != nil {
		return nil, ErrUnavailable
	}
	return projection, nil
}

// Keep a primary-key probe per distinct selected ID, not a join that can
// drive from the retained batch table. octet_length on bytea reads the size
// without detoasting the body. Do not even inspect the sizes of audit bodies.
const exactBatchSizesSQL = `SELECT selected.id, b.retention_class,
	CASE WHEN b.retention_class='diagnostic' THEN octet_length(b.payload) ELSE 0 END
FROM unnest($1::uuid[]) AS selected(id)
CROSS JOIN LATERAL (
	SELECT retention_class,payload FROM endpoint_log_stream_batches
	WHERE id=selected.id AND instance_id=$2 AND device_id=$3 OFFSET 0
) b`

func exactDiagnosticBatches(ctx context.Context, tx pgx.Tx, instanceID, deviceID string, projection exactProjection) (map[uuid.UUID]int, error) {
	ids := make([]uuid.UUID, 0, len(projection))
	for id := range projection {
		ids = append(ids, id)
	}
	rows, err := tx.Query(ctx, exactBatchSizesSQL, ids, instanceID, deviceID)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	sizes := make(map[uuid.UUID]int)
	remaining := int(contract.EndpointLogStreamV1OuterIngressBytes)
	var seen int
	for rows.Next() {
		var id uuid.UUID
		var class string
		var size int
		if err := rows.Scan(&id, &class, &size); err != nil {
			return nil, ErrUnavailable
		}
		seen++
		switch contract.RetentionClassV1(class) {
		case contract.RetentionClassV1Audit:
			continue
		case contract.RetentionClassV1Diagnostic:
			if size <= 0 || size > remaining {
				return nil, ErrUnavailable
			}
			sizes[id] = size
			remaining -= size
		default:
			return nil, ErrUnavailable
		}
	}
	if rows.Err() != nil || seen != len(ids) {
		return nil, ErrUnavailable
	}
	return sizes, nil
}

const exactBatchBodiesSQL = `SELECT selected.id,b.batch_id::text,b.first_sequence::text,b.last_sequence::text,b.record_count::text,
	b.batch_sha256,b.payload_sha256,b.loss_ledger_sha256,b.signature,b.payload
FROM unnest($1::uuid[]) AS selected(id)
CROSS JOIN LATERAL (
	SELECT batch_id,first_sequence,last_sequence,record_count,batch_sha256,payload_sha256,loss_ledger_sha256,signature,payload
	FROM endpoint_log_stream_batches
	WHERE id=selected.id AND instance_id=$2 AND device_id=$3 AND retention_class='diagnostic' OFFSET 0
) b`

type exactBatchEvidence struct {
	batchID, first, last, count                        string
	rawHash, payloadDigest, lossDigest, signature, raw []byte
}

func (e exactBatchEvidence) records(size int) ([]Record, error) {
	hash := sha256.Sum256(e.raw)
	if len(e.raw) != size || !bytes.Equal(e.rawHash, hash[:]) {
		return nil, ErrUnavailable
	}
	batch, err := DecodeBatch(e.raw)
	if err != nil {
		return nil, ErrUnavailable
	}
	envelope := batch.Envelope
	if e.batchID != envelope.BatchID || e.first != envelope.FirstSequence || e.last != envelope.LastSequence || e.count != envelope.RecordCount ||
		!bytes.Equal(e.payloadDigest, batch.PayloadDigest) || !bytes.Equal(e.lossDigest, batch.LossDigest) || !bytes.Equal(e.signature, mustDecode(envelope.Signature.Value)) {
		return nil, ErrUnavailable
	}
	// DecodeBatch checks shape and vocabulary. Also verify the canonical
	// digests, as on acceptance, without relying on the device's current key.
	payload := sha256.Sum256(canonicalPayload(envelope.ResourceLogs))
	loss := sha256.Sum256(canonicalLoss(envelope.LossIntervals))
	if !bytes.Equal(payload[:], e.payloadDigest) || !bytes.Equal(loss[:], e.lossDigest) {
		return nil, ErrUnavailable
	}
	records := flatten(envelope.ResourceLogs)
	if len(records) == 0 {
		return nil, ErrUnavailable
	}
	return records, nil
}

// The legacy projection has no record ordinal. Match multiplicities per
// batch and stored timestamp before returning any evidence. In particular, a
// legacy coarse occurrence and two exact causes can share one timestamp.
func reconcileExactRecords(q Query, expected map[int64]int, records []Record, matches *[]Record) error {
	from, to := q.From.UnixMicro(), q.To.UnixMicro()
	for _, record := range records {
		at := record.OccurredAt.UnixMicro() // pgx encodes timestamptz at microsecond precision.
		if at < from || at >= to || record.Component != "daemon" || record.Event != "endpoint-update-poll-failed" ||
			record.Stage != "resolve" || record.Disposition != "" || (record.Cause != "invalid-response" && !resolveResponseCause(record.Cause)) {
			continue
		}
		switch expected[at] {
		case 0:
			return ErrUnavailable
		case 1:
			delete(expected, at)
		default:
			expected[at]--
		}
		if record.Cause == q.Cause {
			record.DeviceID = q.DeviceID
			record.OccurredAt = time.UnixMicro(at).UTC()
			record.Cause = "invalid-response"
			*matches = append(*matches, record)
		}
	}
	if len(expected) != 0 {
		return ErrUnavailable
	}
	return nil
}

func queryExactResolve(ctx context.Context, tx pgx.Tx, instanceID string, q Query) (QueryResult, error) {
	projection, err := readExactProjection(ctx, tx, instanceID, q)
	if err != nil {
		return QueryResult{}, err
	}
	if len(projection) == 0 || q.Disposition != "" ||
		(q.Component != "" && q.Component != "daemon") ||
		(q.Event != "" && q.Event != "endpoint-update-poll-failed") ||
		(q.Stage != "" && q.Stage != "resolve") {
		return QueryResult{}, nil
	}
	sizes, err := exactDiagnosticBatches(ctx, tx, instanceID, q.DeviceID, projection)
	if err != nil || len(sizes) == 0 {
		return QueryResult{}, err
	}
	ids := make([]uuid.UUID, 0, len(sizes))
	for id := range sizes {
		ids = append(ids, id)
	}
	// This transaction's repeatable read snapshot fixes both the preflight
	// sizes and the evidence to which they apply, even across retention.
	rows, err := tx.Query(ctx, exactBatchBodiesSQL, ids, instanceID, q.DeviceID)
	if err != nil {
		return QueryResult{}, ErrUnavailable
	}
	defer rows.Close()
	var matches []Record
	var seen int
	for rows.Next() {
		var id uuid.UUID
		var e exactBatchEvidence
		if err := rows.Scan(&id, &e.batchID, &e.first, &e.last, &e.count, &e.rawHash, &e.payloadDigest, &e.lossDigest, &e.signature, &e.raw); err != nil {
			return QueryResult{}, ErrUnavailable
		}
		records, err := e.records(sizes[id])
		if err != nil || reconcileExactRecords(q, projection[id], records, &matches) != nil {
			return QueryResult{}, ErrUnavailable
		}
		seen++
	}
	if rows.Err() != nil || seen != len(ids) {
		return QueryResult{}, ErrUnavailable
	}
	// Equal-time matches have identical wire values. No tie-break data leaves
	// the transaction, and a complete prefix can never produce truncation.
	slices.SortFunc(matches, func(a, b Record) int { return b.OccurredAt.Compare(a.OccurredAt) })
	return QueryResult{Records: matches}, nil
}
