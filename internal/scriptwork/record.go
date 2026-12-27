package scriptwork

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/customattribute"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/managedscript"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-protocol/go/protocol"
)

// Statuses of an accepted run.
const (
	StatusRecorded = "recorded"
	StatusReplayed = "replayed"
)

// Receipt answers an accepted run.
type Receipt struct{ RunID, Status string }

// issued is the entry that a run answers, from a document signed for this Mac.
type issued struct {
	document              uuid.UUID
	issuedAt, expiresAt   time.Time
	notAfter              time.Time // the last start of this entry, never after expiresAt.
	entry, script         uuid.UUID
	revision              int64
	purpose, trigger      string
	runAs                 string
	once                  bool
	outputBytes           int64
	definition, valueType *string
}

// Record stores one run. The run must answer an entry in a document signed for
// the authenticated Mac, start after the document was issued and before the entry
// ends, and arrive within the upload window. It is evidence of what the Mac
// reported, not proof.
//
// A refused start leaves the request as it was. A request ends by its own time,
// so it does not stay open. More runs than an entry's schedule can produce are
// refused for good, and more than a day's storage is refused until later.
func (s *Service) Record(ctx context.Context, token endpoint.SessionTokenDigest, raw []byte) (Receipt, error) {
	run, err := protocol.DecodeScriptWorkRunV1(raw)
	if err != nil {
		return Receipt{}, ErrInvalid
	}
	digest := sha256.Sum256(raw)
	receipt := Receipt{RunID: run.RunID, Status: StatusRecorded}
	err = s.withDevice(ctx, token, func(tx pgx.Tx, mac device) error {
		// The device lock orders two reports of one run.
		var stored []byte
		switch err := tx.QueryRow(ctx, `SELECT record_digest FROM script_work_runs WHERE device_id=$1 AND run_id=$2`, mac.id, run.RunID).Scan(&stored); {
		case err == nil && bytes.Equal(stored, digest[:]):
			receipt.Status = StatusReplayed
			return nil
		case err == nil:
			return ErrConflict
		case !errors.Is(err, pgx.ErrNoRows):
			return ErrUnavailable
		}
		entry, err := findEntry(ctx, tx, mac, run)
		if err != nil {
			return err
		}
		started, err := checkTimes(ctx, mac.now, entry, run)
		if err != nil {
			return err
		}
		settled := run.Outcome != protocol.ScriptWorkV1OutcomeNotStarted
		spent := entry.once && settled
		if spent {
			var answered bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM script_work_runs WHERE device_id=$1 AND entry_id=$2 AND script_revision=$3 AND spent)`, mac.id, entry.entry, entry.revision).Scan(&answered); err != nil {
				return ErrUnavailable
			}
			if answered {
				return ErrInvalid
			}
		} else if err := checkCount(ctx, tx, mac, entry, started); err != nil {
			return err
		}
		if err := checkStorage(ctx, tx, mac, len(raw)); err != nil {
			return err
		}
		var finished *time.Time
		if run.FinishedAt != nil {
			at := time.UnixMilli(int64(*run.FinishedAt)) // #nosec G115 -- the decoder bounds the wire integer.
			finished = &at
		}
		if _, err := tx.Exec(ctx, `INSERT INTO script_work_runs(run_id,device_id,document_id,entry_id,script_id,script_revision,purpose,trigger_kind,run_as,spent,
			outcome,exit_code,signal,started_at,finished_at,may_still_be_running,stdout_text,stdout_truncated,stderr_text,stderr_truncated,record,record_digest,received_at)
			VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23)`,
			run.RunID, mac.id, entry.document, entry.entry, entry.script, entry.revision, entry.purpose, entry.trigger, entry.runAs, spent,
			run.Outcome, run.ExitCode, run.Signal, started, finished, run.MayStillBeRunning, storable(run.Stdout), run.StdoutTruncated, storable(run.Stderr), run.StderrTruncated, raw, digest[:], mac.now); err != nil {
			return ErrUnavailable
		}
		switch entry.purpose {
		case protocol.ScriptWorkV1PurposeAttribute:
			return applyAttribute(ctx, tx, mac, entry, run, started)
		case protocol.ScriptWorkV1PurposeLibrary:
			failed := settled && (run.ExitCode == nil || *run.ExitCode != 0)
			return managedscript.SettleWork(ctx, tx, mac.id, entry.entry, entry.script, entry.revision, entry.trigger, settled, failed, mac.now)
		case protocol.ScriptWorkV1PurposePackage:
			// The catalogue reads the stored run. A run that never started leaves
			// the step waiting until its request lapses.
			if settled {
				return pkgcatalogue.ScriptAnswered(ctx, tx, entry.entry, mac.now)
			}
		}
		return nil
	})
	if err != nil {
		return Receipt{}, err
	}
	return receipt, nil
}

// storable replaces NUL, which JSON text may hold and PostgreSQL text may not.
// The exact bytes stay in the record.
func storable(text string) string {
	return strings.ReplaceAll(text, "\x00", string(utf8.RuneError))
}

// findEntry matches a run to one entry of one document signed for this Mac. The
// device comes from the session, and the definition, value type and output cap
// from what was signed, never from the run.
func findEntry(ctx context.Context, tx pgx.Tx, mac device, run protocol.ScriptWorkRunV1) (issued, error) {
	key, err := base64.RawURLEncoding.DecodeString(run.DeviceKeySHA256)
	if err != nil || run.InstanceID != mac.instance.String() {
		return issued{}, ErrInvalid
	}
	var found issued
	err = tx.QueryRow(ctx, `SELECT d.id,d.issued_at,d.expires_at,e.not_after,e.entry_id,e.script_id,e.script_revision,e.purpose,e.trigger_kind,e.run_as,e.once,e.definition_id::text,e.value_type,
			CASE e.purpose WHEN 'attribute' THEN (SELECT a.output_bytes_per_stream FROM custom_attribute_scripts a WHERE a.script_id=e.script_id AND a.revision=e.script_revision)
				ELSE (SELECT r.output_bytes_per_stream FROM managed_script_revisions r WHERE r.script_id=e.script_id AND r.revision=e.script_revision) END
		FROM script_work_documents d JOIN script_work_entries e ON e.document_id=d.id
		WHERE d.device_id=$1 AND d.issued_at=$2 AND d.device_key_sha256=$3 AND e.entry_id=$4`,
		mac.id, time.UnixMilli(int64(run.IssuedAt)), key, run.EntryID).Scan( // #nosec G115 -- the decoder bounds the wire integer.
		&found.document, &found.issuedAt, &found.expiresAt, &found.notAfter, &found.entry, &found.script, &found.revision, &found.purpose, &found.trigger, &found.runAs, &found.once, &found.definition, &found.valueType, &found.outputBytes)
	if errors.Is(err, pgx.ErrNoRows) {
		return issued{}, ErrInvalid
	}
	if err != nil {
		return issued{}, ErrUnavailable
	}
	if found.script.String() != run.ScriptID || uint64(found.revision) != run.Revision || // #nosec G115 -- the table holds a positive revision.
		found.purpose != run.Purpose || found.trigger != run.Trigger || found.runAs != run.RunAs {
		return issued{}, ErrInvalid
	}
	// The runner cuts each stream to this cap after it masks the text, so an
	// honest report never exceeds it.
	if int64(len(run.Stdout)) > found.outputBytes || int64(len(run.Stderr)) > found.outputBytes {
		return issued{}, ErrInvalid
	}
	return found, nil
}

// checkTimes returns the start, or nil for a run that never started. The runner
// accepts a document signed up to the clock skew ahead of its own clock, so a
// start may be that much earlier than the issue time. The end needs no such room:
// the runner compares the start that it reports with the same notAfter.
func checkTimes(ctx context.Context, now time.Time, entry issued, run protocol.ScriptWorkRunV1) (*time.Time, error) {
	if now.After(entry.expiresAt.Add(uploadWindow)) {
		return nil, ErrInvalid
	}
	if run.StartedAt == nil {
		return nil, nil
	}
	started := time.UnixMilli(int64(*run.StartedAt)) // #nosec G115 -- the decoder bounds the wire integer.
	if started.Before(entry.issuedAt.Add(-clockSkew)) {
		return nil, ErrInvalid
	}
	if started.After(entry.notAfter) {
		// An honest runner never does this, so an operator should hear of it.
		obs.Logger(ctx).WarnContext(ctx, "a script run that started after its entry ended is refused",
			"entryId", entry.entry.String(), "scriptId", entry.script.String(), "scriptRevision", entry.revision)
		return nil, ErrInvalid
	}
	if started.After(now) {
		// The Mac's clock runs ahead. The same report is good once the server
		// gets there, so the Mac must keep it and try again.
		return nil, ErrUnavailable
	}
	return &started, nil
}

// checkCount refuses a run that the entry's schedule cannot have produced. Runs of
// a recurring entry start at least one interval apart, and a run that never
// started is reported once. The bound holds across documents, because a Mac can
// ask for a new one at any time.
func checkCount(ctx context.Context, tx pgx.Tx, mac device, entry issued, started *time.Time) error {
	interval := int64(protocol.ScriptWorkV1LibraryMinimumIntervalSeconds)
	switch entry.purpose {
	case protocol.ScriptWorkV1PurposeAttribute:
		// The interval may follow a setting, and only its present value is stored.
		interval = int64(protocol.ScriptWorkV1AttributeMinimumIntervalSeconds)
	case protocol.ScriptWorkV1PurposeLibrary:
		// The shortest that the revision ever had, because the runs may be older
		// than the present assignment.
		if err := tx.QueryRow(ctx, `SELECT COALESCE(min(interval_seconds),$3::bigint) FROM managed_script_assignments WHERE script_id=$1 AND approved_revision=$2`,
			entry.script, entry.revision, interval).Scan(&interval); err != nil {
			return ErrUnavailable
		}
	}
	var near int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM script_work_runs WHERE device_id=$1 AND script_id=$2 AND script_revision=$3 AND entry_id=$4 AND NOT spent
		AND CASE WHEN $5::timestamptz IS NULL THEN started_at IS NULL
			ELSE started_at>$5::timestamptz-$6::bigint*interval '1 second' AND started_at<$5::timestamptz+$6::bigint*interval '1 second' END`,
		mac.id, entry.script, entry.revision, entry.entry, started, interval).Scan(&near); err != nil {
		return ErrUnavailable
	}
	if near > spareRuns {
		obs.Logger(ctx).WarnContext(ctx, "a script run that its schedule cannot have produced is refused",
			"entryId", entry.entry.String(), "scriptId", entry.script.String(), "scriptRevision", entry.revision)
		return ErrInvalid
	}
	return nil
}

// checkStorage bounds what one Mac stores in 24 hours. The runner keeps the
// result, and deletes it itself when it is too old or there are too many.
func checkStorage(ctx context.Context, tx pgx.Tx, mac device, size int) error {
	var stored int64
	if err := tx.QueryRow(ctx, `SELECT COALESCE(sum(octet_length(record)),0) FROM script_work_runs WHERE device_id=$1 AND received_at>$2`,
		mac.id, mac.now.Add(-24*time.Hour)).Scan(&stored); err != nil {
		return ErrUnavailable
	}
	if stored+int64(size) > dailyBytes {
		obs.Logger(ctx).WarnContext(ctx, "a Mac has stored a full day of script results", "deviceId", mac.id.String())
		return ErrLimited
	}
	return nil
}

// applyAttribute turns a run into the attribute's value or the reason there is
// none. A run that never started says nothing about the attribute.
func applyAttribute(ctx context.Context, tx pgx.Tx, mac device, entry issued, run protocol.ScriptWorkRunV1, started *time.Time) error {
	if started == nil {
		return nil
	}
	if entry.definition == nil || entry.valueType == nil {
		return ErrUnavailable
	}
	observation := customattribute.ScriptResult{DefinitionID: *entry.definition, ValueType: *entry.valueType, ScriptRevision: run.Revision, StartedAt: *started}
	switch run.Outcome {
	case protocol.ScriptWorkV1OutcomeExited:
		switch attribute := run.Attribute; {
		case *run.ExitCode != 0:
			observation.Failure = "exited-nonzero"
		case run.StdoutTruncated || run.StderrTruncated:
			observation.Failure = "truncated"
		case attribute == nil:
			observation.Failure = protocol.ManagedScriptResultV1OutcomeOutputUnavailable
		case attribute.DefinitionID != *entry.definition:
			return ErrInvalid
		case attribute.UnavailableReason != nil:
			observation.Failure = *attribute.UnavailableReason
		case *attribute.ValueType != *entry.valueType || json.Unmarshal(*attribute.Value, &observation.Value) != nil:
			return ErrInvalid
		}
	case protocol.ScriptWorkV1OutcomeInterrupted:
		observation.Failure = "cancelled"
	case protocol.ScriptWorkV1OutcomeInterpreterUnavailable:
		observation.Failure = "refused-interpreter-unavailable"
	case protocol.ScriptWorkV1OutcomeStartFailed:
		observation.Failure = protocol.ManagedScriptResultV1OutcomeOutputUnavailable
	default:
		observation.Failure = run.Outcome
	}
	// A definition that changed since keeps the run as history only.
	switch err := customattribute.ApplyScriptResultTx(ctx, tx, mac.id.String(), observation); {
	case err == nil, errors.Is(err, customattribute.ErrSupersededScript):
		return nil
	case errors.Is(err, customattribute.ErrInvalidInput):
		return ErrInvalid
	default:
		return ErrUnavailable
	}
}
