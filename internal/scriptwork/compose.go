package scriptwork

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/customattribute"
	"github.com/m7kni/brewmdm-control-plane/internal/managedscript"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
	"github.com/m7kni/brewmdm-control-plane/internal/targetplatform"
	"github.com/m7kni/brewmdm-protocol/go/protocol"
)

// candidate is one approved entry before the document's limits are applied. Its
// NotAfter is zero until the document has an issue time.
type candidate struct {
	entry   protocol.ScriptWorkEntryV1
	handoff managedscript.Handoff
	// expires is when a request lapses. It is nil for an assignment.
	expires *time.Time
	// reported is when this Mac last reported the revision, if it ever did.
	reported *time.Time
	// sources names the fact that fills each parameter in, by position. It is
	// empty for a typed value.
	sources []string
	// unread means that a fact exists and could not be read now.
	unread bool
}

// renewWithCandidates signs a new document if the held one no longer answers
// the Mac, using the candidates already checked for this fetch. It returns the
// held document when nothing changed.
func (s *Service) renewWithCandidates(ctx context.Context, tx pgx.Tx, mac device, held *current, floor time.Time, candidates []candidate) (*current, error) {
	if held == nil && len(candidates) == 0 {
		return nil, nil
	}
	if err := s.fillValues(ctx, tx, mac.id, candidates); err != nil {
		return nil, err
	}
	// The Mac accepts only a later issue time than the last one it saw. The wire
	// has whole milliseconds.
	at := mac.now.Truncate(time.Millisecond)
	if !at.After(floor) {
		at = floor.Add(time.Millisecond)
	}
	if held != nil && !at.After(held.issuedAt) {
		at = held.issuedAt.Add(time.Millisecond)
	}
	payload := protocol.ScriptWorkPayloadV1{
		InstanceID: mac.instance.String(), SigningKeyEpoch: uint64(mac.epoch), // #nosec G115 -- the signer refuses an epoch that is not positive.
		DeviceKeySHA256: base64.RawURLEncoding.EncodeToString(mac.keyDigest[:]),
		IssuedAt:        milliseconds(at), ExpiresAt: milliseconds(at.Add(lifetime)),
		Entries: []protocol.ScriptWorkEntryV1{},
	}
	leftOut, err := fill(ctx, &payload, candidates)
	if err != nil {
		return nil, err
	}
	content, err := contentDigest(payload, leftOut, candidates)
	if err != nil {
		return nil, err
	}
	if held != nil && bytes.Equal(content, held.content) && mac.now.Sub(held.signedAt) < refreshAfter && !floor.After(held.issuedAt) {
		return held, nil
	}
	raw, err := protocol.EncodeScriptWorkPayloadV1(payload)
	if err != nil {
		return nil, ErrUnavailable
	}
	signature, err := s.signer.SignScriptWork(ctx, tx, mac.epoch, mac.instance, raw)
	if err != nil {
		return nil, ErrUnavailable
	}
	digest := sha256.Sum256(raw)
	next := &current{id: uuid.New(), epoch: mac.epoch, issuedAt: at, signedAt: mac.now, content: content, digest: digest[:], payload: raw, signature: signature}
	if err := replace(ctx, tx, mac, next, payload.Entries, leftOut); err != nil {
		return nil, err
	}
	return next, nil
}

// withdrawnCandidates reports whether the held document still offers something
// the Mac may no longer run against the already-evaluated candidates. A
// one-off run that the Mac has reported is not a withdrawal.
func (s *Service) withdrawnCandidates(ctx context.Context, tx pgx.Tx, document uuid.UUID, candidates []candidate) (bool, error) {
	allowed := make(map[string]uint64, len(candidates))
	for _, item := range candidates {
		allowed[item.entry.EntryID] = item.entry.Revision
	}
	rows, err := tx.Query(ctx, `SELECT e.entry_id::text,e.script_revision FROM script_work_entries e
		WHERE e.document_id=$1 AND NOT (e.once AND EXISTS (SELECT 1 FROM script_work_runs r WHERE r.document_id=e.document_id AND r.entry_id=e.entry_id))`, document)
	if err != nil {
		return false, ErrUnavailable
	}
	defer rows.Close()
	found := false
	for rows.Next() {
		var id string
		var revision int64
		if err := rows.Scan(&id, &revision); err != nil {
			return false, ErrUnavailable
		}
		if allowed[id] != uint64(revision) { // #nosec G115 -- the table holds a positive revision.
			found = true
		}
	}
	if rows.Err() != nil {
		return false, ErrUnavailable
	}
	return found, nil
}

func milliseconds(at time.Time) uint64 {
	return uint64(at.UnixMilli()) // #nosec G115 -- database and wire times are after 1970.
}

// candidates returns everything this Mac may run now, in the order a full
// document takes it: one-off runs, then scripts with no report for their
// revision, then the script that reported longest ago. A Linux device may run
// nothing, whatever its groups are assigned.
func (s *Service) candidates(ctx context.Context, tx pgx.Tx, mac uuid.UUID) ([]candidate, error) {
	if err := targetplatform.RequireNoLinux(ctx, tx, []uuid.UUID{mac}); errors.Is(err, targetplatform.ErrLinux) {
		return nil, nil
	} else if err != nil {
		return nil, ErrUnavailable
	}
	attributes, err := customattribute.ActiveScripts(ctx, tx)
	if err != nil {
		return nil, ErrUnavailable
	}
	// The schedule belongs to the entry, not to the script revision, as in policy.
	interval, err := runtimesettings.AttributeScriptIntervalSeconds.Get(ctx, runtimesettings.NewStore(s.pool, runtimesettings.Shipped).InTx(tx))
	if err != nil {
		return nil, ErrUnavailable
	}
	library, err := managedscript.PendingWork(ctx, tx, mac)
	if err != nil {
		return nil, ErrUnavailable
	}
	packages, err := packageScripts(ctx, tx, mac)
	if err != nil {
		return nil, ErrUnavailable
	}
	found := make([]candidate, 0, len(attributes)+len(library)+len(packages))
	for _, script := range attributes {
		if script.RunAs == "" {
			continue
		}
		if script.IntervalSeconds == runtimesettings.AttributeScriptIntervalSeconds.Default() {
			script.IntervalSeconds = interval
		}
		seconds := uint64(script.IntervalSeconds) // #nosec G115 -- the table and the setting hold positive values.
		found = append(found, candidate{entry: protocol.ScriptWorkEntryV1{
			EntryID: script.ScriptID, ScriptID: script.ScriptID, Revision: script.Revision,
			Purpose: protocol.ScriptWorkV1PurposeAttribute, Trigger: protocol.ScriptWorkV1TriggerAssignment, RunAs: script.RunAs,
			Interpreter: script.Interpreter, Body: script.Body, Parameters: []protocol.ScriptWorkParameterV1{},
			Schedule:             protocol.ScriptWorkScheduleV1{Kind: protocol.ManagedScriptV1ScheduleRecurring, IntervalSeconds: &seconds},
			TimeoutMilliseconds:  uint64(script.TimeoutMilliseconds),  // #nosec G115 -- the table holds positive values.
			OutputBytesPerStream: uint64(script.OutputBytesPerStream), // #nosec G115 -- the table holds positive values.
			Attribute:            &protocol.ScriptWorkAttributeV1{DefinitionID: script.DefinitionID, ValueType: script.ValueType},
		}})
	}
	for _, script := range library {
		found = append(found, scriptCandidate(protocol.ScriptWorkV1PurposeLibrary, script))
	}
	for _, step := range packages {
		item := scriptCandidate(protocol.ScriptWorkV1PurposePackage, step.Work)
		item.entry.Package = &protocol.ScriptWorkPackageV1{Stage: step.Stage}
		found = append(found, item)
	}
	if err := lastReports(ctx, tx, mac, found); err != nil {
		return nil, err
	}
	slices.SortFunc(found, func(a, b candidate) int {
		return cmp.Or(
			compareTimes(a.expires, b.expires, 1),
			compareTimes(a.reported, b.reported, -1),
			cmp.Compare(a.entry.EntryID, b.entry.EntryID),
		)
	})
	return found, nil
}

// packageScripts returns none while an item, its script or the credential of an agent
// that asked is locked, so that lock does not hold back the Mac's other scripts. The next document takes them up again.
func packageScripts(ctx context.Context, tx pgx.Tx, mac uuid.UUID) ([]pkgcatalogue.ScriptWork, error) {
	savepoint, err := tx.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = savepoint.Rollback(ctx) }()
	found, err := pkgcatalogue.PendingScripts(ctx, savepoint, mac)
	if errors.Is(err, pkgcatalogue.ErrScriptStepsLocked) {
		obs.Logger(ctx).InfoContext(ctx, "package scripts are locked and wait for the next document", "deviceId", mac)
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return found, savepoint.Commit(ctx)
}

func scriptCandidate(purpose string, script managedscript.Work) candidate {
	parameters := make([]protocol.ScriptWorkParameterV1, 0, len(script.Parameters))
	sources := make([]string, 0, len(script.Parameters))
	for _, parameter := range script.Parameters {
		sources = append(sources, parameter.Source)
		parameters = append(parameters, protocol.ScriptWorkParameterV1{Name: parameter.Name, Value: parameter.Value})
	}
	schedule := protocol.ScriptWorkScheduleV1{Kind: protocol.ManagedScriptV1ScheduleOnce}
	if script.IntervalSeconds != nil {
		schedule = protocol.ScriptWorkScheduleV1{Kind: protocol.ManagedScriptV1ScheduleRecurring, IntervalSeconds: script.IntervalSeconds}
	}
	return candidate{handoff: script.Handoff, expires: script.Expires, sources: sources, entry: protocol.ScriptWorkEntryV1{
		EntryID: script.EntryID.String(), ScriptID: script.ScriptID.String(), Revision: script.Revision,
		Purpose: purpose, Trigger: script.Trigger, RunAs: script.RunAs,
		Interpreter: script.Interpreter, Body: script.Body, Parameters: parameters, Schedule: schedule,
		TimeoutMilliseconds: script.TimeoutMilliseconds, OutputBytesPerStream: script.OutputBytesPerStream,
	}}
}

// roomFor names the count that an entry uses. The protocol gives library and
// package entries one limit between them.
func roomFor(purpose string) string {
	if purpose == protocol.ScriptWorkV1PurposePackage {
		return protocol.ScriptWorkV1PurposeLibrary
	}
	return purpose
}

// compareTimes orders two times, earliest first. missing places a nil time
// after the others when positive and before them when negative.
func compareTimes(a, b *time.Time, missing int) int {
	switch {
	case a == nil && b == nil:
		return 0
	case a == nil:
		return missing
	case b == nil:
		return -missing
	}
	return a.Compare(*b)
}

func lastReports(ctx context.Context, tx pgx.Tx, mac uuid.UUID, found []candidate) error {
	scripts := make([]string, len(found))
	revisions := make([]int64, len(found))
	for i, item := range found {
		scripts[i], revisions[i] = item.entry.ScriptID, int64(item.entry.Revision) // #nosec G115 -- read from a positive bigint.
	}
	rows, err := tx.Query(ctx, `SELECT s.position-1,last.received_at FROM unnest($2::text[]::uuid[],$3::bigint[]) WITH ORDINALITY AS s(id,revision,position)
		CROSS JOIN LATERAL (SELECT x.received_at FROM script_work_runs x WHERE x.device_id=$1 AND x.script_id=s.id AND x.script_revision=s.revision
			ORDER BY x.received_at DESC LIMIT 1) last`, mac, scripts, revisions)
	if err != nil {
		return ErrUnavailable
	}
	defer rows.Close()
	for rows.Next() {
		var position int
		var at time.Time
		if err := rows.Scan(&position, &at); err != nil {
			return ErrUnavailable
		}
		found[position].reported = &at
	}
	if rows.Err() != nil {
		return ErrUnavailable
	}
	return nil
}

// fill adds candidates in order while they fit and returns the entry IDs of the
// rest. An entry that the protocol refuses, or whose value could not be read, is
// left out too, so one bad script cannot hold back the others. The entries are
// then sorted, so that a change of order alone never makes a new document.
func fill(ctx context.Context, payload *protocol.ScriptWorkPayloadV1, candidates []candidate) ([]uuid.UUID, error) {
	empty, err := protocol.EncodeScriptWorkPayloadV1(*payload)
	if err != nil {
		return nil, ErrUnavailable
	}
	size := len(empty)
	room := map[string]uint64{
		protocol.ScriptWorkV1PurposeLibrary:   protocol.ScriptWorkV1LibraryEntries,
		protocol.ScriptWorkV1PurposeAttribute: protocol.ScriptWorkV1AttributeEntries,
	}
	leftOut := []uuid.UUID{}
	for _, item := range candidates {
		if item.unread {
			// An empty value would say that the Mac has none, so the script waits.
			obs.Logger(ctx).WarnContext(ctx, "script value could not be read and the script is left out",
				"scriptId", item.entry.ScriptID, "scriptRevision", item.entry.Revision)
			leftOut = append(leftOut, uuid.MustParse(item.entry.EntryID))
			continue
		}
		entry := item.entry
		entry.NotAfter = payload.ExpiresAt
		if item.expires != nil {
			entry.NotAfter = min(entry.NotAfter, milliseconds(*item.expires))
		}
		alone := *payload
		alone.Entries = []protocol.ScriptWorkEntryV1{entry}
		encoded, err := protocol.EncodeScriptWorkPayloadV1(alone)
		if err != nil {
			// The script page shows the revision. Its text is not logged.
			obs.Logger(ctx).WarnContext(ctx, "script revision does not fit the script work document and is left out",
				"scriptId", entry.ScriptID, "scriptRevision", entry.Revision)
		}
		// One more byte for the comma between two entries.
		added := len(encoded) - len(empty) + 1
		if err != nil || room[roomFor(entry.Purpose)] == 0 || uint64(size+added) > protocol.ScriptWorkV1PayloadBytes { // #nosec G115 -- both are lengths.
			leftOut = append(leftOut, uuid.MustParse(entry.EntryID))
			continue
		}
		payload.Entries = append(payload.Entries, entry)
		room[roomFor(entry.Purpose)]--
		size += added
	}
	slices.SortFunc(payload.Entries, func(a, b protocol.ScriptWorkEntryV1) int { return cmp.Compare(a.EntryID, b.EntryID) })
	slices.SortFunc(leftOut, func(a, b uuid.UUID) int { return bytes.Compare(a[:], b[:]) })
	return leftOut, nil
}

// contentDigest covers what the Mac may run and which key signs it, but not when
// it was signed. A request's own expiry counts; the document's does not.
func contentDigest(payload protocol.ScriptWorkPayloadV1, leftOut []uuid.UUID, candidates []candidate) ([]byte, error) {
	requests := map[string]uint64{}
	for _, item := range candidates {
		if item.expires != nil {
			requests[item.entry.EntryID] = milliseconds(*item.expires)
		}
	}
	payload.Entries, payload.IssuedAt, payload.ExpiresAt = slices.Clone(payload.Entries), 0, 0
	for i := range payload.Entries {
		payload.Entries[i].NotAfter = requests[payload.Entries[i].EntryID]
	}
	raw, err := json.Marshal(struct {
		Payload protocol.ScriptWorkPayloadV1
		LeftOut []uuid.UUID
	}{payload, leftOut})
	if err != nil {
		return nil, ErrUnavailable
	}
	digest := sha256.Sum256(raw)
	return digest[:], nil
}

// replace makes next the current document. The old payload and signature go, so
// script text and parameter values are stored once for each Mac.
func replace(ctx context.Context, tx pgx.Tx, mac device, next *current, entries []protocol.ScriptWorkEntryV1, leftOut []uuid.UUID) error {
	if _, err := tx.Exec(ctx, `UPDATE script_work_documents SET superseded_at=$2,payload=NULL,signature=NULL WHERE device_id=$1 AND superseded_at IS NULL`, mac.id, mac.now); err != nil {
		return ErrUnavailable
	}
	if _, err := tx.Exec(ctx, `INSERT INTO script_work_documents(id,device_id,issued_at,expires_at,signed_at,signing_key_epoch,device_key_sha256,content_digest,payload_digest,left_out,payload,signature)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`,
		next.id, mac.id, next.issuedAt, next.issuedAt.Add(lifetime), next.signedAt, mac.epoch, mac.keyDigest[:], next.content, next.digest, leftOut, next.payload, next.signature); err != nil {
		return ErrUnavailable
	}
	for _, entry := range entries {
		var definition, valueType *string
		if entry.Attribute != nil {
			definition, valueType = &entry.Attribute.DefinitionID, &entry.Attribute.ValueType
		}
		notAfter := time.UnixMilli(int64(entry.NotAfter)) // #nosec G115 -- the encoder bounds the wire integer.
		if _, err := tx.Exec(ctx, `INSERT INTO script_work_entries(document_id,entry_id,script_id,script_revision,purpose,trigger_kind,run_as,once,not_after,definition_id,value_type)
			VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
			next.id, entry.EntryID, entry.ScriptID, entry.Revision, entry.Purpose, entry.Trigger, entry.RunAs,
			entry.Schedule.Kind == protocol.ManagedScriptV1ScheduleOnce, notAfter, definition, valueType); err != nil {
			return ErrUnavailable
		}
	}
	return nil
}
