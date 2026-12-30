package auditstream

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auditexport"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/endpointsecret"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// Service configures the one destination and delivers audit events to it.
//
// Events come from audit_stream_queue, which a trigger fills in the same
// transaction as each audit event (see db/schema/000000001174_audit_stream.sql).
// A queue row is visible exactly when its event is, so an event that commits
// late is delivered when it commits and is never passed over by a cursor.
type Service struct {
	pool     *pgxpool.Pool
	cipher   endpointsecret.Cipher
	audit    audit.Appender
	sender   Sender
	settings Settings
	limits   Limits
	// now is the database clock. next_attempt_at is written by the node that
	// delivers and compared by every other, so a node's own clock would let a
	// fast one hold the stream back for the rest.
	now func(context.Context, pgx.Tx) (time.Time, error)
	// jitter returns a factor in [0.5, 1.5) applied to a backoff delay.
	jitter func() float64
}

// Dependencies are what NewService needs.
type Dependencies struct {
	Pool   *pgxpool.Pool
	Cipher endpointsecret.Cipher
	// Audit records every change of the destination in the same transaction.
	Audit    audit.Appender
	Sender   Sender
	Settings Settings
}

func NewService(deps Dependencies) (*Service, error) {
	if deps.Pool == nil || deps.Cipher == nil || deps.Audit == nil || deps.Sender == nil || !deps.Settings.valid() {
		return nil, ErrUnavailable
	}
	limits, err := LimitsV1()
	if err != nil {
		return nil, ErrUnavailable
	}
	return &Service{pool: deps.Pool, cipher: deps.Cipher, audit: deps.Audit, sender: deps.Sender, settings: deps.Settings, limits: limits,
		now: store.DatabaseNow, jitter: cryptoJitter}, nil
}

type row struct {
	kind                Kind
	endpoint            string
	secretRevision      *uuid.UUID
	secretGeneration    *int32
	secretAAD           *int16
	secretNonce         []byte
	secretCiphertext    []byte
	secretTag           []byte
	state               State
	lastDeliveredEvent  *uuid.UUID
	lastDeliveredAt     *time.Time
	lastFailureAt       *time.Time
	lastFailureCode     *string
	consecutiveFailures int32
	nextAttemptAt       time.Time
	gapFrom, gapTo      *time.Time
	gapDetectedAt       *time.Time
	gapReported         bool
	gapSkipped          []string
	// refusedBatches counts consecutive refusals of the content of a whole
	// batch; refusedEvent and refusedEventAttempts count refusals of one queue
	// head sent on its own. Only the latter can lead to a skip, and a transient
	// failure (a 503, a timeout) touches neither.
	refusedBatches       int32
	refusedEvent         *uuid.UUID
	refusedEventAttempts int32
	updatedAt            time.Time
	// finalDropped is set only on the copy sent as the final notice of a
	// removal: how many queued events the removal discards unsent.
	finalDropped int
}

const rowColumns = `kind,endpoint,secret_revision_id,secret_dek_generation,secret_aad_version,secret_nonce,secret_ciphertext,secret_tag,
	state,last_delivered_event_id,last_delivered_at,last_failure_at,last_failure_code,
	consecutive_failures,next_attempt_at,gap_from,gap_to,gap_detected_at,gap_reported,gap_skipped_event_ids::text[],refused_batches,refused_event_id,refused_event_attempts,updated_at`

func scanRow(scanner pgx.Row) (row, error) {
	var value row
	err := scanner.Scan(&value.kind, &value.endpoint, &value.secretRevision, &value.secretGeneration, &value.secretAAD, &value.secretNonce, &value.secretCiphertext, &value.secretTag,
		&value.state, &value.lastDeliveredEvent, &value.lastDeliveredAt, &value.lastFailureAt, &value.lastFailureCode,
		&value.consecutiveFailures, &value.nextAttemptAt, &value.gapFrom, &value.gapTo, &value.gapDetectedAt, &value.gapReported, &value.gapSkipped, &value.refusedBatches, &value.refusedEvent, &value.refusedEventAttempts, &value.updatedAt)
	return value, err
}

// Get returns the destination, or ErrNotFound when none is configured.
func (service *Service) Get(ctx context.Context) (View, error) {
	var view View
	err := store.WithTx(ctx, service.pool, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		current, err := scanRow(tx.QueryRow(ctx, "SELECT "+rowColumns+" FROM audit_stream_destinations WHERE singleton"))
		if errors.Is(err, pgx.ErrNoRows) {
			return store.ExpectedRollback(ErrNotFound)
		}
		if err != nil {
			return err
		}
		view, err = service.project(ctx, tx, current)
		return err
	})
	return view, classify2(err)
}

func classify2(err error) error {
	switch {
	case err == nil, errors.Is(err, ErrNotFound), errors.Is(err, ErrInvalid), errors.Is(err, ErrStepUpRequired), errors.Is(err, auth.ErrSessionUnavailable):
		return err
	}
	return ErrUnavailable
}

func (service *Service) project(ctx context.Context, tx pgx.Tx, current row) (View, error) {
	host, hasPath := endpointParts(current.kind, current.endpoint)
	view := View{Kind: current.kind, Host: host, HasPath: hasPath, HasSecret: current.secretRevision != nil, State: current.state,
		ConsecutiveFailures: int(current.consecutiveFailures), NextAttemptAt: current.nextAttemptAt.UTC(), UpdatedAt: current.updatedAt.UTC()}
	if current.lastDeliveredEvent != nil {
		text := current.lastDeliveredEvent.String()
		view.LastDeliveredEvent = &text
	}
	if current.lastDeliveredAt != nil {
		at := current.lastDeliveredAt.UTC()
		view.LastDeliveredAt = &at
	}
	if current.lastFailureAt != nil {
		at := current.lastFailureAt.UTC()
		view.LastFailureAt = &at
	}
	if current.lastFailureCode != nil {
		code := FailureCode(*current.lastFailureCode)
		view.LastFailureCode = &code
	}
	if current.gapFrom != nil && current.gapTo != nil && current.gapDetectedAt != nil {
		view.Gap = &Gap{From: current.gapFrom.UTC(), To: current.gapTo.UTC(), DetectedAt: current.gapDetectedAt.UTC(), Reported: current.gapReported, SkippedEvents: append([]string{}, current.gapSkipped...)}
	}
	var oldest *time.Time
	err := tx.QueryRow(ctx, `SELECT count(*), min(occurred_at) FROM (SELECT occurred_at FROM audit_stream_queue ORDER BY seq LIMIT $1) pending`, MaximumPending).Scan(&view.PendingEvents, &oldest)
	if err != nil {
		return View{}, err
	}
	if oldest != nil {
		now, err := service.now(ctx, tx)
		if err != nil {
			return View{}, err
		}
		if lag := now.Sub(*oldest); lag > 0 {
			view.LagSeconds = int64(lag / time.Second)
		}
	}
	return view, nil
}

func validEndpoint(kind Kind, endpoint string) bool {
	if endpoint == "" || len(endpoint) > 2048 || strings.TrimSpace(endpoint) != endpoint {
		return false
	}
	switch kind {
	case KindHTTPS:
		parsed, err := url.Parse(endpoint)
		return err == nil && parsed.Scheme == "https" && parsed.User == nil && parsed.Hostname() != "" && parsed.Fragment == "" && parsed.RawQuery == "" && !parsed.ForceQuery && parsed.Opaque == ""
	case KindSyslogTLS:
		host, port, err := net.SplitHostPort(endpoint)
		if err != nil || host == "" || strings.ContainsAny(host, "/@?# ") {
			return false
		}
		number, err := net.LookupPort("tcp", port)
		return err == nil && number > 0
	}
	return false
}

func validSecret(secret string) bool {
	if len(secret) > 512 {
		return false
	}
	for _, character := range secret {
		if character < 0x20 || character == 0x7f {
			return false
		}
	}
	return true
}

// Configure creates the destination or replaces it. It seals a shared secret,
// so it needs the fresh administrative session the other secret writes need
// (ErrStepUpRequired otherwise). The stream starts at the present: only events
// committed after the destination exists are queued (an export covers
// history). Replacing keeps the queue, so a rotated secret or a moved endpoint
// neither replays nor skips events. The change is audited in the same
// transaction.
func (service *Service) Configure(ctx context.Context, session auth.Session, input Input) (View, error) {
	actorID, _, err := auth.OperationIdentity(session)
	if err != nil || !validEndpoint(input.Kind, input.Endpoint) || !validSecret(input.Secret) {
		return View{}, ErrInvalid
	}
	if input.Kind == KindSyslogTLS && input.Secret != "" {
		return View{}, ErrInvalid
	}
	if input.Secret != "" && len(input.Secret) < service.limits.MinimumSecretBytes {
		return View{}, ErrInvalid
	}
	var view View
	err = store.WithTx(ctx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := requireOwner(ctx, tx, session); err != nil {
			return err
		}
		now, err := service.now(ctx, tx)
		if err != nil {
			return err
		}
		existing, err := scanRow(tx.QueryRow(ctx, "SELECT "+rowColumns+" FROM audit_stream_destinations WHERE singleton FOR UPDATE"))
		found := err == nil
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		var revision *uuid.UUID
		var sealed endpointsecret.SealedValue
		secretReplaced := false
		switch {
		case input.Secret != "":
			id := uuid.New()
			revision = &id
			secretReplaced = true
			if sealed, err = service.cipher.Seal(ctx, id.String(), []byte(input.Secret)); err != nil {
				return ErrUnavailable
			}
		case found && existing.kind == input.Kind && existing.secretRevision != nil:
			revision = existing.secretRevision
			sealed = endpointsecret.SealedValue{DEKGeneration: uint32(*existing.secretGeneration), AADVersion: uint16(*existing.secretAAD), Nonce: existing.secretNonce, Ciphertext: existing.secretCiphertext, Tag: existing.secretTag} // #nosec G115 -- schema-bounded positive custody versions.
		case input.Kind == KindHTTPS:
			return ErrInvalid
		}
		var generation *int32
		var aad *int16
		var nonce, ciphertext, tag []byte
		if revision != nil {
			g, a := int32(sealed.DEKGeneration), int16(sealed.AADVersion) // #nosec G115 -- custody versions are small.
			generation, aad, nonce, ciphertext, tag = &g, &a, sealed.Nonce, sealed.Ciphertext, sealed.Tag
		}
		if !found {
			// Rows left by events whose transactions were still open when a previous
			// destination was removed are not this destination's to deliver.
			if _, err := tx.Exec(ctx, "DELETE FROM audit_stream_queue"); err != nil {
				return err
			}
			_, err = tx.Exec(ctx, `INSERT INTO audit_stream_destinations(kind,endpoint,secret_revision_id,secret_dek_generation,secret_aad_version,secret_nonce,secret_ciphertext,secret_tag,
				state,next_attempt_at,updated_by_user_id,created_at,updated_at)
				VALUES($1,$2,$3,$4,$5,$6,$7,$8,'active',$9,$10,$9,$9)`, string(input.Kind), input.Endpoint, revision, generation, aad, nonce, ciphertext, tag, now, actorID)
		} else {
			_, err = tx.Exec(ctx, `UPDATE audit_stream_destinations SET kind=$1,endpoint=$2,secret_revision_id=$3,secret_dek_generation=$4,secret_aad_version=$5,
				secret_nonce=$6,secret_ciphertext=$7,secret_tag=$8,consecutive_failures=0,next_attempt_at=$9,
				refused_batches=0,refused_event_id=NULL,refused_event_attempts=0,updated_by_user_id=$10,updated_at=$9 WHERE singleton`,
				string(input.Kind), input.Endpoint, revision, generation, aad, nonce, ciphertext, tag, now, actorID)
		}
		if err != nil {
			return err
		}
		if err := service.record(ctx, tx, audit.AuditStreamFact{Event: audit.AuditStreamConfigured, Actor: actorID, Kind: string(input.Kind), Host: endpointHost(input.Kind, input.Endpoint), Created: !found, SecretReplaced: secretReplaced}, now); err != nil {
			return err
		}
		current, err := scanRow(tx.QueryRow(ctx, "SELECT "+rowColumns+" FROM audit_stream_destinations WHERE singleton"))
		if err != nil {
			return err
		}
		view, err = service.project(ctx, tx, current)
		return err
	})
	return view, classify2(err)
}

// SetState pauses or resumes delivery and audits it. A paused stream keeps
// queueing, so a resume delivers everything that happened meanwhile. Before a
// pause takes effect the destination gets a final best-effort, bounded notice
// (the audit.stream.paused fact with whatever was already queued ahead of it),
// so the collector learns the feed stopped.
func (service *Service) SetState(ctx context.Context, actor string, state State) (View, error) {
	actorID, err := canonicalid.Read(actor)
	if err != nil || (state != StateActive && state != StatePaused) {
		return View{}, ErrInvalid
	}
	var view View
	var final *finalNotice
	err = store.WithTx(ctx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := auth.CheckAdmittedAgent(ctx, tx, actor, authz.AuditExport, true); err != nil {
			return err
		}
		now, err := service.now(ctx, tx)
		if err != nil {
			return err
		}
		current, err := scanRow(tx.QueryRow(ctx, "SELECT "+rowColumns+" FROM audit_stream_destinations WHERE singleton FOR UPDATE"))
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		before := current
		if _, err := tx.Exec(ctx, "UPDATE audit_stream_destinations SET state=$1,next_attempt_at=$2,updated_by_user_id=$3,updated_at=$2 WHERE singleton", string(state), now, actorID); err != nil {
			return err
		}
		event := audit.AuditStreamResumed
		if state == StatePaused {
			event = audit.AuditStreamPaused
		}
		if err := service.record(ctx, tx, audit.AuditStreamFact{Event: event, Actor: actorID, Kind: string(current.kind), Host: endpointHost(current.kind, current.endpoint)}, now); err != nil {
			return err
		}
		if state == StatePaused && before.state == StateActive {
			if final, err = service.collectFinal(ctx, tx, before, event, false, now); err != nil {
				return err
			}
		}
		current, err = scanRow(tx.QueryRow(ctx, "SELECT "+rowColumns+" FROM audit_stream_destinations WHERE singleton"))
		if err != nil {
			return err
		}
		view, err = service.project(ctx, tx, current)
		return err
	})
	if err != nil {
		return view, classify2(err)
	}
	if final != nil && service.sendFinal(ctx, final) {
		_ = store.WithTx(ctx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, "DELETE FROM audit_stream_queue WHERE seq = ANY($1)", final.seqs())
			return err
		})
		if refreshed, err := service.Get(ctx); err == nil {
			view = refreshed
		}
	}
	return view, nil
}

// Delete removes the destination, its sealed secret and the pending queue, and
// audits it. The destination first gets a final best-effort, bounded notice
// (the audit.stream.removed fact and what was queued ahead of it).
func (service *Service) Delete(ctx context.Context, actor string) error {
	actorID, err := canonicalid.Read(actor)
	if err != nil {
		return ErrInvalid
	}
	var final *finalNotice
	err = store.WithTx(ctx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := auth.CheckAdmittedAgent(ctx, tx, actor, authz.AuditExport, true); err != nil {
			return err
		}
		current, err := scanRow(tx.QueryRow(ctx, "SELECT "+rowColumns+" FROM audit_stream_destinations WHERE singleton FOR UPDATE"))
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		now, err := service.now(ctx, tx)
		if err != nil {
			return err
		}
		if err := service.record(ctx, tx, audit.AuditStreamFact{Event: audit.AuditStreamRemoved, Actor: actorID, Kind: string(current.kind), Host: endpointHost(current.kind, current.endpoint)}, now); err != nil {
			return err
		}
		if current.state == StateActive {
			if final, err = service.collectFinal(ctx, tx, current, audit.AuditStreamRemoved, true, now); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, "DELETE FROM audit_stream_destinations WHERE singleton"); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, "DELETE FROM audit_stream_queue")
		return err
	})
	if err != nil {
		return classify2(err)
	}
	if final != nil {
		service.sendFinal(ctx, final)
	}
	return nil
}

// finalNotice is the last batch for a destination that is about to stop
// receiving: a contiguous prefix of its queue, up to and including the audit
// fact that stops it when that fits. It is never a selection from further back,
// so a pause cannot reorder queued events on resume.
type finalNotice struct {
	destination row
	events      []eventRow
	removing    bool
	stoppedAt   time.Time
	// remaining queued rows behind the prefix, and the span they cover.
	remaining     int
	remainingFrom *time.Time
	remainingTo   *time.Time
}

func (notice *finalNotice) seqs() []int64 {
	seqs := make([]int64, 0, len(notice.events))
	for _, event := range notice.events {
		seqs = append(seqs, event.seq)
	}
	return seqs
}

// finalNoticeBatches bounds a final notice to this many batches of events.
const finalNoticeBatches = 5

func (service *Service) collectFinal(ctx context.Context, tx pgx.Tx, destination row, stop audit.FoundationEventName, removing bool, now time.Time) (*finalNotice, error) {
	var stopSeq *int64
	if err := tx.QueryRow(ctx, "SELECT max(queued.seq) FROM audit_stream_queue queued JOIN audit_events event ON event.id = queued.event_id WHERE event.event_type = $1", string(stop)).Scan(&stopSeq); err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, `SELECT queued.seq,event.id,event.event_type,event.actor_user_id::text,event.actor_device_id::text,event.subject_id::text,event.occurred_at,event.data
		FROM audit_stream_queue queued JOIN audit_events event ON event.id = queued.event_id
		WHERE ($1::bigint IS NULL OR queued.seq <= $1) ORDER BY queued.seq LIMIT $2`, stopSeq, service.settings.BatchEvents*finalNoticeBatches)
	if err != nil {
		return nil, err
	}
	notice := &finalNotice{destination: destination, removing: removing, stoppedAt: now}
	for rows.Next() {
		var event eventRow
		if err := rows.Scan(&event.seq, &event.id, &event.eventType, &event.actorUser, &event.actorDevice, &event.subject, &event.occurredAt, &event.data); err != nil {
			rows.Close()
			return nil, err
		}
		notice.events = append(notice.events, event)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	var last int64
	if n := len(notice.events); n > 0 {
		last = notice.events[n-1].seq
	}
	if err := tx.QueryRow(ctx, "SELECT count(*), min(occurred_at), max(occurred_at) FROM audit_stream_queue WHERE seq > $1", last).Scan(&notice.remaining, &notice.remainingFrom, &notice.remainingTo); err != nil {
		return nil, err
	}
	return notice, nil
}

// sendFinal makes one bounded attempt (the sender's own request timeout) and
// reports whether the destination accepted it. It never retries and its failure
// changes nothing. The notice of a removal also says how many queued events the
// removal discards, so the collector knows the feed has a hole.
func (service *Service) sendFinal(ctx context.Context, notice *finalNotice) bool {
	destination := notice.destination
	records, kept, err := service.encode(notice.events, destination)
	if err != nil {
		return false
	}
	if notice.removing {
		// Settle the count against the final prefix. Reserving room for the
		// marker can only shorten that prefix on each pass.
		for {
			dropped := notice.remaining + len(notice.events) - kept
			if dropped == 0 {
				break
			}
			from, to := notice.remainingFrom, notice.remainingTo
			for _, event := range notice.events[kept:] {
				at := event.occurredAt
				if from == nil || at.Before(*from) {
					from = &at
				}
				if to == nil || at.After(*to) {
					to = &at
				}
			}
			destination.finalDropped = dropped
			if from != nil && to != nil {
				destination.gapFrom, destination.gapTo, destination.gapDetectedAt, destination.gapReported = from, to, &notice.stoppedAt, false
				destination.gapSkipped = nil
			}
			prefix := kept
			if records, kept, err = service.encode(notice.events[:prefix], destination); err != nil {
				return false
			}
			if kept == prefix {
				break
			}
		}
	}
	if len(records) == 0 || (!notice.removing && kept == 0) {
		return false
	}
	secret, code := service.openSecret(ctx, destination)
	if code != nil {
		return false
	}
	defer clear(secret)
	if err := service.sender.Send(ctx, Target{Kind: destination.kind, Endpoint: destination.endpoint}, secret, records); err != nil {
		return false
	}
	notice.events = notice.events[:kept]
	return true
}

func (service *Service) record(ctx context.Context, tx pgx.Tx, fact audit.AuditStreamFact, now time.Time) error {
	fact.At = now.UTC().Truncate(time.Microsecond)
	entry, err := audit.NewAuditStreamChanged(fact)
	if err != nil {
		return err
	}
	return service.audit.Append(ctx, tx, entry)
}

// Recheck the Owner or Admin inside the transaction that seals the secret.
func requireOwner(ctx context.Context, tx pgx.Tx, session auth.Session) error {
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return ErrUnavailable
	}
	if err := auth.RequireActorAdministrative(ctx, tx, session, now, auth.StepUp); err != nil {
		if errors.Is(err, auth.ErrSessionUnavailable) {
			if session.AgentGrant != nil {
				return err
			}
			return ErrStepUpRequired
		}
		return ErrUnavailable
	}
	return nil
}

// endpointParts is the part of an endpoint a read or an audit record may carry:
// the host (and port). The path of an HTTPS endpoint can carry a token, so like
// the secret it is write-only: a read says only whether one is set.
func endpointParts(kind Kind, endpoint string) (host string, hasPath bool) {
	if kind == KindHTTPS {
		parsed, err := url.Parse(endpoint)
		if err != nil {
			return "unknown", false
		}
		return parsed.Host, parsed.Path != "" && parsed.Path != "/"
	}
	return endpoint, false
}

func endpointHost(kind Kind, endpoint string) string {
	host, _ := endpointParts(kind, endpoint)
	return host
}

// Outcome is what one delivery attempt did.
type Outcome struct {
	// Delivered is the number of events the destination accepted.
	Delivered int
	// More is true when a full batch was sent, so the next attempt should not wait.
	More bool
	// Failure is set when the attempt failed (the queue did not move).
	Failure *FailureCode
	// Idle is true when there was nothing to do (not configured, paused,
	// waiting out a backoff, or nothing queued).
	Idle bool
}

type eventRow struct {
	seq                    int64
	id                     uuid.UUID
	eventType              string
	actorUser, actorDevice *string
	subject                *string
	occurredAt             time.Time
	data                   json.RawMessage
}

// DeliverOnce makes one delivery attempt. The destination row stays locked for
// the attempt, so two server instances never send the same batch at once.
func (service *Service) DeliverOnce(ctx context.Context) (Outcome, error) {
	var outcome Outcome
	err := store.WithTx(ctx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		// The sender runs while this transaction holds its pool connection; a
		// policy that reads settings takes the transaction from the context
		// rather than a second connection from the same pool.
		ctx := ContextWithTx(ctx, tx)
		now, err := service.now(ctx, tx)
		if err != nil {
			return err
		}
		current, err := scanRow(tx.QueryRow(ctx, "SELECT "+rowColumns+" FROM audit_stream_destinations WHERE singleton FOR UPDATE SKIP LOCKED"))
		if errors.Is(err, pgx.ErrNoRows) {
			outcome.Idle = true
			return nil
		}
		if err != nil {
			return err
		}
		// Retention does not wait for a paused or backing-off destination, so the
		// loss sweep runs on every pass.
		if err := service.recordGap(ctx, tx, &current, now); err != nil {
			return err
		}
		if current.state != StateActive || now.Before(current.nextAttemptAt) {
			outcome.Idle = true
			return nil
		}
		events, err := service.readEvents(ctx, tx)
		if err != nil {
			return err
		}
		isolated := false
		if len(events) > 0 {
			if current.refusedEvent != nil && *current.refusedEvent != events[0].id {
				// Evidence about an event that is no longer the queue head is stale.
				if _, err := tx.Exec(ctx, "UPDATE audit_stream_destinations SET refused_event_id=NULL,refused_event_attempts=0 WHERE singleton"); err != nil {
					return err
				}
				current.refusedEvent, current.refusedEventAttempts = nil, 0
			}
			if int(current.refusedBatches) >= service.limits.IsolateAfterRefusals {
				if current.refusedEvent != nil && int(current.refusedEventAttempts) >= service.limits.SkipAfterRefusals && len(events) >= 2 {
					// The head, sent on its own, has been refused over and over. Skip
					// it only once something behind it is accepted: a destination that
					// refuses everything must never drain the queue into a gap.
					probe, kept, err := service.encode(events[1:2], current)
					if err != nil {
						return err
					}
					if code := service.send(ctx, current, probe); code != nil {
						outcome.Failure = code
						return service.recordFailure(ctx, tx, current, now, *code, current.refusedBatches, current.refusedEvent, current.refusedEventAttempts)
					}
					if kept == 0 {
						// The marker has its own receipt. Keep the refusal evidence for the next attempt.
						_, err := tx.Exec(ctx, `UPDATE audit_stream_destinations SET last_failure_at=NULL,last_failure_code=NULL,
							consecutive_failures=0,next_attempt_at=$1,gap_reported=true WHERE singleton`, now)
						outcome.More = true
						return err
					}
					if _, err := tx.Exec(ctx, "DELETE FROM audit_stream_queue WHERE seq = $1", events[1].seq); err != nil {
						return err
					}
					if _, err := tx.Exec(ctx, "UPDATE audit_stream_destinations SET last_delivered_event_id=$1,last_delivered_at=$2 WHERE singleton", events[1].id, now); err != nil {
						return err
					}
					if err := service.skipEvent(ctx, tx, &current, events[0], now); err != nil {
						return err
					}
					outcome.Delivered, outcome.More = 1, true
					return nil
				}
				// Otherwise keep trying the head alone: with nothing behind it to
				// prove the destination accepts anything, it stays blocked and the
				// destination is reported as refusing.
				events, isolated = events[:1], true
			}
		}
		records, kept, err := service.encode(events, current)
		if err != nil {
			return err
		}
		if len(records) == 0 {
			outcome.Idle = true
			return nil
		}
		if code := service.send(ctx, current, records); code != nil {
			outcome.Failure = code
			batches, refusedEvent, attempts := current.refusedBatches, current.refusedEvent, current.refusedEventAttempts
			if *code == FailureRefused || *code == FailureTooLarge {
				switch {
				case !isolated:
					batches++
				case refusedEvent != nil && *refusedEvent == events[0].id:
					attempts++
				default:
					head := events[0].id
					refusedEvent, attempts = &head, 1
				}
			}
			return service.recordFailure(ctx, tx, current, now, *code, batches, refusedEvent, attempts)
		}
		exhausted := len(events) < service.settings.BatchEvents && kept == len(events)
		next := now
		if exhausted {
			next = now.Add(service.settings.PollInterval)
		}
		if kept > 0 {
			seqs := make([]int64, 0, kept)
			for _, event := range events[:kept] {
				seqs = append(seqs, event.seq)
			}
			if _, err := tx.Exec(ctx, "DELETE FROM audit_stream_queue WHERE seq = ANY($1)", seqs); err != nil {
				return err
			}
			last := events[kept-1]
			if _, err := tx.Exec(ctx, "UPDATE audit_stream_destinations SET last_delivered_event_id=$1,last_delivered_at=$2 WHERE singleton", last.id, now); err != nil {
				return err
			}
		}
		_, err = tx.Exec(ctx, `UPDATE audit_stream_destinations SET last_failure_at=NULL,last_failure_code=NULL,consecutive_failures=0,next_attempt_at=$1,gap_reported=true,
			refused_batches=0,refused_event_id=NULL,refused_event_attempts=0 WHERE singleton`, next)
		outcome.Delivered = kept
		outcome.More = !exhausted
		outcome.Idle = kept == 0
		return err
	})
	if err != nil {
		return Outcome{}, ErrUnavailable
	}
	return outcome, nil
}

// send opens the secret and delivers records. It returns the closed failure
// code, or nil when the destination accepted them.
func (service *Service) send(ctx context.Context, current row, records []Record) *FailureCode {
	secret, code := service.openSecret(ctx, current)
	if code != nil {
		return code
	}
	sendErr := service.sender.Send(ctx, Target{Kind: current.kind, Endpoint: current.endpoint}, secret, records)
	clear(secret)
	if sendErr == nil {
		return nil
	}
	var typed *SendError
	failed := FailureUnreachable
	if errors.As(sendErr, &typed) {
		failed = typed.Code
	}
	return &failed
}

func (service *Service) recordFailure(ctx context.Context, tx pgx.Tx, current row, now time.Time, code FailureCode, batches int32, refusedEvent *uuid.UUID, attempts int32) error {
	failures := current.consecutiveFailures + 1
	_, err := tx.Exec(ctx, `UPDATE audit_stream_destinations SET last_failure_at=$1,last_failure_code=$2,consecutive_failures=$3,next_attempt_at=$4,
		refused_batches=$5,refused_event_id=$6,refused_event_attempts=$7 WHERE singleton`,
		now, string(code), failures, now.Add(service.backoff(int(failures))), batches, refusedEvent, attempts)
	return err
}

// recordGap drops queue rows whose audit event was deleted by retention before
// it could be delivered, and records the span they covered. A gap not yet
// reported to the destination is widened, not replaced.
func (service *Service) recordGap(ctx context.Context, tx pgx.Tx, current *row, now time.Time) error {
	var dropped int
	var from, to *time.Time
	// Retention deletes the oldest events first, so the loss is at the head of
	// the queue: each pass looks only at its first sweepRows rows, which keeps
	// the work bounded however long the queue is.
	err := tx.QueryRow(ctx, `WITH head AS (SELECT seq, event_id FROM audit_stream_queue ORDER BY seq LIMIT $1),
		gone AS (DELETE FROM audit_stream_queue queued USING head WHERE queued.seq = head.seq
			AND NOT EXISTS (SELECT 1 FROM audit_events event WHERE event.id = head.event_id) RETURNING queued.occurred_at)
		SELECT count(*), min(occurred_at), max(occurred_at) FROM gone`, sweepRows).Scan(&dropped, &from, &to)
	if err != nil || dropped == 0 {
		return err
	}
	return service.widenGap(ctx, tx, current, *from, *to, nil, now)
}

// sweepRows bounds one retention-loss sweep.
const sweepRows = 1000

// skipEvent drops one event the destination keeps refusing, and records it in
// the gap so the next marker line is its skip receipt.
func (service *Service) skipEvent(ctx context.Context, tx pgx.Tx, current *row, event eventRow, now time.Time) error {
	if _, err := tx.Exec(ctx, "DELETE FROM audit_stream_queue WHERE seq = $1", event.seq); err != nil {
		return err
	}
	if err := service.widenGap(ctx, tx, current, event.occurredAt, event.occurredAt, []string{event.id.String()}, now); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, "UPDATE audit_stream_destinations SET consecutive_failures=0,next_attempt_at=$1,refused_batches=0,refused_event_id=NULL,refused_event_attempts=0 WHERE singleton", now)
	return err
}

// widenGap records lost events in the gap. A gap not yet reported to the
// destination is widened (and keeps its detection time and skip list).
func (service *Service) widenGap(ctx context.Context, tx pgx.Tx, current *row, from, to time.Time, skipped []string, now time.Time) error {
	detected := now
	ids := append([]string{}, skipped...)
	if current.gapFrom != nil && !current.gapReported {
		if current.gapFrom.Before(from) {
			from = *current.gapFrom
		}
		if current.gapTo.After(to) {
			to = *current.gapTo
		}
		detected = *current.gapDetectedAt
		ids = append(append([]string{}, current.gapSkipped...), ids...)
	}
	if len(ids) > 100 {
		ids = ids[:100]
	}
	if _, err := tx.Exec(ctx, "UPDATE audit_stream_destinations SET gap_from=$1,gap_to=$2,gap_detected_at=$3,gap_reported=false,gap_skipped_event_ids=$4::uuid[] WHERE singleton", from, to, detected, ids); err != nil {
		return err
	}
	current.gapFrom, current.gapTo, current.gapDetectedAt, current.gapReported, current.gapSkipped = &from, &to, &detected, false, ids
	return nil
}

func (service *Service) readEvents(ctx context.Context, tx pgx.Tx) ([]eventRow, error) {
	rows, err := tx.Query(ctx, `SELECT queued.seq,event.id,event.event_type,event.actor_user_id::text,event.actor_device_id::text,event.subject_id::text,event.occurred_at,event.data
		FROM audit_stream_queue queued JOIN audit_events event ON event.id = queued.event_id ORDER BY queued.seq LIMIT $1`, service.settings.BatchEvents)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var events []eventRow
	for rows.Next() {
		var event eventRow
		if err := rows.Scan(&event.seq, &event.id, &event.eventType, &event.actorUser, &event.actorDevice, &event.subject, &event.occurredAt, &event.data); err != nil {
			return nil, err
		}
		events = append(events, event)
	}
	return events, rows.Err()
}

// encode renders events, in order, until the byte bound. kept is how many
// events fit. An unreported gap goes first as a marker record.
func (service *Service) encode(events []eventRow, current row) (records []Record, kept int, err error) {
	if current.gapFrom != nil && !current.gapReported {
		marker, err := json.Marshal(map[string]any{
			"eventType": "audit-stream.gap", "occurredAt": current.gapDetectedAt.UTC().Format(time.RFC3339Nano),
			"data": gapData(current),
		})
		if err != nil {
			return nil, 0, err
		}
		records = append(records, Record{EventType: "audit-stream.gap", OccurredAt: *current.gapDetectedAt, JSON: marker})
	}
	size := 0
	for _, record := range records {
		size += len(record.JSON) + 1
	}
	for _, event := range events {
		line, err := json.Marshal(struct {
			ID            string          `json:"id"`
			EventType     string          `json:"eventType"`
			ActorUserID   *string         `json:"actorUserId"`
			ActorDeviceID *string         `json:"actorDeviceId"`
			SubjectID     *string         `json:"subjectId"`
			OccurredAt    string          `json:"occurredAt"`
			Data          json.RawMessage `json:"data"`
		}{event.id.String(), event.eventType, event.actorUser, event.actorDevice, event.subject, event.occurredAt.UTC().Format(time.RFC3339Nano), auditexport.Redact(event.data)})
		if err != nil {
			return nil, 0, err
		}
		// An oversized event can exceed the bound only in an otherwise empty batch.
		if len(records) > 0 && size+len(line)+1 > service.settings.MaximumBatchBytes {
			break
		}
		size += len(line) + 1
		records = append(records, Record{ID: event.id.String(), EventType: event.eventType, OccurredAt: event.occurredAt, JSON: line})
		kept++
	}
	return records, kept, nil
}

func (service *Service) openSecret(ctx context.Context, current row) ([]byte, *FailureCode) {
	if current.secretRevision == nil {
		return nil, nil
	}
	secret, err := service.cipher.Open(ctx, current.secretRevision.String(), endpointsecret.SealedValue{
		DEKGeneration: uint32(*current.secretGeneration), AADVersion: uint16(*current.secretAAD), Nonce: current.secretNonce, Ciphertext: current.secretCiphertext, Tag: current.secretTag, // #nosec G115 -- schema-bounded positive custody versions.
	})
	if err != nil {
		code := FailureSecretUnavailable
		return nil, &code
	}
	return secret, nil
}

// backoff is RetryBase doubled per consecutive failure, capped at RetryMax,
// with jitter so many instances do not retry in step.
func (service *Service) backoff(failures int) time.Duration {
	delay := service.settings.RetryBase
	for step := 1; step < failures && delay < service.settings.RetryMax; step++ {
		delay *= 2
	}
	if delay > service.settings.RetryMax {
		delay = service.settings.RetryMax
	}
	delay = time.Duration(float64(delay) * service.jitter())
	return min(delay, service.settings.RetryMax)
}

// Run delivers until ctx ends. It is its own worker: it never waits on the
// outbox or any other queue, so a busy outbox cannot starve the stream. A full
// batch is followed at once; otherwise it waits PollInterval. onError (may be
// nil) is told of an attempt that could not run; the destination's own state
// reports delivery failures.
func (service *Service) Run(ctx context.Context, onError func()) {
	for ctx.Err() == nil {
		outcome, err := service.DeliverOnce(ctx)
		if err != nil && onError != nil && ctx.Err() == nil {
			onError()
		}
		if err == nil && outcome.More {
			continue
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(service.settings.PollInterval):
		}
	}
}

func gapData(current row) map[string]any {
	data := map[string]any{"from": current.gapFrom.UTC().Format(time.RFC3339Nano), "to": current.gapTo.UTC().Format(time.RFC3339Nano)}
	if len(current.gapSkipped) > 0 {
		data["reason"] = "refused"
		data["skippedEventIds"] = current.gapSkipped
	}
	if current.finalDropped > 0 {
		data["reason"] = "removed"
		data["droppedEvents"] = current.finalDropped
	}
	return data
}

// cryptoJitter returns a factor in [0.5, 1.5) from the system's secure source,
// so retries from many instances do not move in step.
func cryptoJitter() float64 {
	var raw [8]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return 1
	}
	return 0.5 + float64(binary.BigEndian.Uint64(raw[:])>>11)/float64(1<<53)
}
