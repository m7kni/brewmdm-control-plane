package notification

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	emaillimits "github.com/m7kni/brewmdm-protocol/go/email"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/email"
	"github.com/m7kni/brewmdm-control-plane/internal/endpointsecret"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

var (
	ErrInvalid     = errors.New("notification input is invalid")
	ErrForbidden   = errors.New("notification forbidden")
	ErrUnavailable = errors.New("notification unavailable")
)

type Event struct {
	EventType   EventType `json:"eventType"`
	DisplayName string    `json:"displayName"`
}
type SinkInput struct {
	Kind              string   `json:"kind"`
	DestinationSource string   `json:"destinationSource"`
	Host              string   `json:"host"`
	URL               string   `json:"url"`
	SigningKey        string   `json:"signingKey"`
	Recipient         string   `json:"recipient"`
	Recipients        []string `json:"recipients,omitempty"`
}
type SinkView struct {
	ID                string     `json:"id"`
	Kind              string     `json:"kind"`
	DestinationSource string     `json:"destinationSource"`
	Destination       string     `json:"destination"`
	Host              string     `json:"host"`
	CreatedAt         time.Time  `json:"createdAt"`
	LastSuccessAt     *time.Time `json:"lastSuccessAt"`
	LastFailureAt     *time.Time `json:"lastFailureAt"`
	PausedAt          *time.Time `json:"pausedAt"`
	// ConsecutiveFailures counts deliveries that exhausted their retries since
	// the last success; the sink pauses after sustained failure, by the bounds
	// in the notification limits manifest.
	ConsecutiveFailures int `json:"consecutiveFailures"`
	// DroppedWhilePaused counts events skipped since the sink paused; they are
	// not replayed on resume.
	DroppedWhilePaused int `json:"droppedWhilePaused"`
}
type SubscriptionInput struct {
	SinkID    string    `json:"sinkId"`
	EventType EventType `json:"eventType"`
	GroupIDs  []string  `json:"groupIds,omitempty"`
}
type BatchSubscriptionInput struct {
	SinkID     string      `json:"sinkId"`
	EventTypes []EventType `json:"eventTypes"`
	GroupIDs   []string    `json:"groupIds,omitempty"`
}
type SubscriptionView struct {
	ID          string    `json:"id"`
	SinkID      string    `json:"sinkId"`
	EventType   EventType `json:"eventType"`
	GroupScoped bool      `json:"groupScoped"`
	GroupIDs    []string  `json:"groupIds"`
	CreatedAt   time.Time `json:"createdAt"`
}
type DeliveryView struct {
	ID             string     `json:"id"`
	SubscriptionID string     `json:"subscriptionId"`
	EventRecordID  string     `json:"eventRecordId"`
	CreatedAt      time.Time  `json:"createdAt"`
	DeliveredAt    *time.Time `json:"deliveredAt"`
	FailedAt       *time.Time `json:"failedAt"`
}
type Service struct {
	pool   *pgxpool.Pool
	cipher endpointsecret.Cipher
	tester SinkTester
}

func NewService(pool *pgxpool.Pool, cipher endpointsecret.Cipher) (*Service, error) {
	if pool == nil || cipher == nil {
		return nil, ErrUnavailable
	}
	return &Service{pool: pool, cipher: cipher}, nil
}

// SetSinkTester completes the runtime composition after the dispatcher has
// been constructed. Startup calls it once, before the HTTP server is exposed.
func (s *Service) SetSinkTester(tester SinkTester) error {
	if s == nil || tester == nil || s.tester != nil {
		return ErrInvalid
	}
	s.tester = tester
	return nil
}
func (s *Service) authorize(ctx context.Context, tx pgx.Tx, session auth.Session, write bool) error {
	if session.AgentGrant != nil {
		if err := auth.RequireAgentGrant(ctx, tx, session, authz.NotificationsManage, write); err != nil {
			return ErrForbidden
		}
		return nil
	}
	u, e := canonicalid.Read(session.UserID)
	if e != nil || session.Scope != auth.GeneralSession {
		return ErrForbidden
	}
	sid, e := canonicalid.Read(session.ID)
	if e != nil {
		return ErrForbidden
	}
	now, e := store.DatabaseNow(ctx, tx)
	if e != nil {
		return ErrUnavailable
	}
	if write {
		e = auth.RequireSessionCapability(ctx, tx, u, sid, now, authz.NotificationsManage)
	} else {
		e = auth.RequireSessionCapabilityRead(ctx, tx, u, sid, now, authz.NotificationsManage)
	}
	if e != nil {
		return ErrForbidden
	}
	return nil
}

// authorizeWrite is the notification write authority. A write that sets or
// replaces a sealed webhook or Slack URL or a webhook signing key is a secret
// write, so it is step-up for a browser session (#1550); every other write
// (an email recipient, a service-configured destination, delete, subscribe,
// test) stays routine.
func (s *Service) authorizeWrite(ctx context.Context, tx pgx.Tx, session auth.Session, setsSecret bool) error {
	if err := s.authorize(ctx, tx, session, true); err != nil {
		return err
	}
	if !setsSecret || session.AgentGrant != nil {
		return nil
	}
	u, userErr := canonicalid.Read(session.UserID)
	sid, sessionErr := canonicalid.Read(session.ID)
	if userErr != nil || sessionErr != nil {
		return ErrForbidden
	}
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return ErrUnavailable
	}
	if err := auth.RequireFreshGeneralSession(ctx, tx, u, sid, now); err != nil {
		if errors.Is(err, auth.ErrSessionUnavailable) {
			return ErrForbidden
		}
		return ErrUnavailable
	}
	return nil
}

// linkAgentEffect follows a notification audit insert: it links the sink or
// subscription to an admitted agent use in the same transaction. Each audit
// INSERT stays a literal at its call site so its query metadata is generated.
func linkAgentEffect(ctx context.Context, tx pgx.Tx, insertErr error, subject uuid.UUID) error {
	if insertErr != nil {
		return insertErr
	}
	return auth.RecordAgentResource(ctx, tx, subject.String())
}

func (s *Service) Events(ctx context.Context, session auth.Session) ([]Event, error) {
	var result []Event
	err := store.WithTx(ctx, s.pool, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if e := s.authorize(ctx, tx, session, false); e != nil {
			return e
		}
		rows, e := tx.Query(ctx, "SELECT event_type,display_name FROM notification_event_catalogue ORDER BY event_type")
		if e != nil {
			return e
		}
		defer rows.Close()
		for rows.Next() {
			var x Event
			if e = rows.Scan(&x.EventType, &x.DisplayName); e != nil {
				return e
			}
			if !KnownEvent(x.EventType) {
				continue
			}
			result = append(result, x)
		}
		return rows.Err()
	})
	return result, err
}
func (s *Service) CreateSink(ctx context.Context, session auth.Session, in SinkInput) (SinkView, error) {
	if !knownSinkKind(in.Kind) {
		return SinkView{}, ErrInvalid
	}
	if in.DestinationSource == "" {
		in.DestinationSource = "sealed"
	}
	if in.DestinationSource != "sealed" {
		return SinkView{}, ErrInvalid
	}
	if in.Kind == "email" {
		return s.createEmailSink(ctx, session, in)
	}
	if in.Host != "" || in.Recipient != "" || len(in.Recipients) > 0 {
		return SinkView{}, ErrInvalid
	}
	target, e := url.Parse(in.URL)
	if e != nil || target.Scheme != "https" || target.Hostname() == "" || target.User != nil || (target.RawQuery != "" && in.Kind != "teams") || target.Fragment != "" {
		return SinkView{}, ErrInvalid
	}
	if (in.Kind == "webhook" && in.SigningKey == "") || (in.Kind == "teams" && in.SigningKey != "") {
		return SinkView{}, ErrInvalid
	}
	id, urlRev := uuid.New(), uuid.New()
	// keyRev stays uuid.Nil for slack so every signing-key column persists NULL.
	var keyRev uuid.UUID
	sealedURL, e := s.cipher.Seal(ctx, urlRev.String(), []byte(in.URL))
	if e != nil {
		return SinkView{}, ErrUnavailable
	}
	defer clear(sealedURL.Ciphertext)
	var sealedKey endpointsecret.SealedValue
	if in.Kind == "webhook" {
		keyRev = uuid.New()
		sealedKey, e = s.cipher.Seal(ctx, keyRev.String(), []byte(in.SigningKey))
		if e != nil {
			return SinkView{}, ErrUnavailable
		}
		defer clear(sealedKey.Ciphertext)
	}
	var view SinkView
	e = store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if e := s.authorizeWrite(ctx, tx, session, true); e != nil {
			return e
		}
		now, e := store.DatabaseNow(ctx, tx)
		if e != nil {
			return e
		}
		actor, _ := canonicalid.Read(session.UserID)
		host := strings.ToLower(target.Hostname())
		if _, e = tx.Exec(ctx, "INSERT INTO notification_allowed_hosts(host,created_by_user_id,created_at) VALUES($1,$2,$3) ON CONFLICT DO NOTHING", host, actor, now); e != nil {
			return e
		}
		_, e = tx.Exec(ctx, "INSERT INTO notification_sinks(id,kind,host,endpoint_url_revision_id,endpoint_url_dek_generation,endpoint_url_aad_version,endpoint_url_nonce,endpoint_url_ciphertext,endpoint_url_tag,signing_key_revision_id,signing_key_dek_generation,signing_key_aad_version,signing_key_nonce,signing_key_ciphertext,signing_key_tag,created_by_user_id,created_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,NULLIF($10::uuid,'00000000-0000-0000-0000-000000000000'::uuid),NULLIF($11,0),NULLIF($12,0),NULLIF($13,''::bytea),NULLIF($14,''::bytea),NULLIF($15,''::bytea),$16,$17)", id, in.Kind, host, urlRev, sealedURL.DEKGeneration, sealedURL.AADVersion, sealedURL.Nonce, sealedURL.Ciphertext, sealedURL.Tag, keyRev, sealedKey.DEKGeneration, sealedKey.AADVersion, sealedKey.Nonce, sealedKey.Ciphertext, sealedKey.Tag, actor, now)
		if e != nil {
			return e
		}
		_, e = tx.Exec(ctx, "INSERT INTO notification_audit_events(action,actor_user_id,sink_id,occurred_at) VALUES('sink-created',$1,$2,$3)", actor, id, now)
		e = linkAgentEffect(ctx, tx, e, id)
		view = SinkView{ID: id.String(), Kind: in.Kind, DestinationSource: "sealed", Destination: host, Host: host, CreatedAt: now}
		return e
	})
	return view, e
}

func (s *Service) createEmailSink(ctx context.Context, session auth.Session, in SinkInput) (SinkView, error) {
	if in.URL != "" || in.SigningKey != "" || in.Host != "" {
		return SinkView{}, ErrInvalid
	}
	recipients, err := parseEmailRecipients(in)
	if err != nil {
		return SinkView{}, ErrInvalid
	}
	id, revision := uuid.New(), uuid.New()
	sealed, err := s.cipher.Seal(ctx, revision.String(), []byte(encodeEmailRecipients(recipients)))
	if err != nil {
		return SinkView{}, ErrUnavailable
	}
	defer clear(sealed.Ciphertext)
	var view SinkView
	err = store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := s.authorize(ctx, tx, session, true); err != nil {
			return err
		}
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		actor, _ := canonicalid.Read(session.UserID)
		_, err = tx.Exec(ctx, `INSERT INTO notification_sinks(id,kind,email_recipient_revision_id,email_recipient_dek_generation,email_recipient_aad_version,email_recipient_nonce,email_recipient_ciphertext,email_recipient_tag,created_by_user_id,created_at) VALUES($1,'email',$2,$3,$4,$5,$6,$7,$8,$9)`, id, revision, sealed.DEKGeneration, sealed.AADVersion, sealed.Nonce, sealed.Ciphertext, sealed.Tag, actor, now)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, "INSERT INTO notification_audit_events(action,actor_user_id,sink_id,occurred_at) VALUES('sink-created',$1,$2,$3)", actor, id, now)
		err = linkAgentEffect(ctx, tx, err, id)
		view = SinkView{ID: id.String(), Kind: "email", DestinationSource: "sealed", Destination: maskRecipients(recipients), CreatedAt: now}
		return err
	})
	return view, err
}

func parseEmailRecipients(in SinkInput) ([]string, error) {
	if len(in.Recipients) > 0 && strings.TrimSpace(in.Recipient) != "" {
		return nil, ErrInvalid
	}
	var raw []string
	if len(in.Recipients) > 0 {
		raw = in.Recipients
	} else {
		trimmed := strings.TrimSpace(in.Recipient)
		if trimmed == "" {
			return nil, ErrInvalid
		}
		normalized := strings.NewReplacer("\r\n", ",", "\n", ",", "\r", ",", ";", ",").Replace(trimmed)
		raw = strings.Split(normalized, ",")
	}
	seen := make(map[string]struct{}, len(raw))
	recipients := make([]string, 0, len(raw))
	for _, entry := range raw {
		candidate := strings.TrimSpace(entry)
		if candidate == "" {
			return nil, ErrInvalid
		}
		canonical, err := email.CanonicalRecipient(candidate)
		if err != nil {
			return nil, ErrInvalid
		}
		if _, duplicate := seen[canonical]; duplicate {
			continue
		}
		seen[canonical] = struct{}{}
		recipients = append(recipients, canonical)
	}
	if len(recipients) == 0 || uint64(len(recipients)) > emaillimits.EmailV1SmtpMaximumRecipientsPerSession {
		return nil, ErrInvalid
	}
	return recipients, nil
}

func encodeEmailRecipients(recipients []string) string {
	return strings.Join(recipients, ",")
}

func openEmailRecipients(raw []byte) ([]string, error) {
	text := strings.TrimSpace(string(raw))
	if text == "" {
		return nil, ErrUnavailable
	}
	parts := strings.Split(text, ",")
	seen := make(map[string]struct{}, len(parts))
	recipients := make([]string, 0, len(parts))
	for _, part := range parts {
		canonical, err := email.CanonicalRecipient(strings.TrimSpace(part))
		if err != nil {
			return nil, ErrUnavailable
		}
		if _, duplicate := seen[canonical]; duplicate {
			continue
		}
		seen[canonical] = struct{}{}
		recipients = append(recipients, canonical)
	}
	if len(recipients) == 0 || uint64(len(recipients)) > emaillimits.EmailV1SmtpMaximumRecipientsPerSession {
		return nil, ErrUnavailable
	}
	return recipients, nil
}

func (s *Service) Subscribe(ctx context.Context, session auth.Session, in SubscriptionInput) (SubscriptionView, error) {
	views, err := s.SubscribeBatch(ctx, session, BatchSubscriptionInput{
		SinkID:     in.SinkID,
		EventTypes: []EventType{in.EventType},
		GroupIDs:   in.GroupIDs,
	})
	if err != nil {
		return SubscriptionView{}, err
	}
	return views[0], nil
}

func (s *Service) SubscribeBatch(ctx context.Context, session auth.Session, in BatchSubscriptionInput) ([]SubscriptionView, error) {
	sink, err := canonicalid.Read(in.SinkID)
	if err != nil || len(in.EventTypes) == 0 {
		return nil, ErrInvalid
	}
	events := make([]EventType, 0, len(in.EventTypes))
	seenEvents := make(map[EventType]struct{}, len(in.EventTypes))
	for _, event := range in.EventTypes {
		if !KnownEvent(event) {
			return nil, ErrInvalid
		}
		if _, dup := seenEvents[event]; dup {
			continue
		}
		seenEvents[event] = struct{}{}
		events = append(events, event)
	}
	groupIDs, groupStrings, err := parseSubscriptionGroupIDs(in.GroupIDs)
	if err != nil {
		return nil, err
	}
	views := make([]SubscriptionView, 0, len(events))
	err = store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := s.authorize(ctx, tx, session, true); err != nil {
			return err
		}
		var sinkExists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM notification_sinks WHERE id=$1)`, sink).Scan(&sinkExists); err != nil {
			return err
		}
		if !sinkExists {
			return ErrInvalid
		}
		if err := verifyGroupsExist(ctx, tx, groupIDs); err != nil {
			return err
		}
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		actor, _ := canonicalid.Read(session.UserID)
		groupScoped := len(groupIDs) > 0
		for _, eventType := range events {
			id := uuid.New()
			if _, err := tx.Exec(ctx, "INSERT INTO notification_subscriptions(id,sink_id,event_type,group_scoped,created_by_user_id,created_at) VALUES($1,$2,$3,$4,$5,$6)", id, sink, string(eventType), groupScoped, actor, now); err != nil {
				var pgErr *pgconn.PgError
				if errors.As(err, &pgErr) && (pgErr.Code == "23505" || pgErr.Code == "23503") {
					return ErrInvalid
				}
				return err
			}
			if groupScoped {
				if _, err := tx.Exec(ctx, "INSERT INTO notification_subscription_groups(subscription_id,group_id) SELECT $1,unnest($2::uuid[])", id, groupIDs); err != nil {
					return err
				}
			}
			if _, err := tx.Exec(ctx, "INSERT INTO notification_audit_events(action,actor_user_id,subscription_id,occurred_at) VALUES('subscription-created',$1,$2,$3)", actor, id, now); err != nil {
				return err
			}
			views = append(views, SubscriptionView{
				ID:          id.String(),
				SinkID:      sink.String(),
				EventType:   eventType,
				GroupScoped: groupScoped,
				GroupIDs:    append([]string{}, groupStrings...),
				CreatedAt:   now,
			})
		}
		// A credential use holds one resource: the subscription, or for several
		// the sink they share.
		subject := sink
		if len(views) == 1 {
			subject = uuid.MustParse(views[0].ID)
		}
		return linkAgentEffect(ctx, tx, nil, subject)
	})
	if err != nil {
		return nil, err
	}
	return views, nil
}

func parseSubscriptionGroupIDs(raw []string) ([]uuid.UUID, []string, error) {
	if len(raw) == 0 {
		return nil, []string{}, nil
	}
	seen := make(map[uuid.UUID]struct{}, len(raw))
	ids := make([]uuid.UUID, 0, len(raw))
	stringsOut := make([]string, 0, len(raw))
	for _, value := range raw {
		parsed, err := canonicalid.Read(value)
		if err != nil {
			return nil, nil, ErrInvalid
		}
		if _, dup := seen[parsed]; dup {
			continue
		}
		seen[parsed] = struct{}{}
		ids = append(ids, parsed)
		stringsOut = append(stringsOut, parsed.String())
	}
	return ids, stringsOut, nil
}

func verifyGroupsExist(ctx context.Context, tx pgx.Tx, groupIDs []uuid.UUID) error {
	if len(groupIDs) == 0 {
		return nil
	}
	var count int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM device_groups WHERE id=ANY($1::uuid[])`, groupIDs).Scan(&count); err != nil {
		return err
	}
	if count != len(groupIDs) {
		return ErrInvalid
	}
	return nil
}

// Publish fans one durable event out to matching subscriptions in its own
// transaction. A unique delivery row is the coalescing key for one source
// record and subscription, so retries never create a second outbox intent.
func (s *Service) Publish(ctx context.Context, eventType EventType, eventRecordID string) error {
	record, err := canonicalid.Read(eventRecordID)
	if err != nil || !KnownEvent(eventType) {
		return ErrInvalid
	}
	return store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		return s.PublishInTx(ctx, tx, eventType, record.String())
	})
}

// PublishInTx fans one durable event out to matching subscriptions through the
// supplied transaction. It never commits or rolls back tx; the caller owns the
// transaction boundary so publication can share a source record's atomic
// write. Standalone callers should use Publish.
func (s *Service) PublishInTx(ctx context.Context, tx pgx.Tx, eventType EventType, eventRecordID string) error {
	if s == nil || tx == nil {
		return ErrUnavailable
	}
	record, err := canonicalid.Read(eventRecordID)
	if err != nil || !KnownEvent(eventType) {
		return ErrInvalid
	}
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return err
	}
	rows, err := tx.Query(ctx, "SELECT subscription.id, sink.paused_at IS NOT NULL, subscription.group_scoped FROM notification_subscriptions subscription JOIN notification_sinks sink ON sink.id=subscription.sink_id WHERE subscription.event_type=$1 ORDER BY subscription.id", string(eventType))
	if err != nil {
		return err
	}
	type matched struct {
		id          uuid.UUID
		paused      bool
		groupScoped bool
	}
	var subscriptions []matched
	for rows.Next() {
		var next matched
		if err = rows.Scan(&next.id, &next.paused, &next.groupScoped); err != nil {
			rows.Close()
			return err
		}
		subscriptions = append(subscriptions, next)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()
	var certificates map[uuid.UUID]bool
	if eventType == MDMDeviceCertificateExpiry {
		// The certificate pass publishes while it holds device locks, so this
		// takes a fixed number of statements.
		if certificates, err = certificateSubscriptionsInScope(ctx, tx, record); err != nil {
			return err
		}
	}
	var wanted, paused []uuid.UUID
	for _, match := range subscriptions {
		if match.groupScoped {
			inScope := certificates[match.id]
			if eventType != MDMDeviceCertificateExpiry {
				if inScope, err = subscriptionMatchesGroups(ctx, tx, match.id, record); err != nil {
					return err
				}
			}
			if !inScope {
				continue
			}
		}
		if match.paused {
			paused = append(paused, match.id)
			continue
		}
		wanted = append(wanted, match.id)
	}
	if len(wanted) == 0 && len(paused) == 0 {
		return nil
	}
	// Plain Publish callers have no subject record yet. Keep the original
	// occurrence time and any references on retries and deferred fan-out.
	if _, recorded, err := recordSubject(ctx, tx, eventType, record.String(), nil, nil, now); err != nil || !recorded {
		return err
	}
	if len(paused) > 0 {
		// A paused sink receives nothing, but the skipped event is recorded so
		// the loss is visible and countable on resume.
		if _, err := tx.Exec(ctx, `INSERT INTO notification_paused_drops(sink_id,event_record_id,dropped_at)
			SELECT sink_id,$2,clock_timestamp() FROM notification_subscriptions WHERE id=ANY($1::uuid[]) ON CONFLICT DO NOTHING`, paused, record); err != nil {
			return err
		}
	}
	if len(wanted) == 0 {
		return nil
	}
	// Serialize each subscription, by id, before charging the shared fleet
	// bucket. A retry of the same source event must coalesce without consuming
	// another unit of the fleet's egress allowance.
	tag, err := tx.Exec(ctx, `SELECT id FROM notification_subscriptions WHERE id=ANY($1::uuid[]) ORDER BY id FOR UPDATE`, wanted)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != int64(len(wanted)) {
		return pgx.ErrNoRows
	}
	rows, err = tx.Query(ctx, `SELECT subscription.id FROM notification_subscriptions subscription
		WHERE subscription.id=ANY($1::uuid[])
		AND NOT EXISTS (SELECT 1 FROM notification_deliveries d WHERE d.subscription_id=subscription.id AND d.event_record_id=$2)
		AND NOT EXISTS (SELECT 1 FROM notification_delivery_rate_drops d WHERE d.subscription_id=subscription.id AND d.event_record_id=$2)
		AND NOT EXISTS (SELECT 1 FROM notification_paused_drops d WHERE d.sink_id=subscription.sink_id AND d.event_record_id=$2)
		ORDER BY subscription.id`, wanted, record)
	if err != nil {
		return err
	}
	unrecorded, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil || len(unrecorded) == 0 {
		return err
	}
	intents := make([]deliveryIntent, len(unrecorded))
	for i, subscription := range unrecorded {
		intents[i] = deliveryIntent{event: eventType, subscription: subscription, record: record}
	}
	return queueDeliveries(ctx, tx, now, intents)
}

// enrolmentInGroup and enrolmentInGroupEnd surround an enrolment id to say
// whether it is in device group g, directly or through its verified agent
// device.
const (
	enrolmentInGroup    = `EXISTS (SELECT 1 FROM (SELECT `
	enrolmentInGroupEnd = ` AS id) AS target WHERE
		EXISTS (SELECT 1 FROM device_group_enrolment_memberships m WHERE m.group_id=g.id AND m.revision=g.current_revision AND m.enrolment_id=target.id)
		OR EXISTS (SELECT 1 FROM mdm_enrolments e
			JOIN mdm_agent_device_correlations c ON c.device_channel_id=e.device_channel_id AND c.status='verified'
			JOIN managed_endpoints endpoint ON endpoint.id=c.agent_device_id AND endpoint.status='active'
			JOIN device_group_memberships m ON m.group_id=g.id AND m.revision=g.current_revision AND m.endpoint_id=endpoint.id
			WHERE e.id=target.id
			  AND NOT EXISTS (SELECT 1 FROM mdm_agent_device_correlations other WHERE other.agent_device_id=endpoint.id AND other.id<>c.id AND other.status IN ('verified','high'))))`
)

func subscriptionMatchesGroups(ctx context.Context, tx pgx.Tx, subscriptionID, recordID uuid.UUID) (bool, error) {
	var hasGroups bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM notification_subscription_groups WHERE subscription_id=$1)`, subscriptionID).Scan(&hasGroups); err != nil {
		return false, err
	}
	if !hasGroups {
		return false, nil
	}
	var subjectKind, subjectID, relatedKind, relatedID *string
	err := tx.QueryRow(ctx, `SELECT subject_kind, subject_id::text, related_kind, related_id::text FROM notification_event_records WHERE id=$1`, recordID).Scan(
		&subjectKind, &subjectID, &relatedKind, &relatedID)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return false, err
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	var refs []Ref
	if subjectKind != nil && subjectID != nil {
		refs = append(refs, Ref{Kind: *subjectKind, ID: *subjectID})
	}
	if relatedKind != nil && relatedID != nil {
		refs = append(refs, Ref{Kind: *relatedKind, ID: *relatedID})
	}
	for _, ref := range refs {
		if ref.Kind == SubjectGroup {
			var matched bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM notification_subscription_groups WHERE subscription_id=$1 AND group_id=$2::uuid)`, subscriptionID, ref.ID).Scan(&matched); err != nil {
				return false, err
			}
			return matched, nil
		}
	}
	for _, ref := range refs {
		switch ref.Kind {
		case SubjectDevice:
			var matched bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(
				SELECT 1 FROM notification_subscription_groups sg
				JOIN device_groups g ON g.id=sg.group_id
				WHERE sg.subscription_id=$1 AND (
					EXISTS (SELECT 1 FROM device_group_memberships m WHERE m.group_id=g.id AND m.revision=g.current_revision AND m.endpoint_id=$2::uuid)
					OR EXISTS (SELECT 1 FROM mdm_agent_device_correlations c
						JOIN mdm_enrolments e ON e.device_channel_id=c.device_channel_id
						JOIN device_group_enrolment_memberships m ON m.group_id=g.id AND m.revision=g.current_revision AND m.enrolment_id=e.id
						WHERE c.agent_device_id=$2::uuid AND c.status='verified'
						  AND NOT EXISTS (SELECT 1 FROM mdm_agent_device_correlations other WHERE other.agent_device_id=c.agent_device_id AND other.id<>c.id AND other.status IN ('verified','high')))
				)
			)`, subscriptionID, ref.ID).Scan(&matched); err != nil {
				return false, err
			}
			if matched {
				return true, nil
			}
		case SubjectEnrolment:
			var matched bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(
				SELECT 1 FROM notification_subscription_groups sg
				JOIN device_groups g ON g.id=sg.group_id
				WHERE sg.subscription_id=$1 AND (`+enrolmentInGroup+`$2::uuid`+enrolmentInGroupEnd+`)
			)`, subscriptionID, ref.ID).Scan(&matched); err != nil {
				return false, err
			}
			if matched {
				return true, nil
			}
		}
	}
	return false, nil
}
