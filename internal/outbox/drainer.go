package outbox

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
)

var (
	ErrInvalidDrainerConfiguration = errors.New("outbox drainer configuration is invalid")
	ErrDispatcherUnavailable       = errors.New("outbox dispatcher is unavailable")
)

// Topic is the closed delivery vocabulary. Arbitrary database topics are never
// projected into a dispatcher or telemetry implementation.
type Topic string

const (
	TopicAuditEventRecorded            Topic = "audit.event-recorded"
	TopicReportDigestReady             Topic = "report.digest-ready"
	TopicNotificationDeliveryRequested Topic = "notification.delivery-requested"
	// TopicNotificationFanOutRequested publishes a durable event record to its subscriptions.
	TopicNotificationFanOutRequested Topic = "notification.fan-out-requested"
)

func (topic Topic) String() string {
	switch topic {
	case TopicAuditEventRecorded, TopicReportDigestReady, TopicNotificationDeliveryRequested, TopicNotificationFanOutRequested:
		return string(topic)
	default:
		return "unknown"
	}
}

// Delivery contains one strictly decoded outbox intent. ID is the stable
// idempotency key across every lease generation and retry.
type Delivery struct {
	ID                         string
	Topic                      Topic
	AuditEventID               string
	ReportDigestID             string
	NotificationSubscriptionID string
	NotificationEventRecordID  string
	Attempts                   int
}

// Dispatcher must make Delivery.ID idempotent. A successful dispatch can be
// retried after process loss before the delivered marker commits.
type Dispatcher interface {
	Dispatch(context.Context, Delivery) error
}

// DeliveryOutcome is the closed outbox telemetry vocabulary.
type DeliveryOutcome string

const (
	DeliveryClaimed        DeliveryOutcome = "claimed"
	DeliveryDelivered      DeliveryOutcome = "delivered"
	DeliveryDispatchFailed DeliveryOutcome = "dispatch-failed"
	DeliveryLeaseLost      DeliveryOutcome = "lease-lost"
	DeliveryCanceled       DeliveryOutcome = "canceled"
)

func (outcome DeliveryOutcome) String() string {
	switch outcome {
	case DeliveryClaimed, DeliveryDelivered, DeliveryDispatchFailed, DeliveryLeaseLost, DeliveryCanceled:
		return string(outcome)
	default:
		return "unknown"
	}
}

// DeliveryTelemetry deliberately excludes event identities and payloads.
type DeliveryTelemetry struct {
	topic   Topic
	outcome DeliveryOutcome
}

func (event DeliveryTelemetry) Topic() Topic             { return event.topic }
func (event DeliveryTelemetry) Outcome() DeliveryOutcome { return event.outcome }

// Telemetry receives only closed, privacy-bounded worker facts.
type Telemetry interface {
	RecordOutboxDelivery(context.Context, DeliveryTelemetry)
}

// Lane is an independent delivery queue: Workers claimants over Topics, each
// with its own dispatch slot, so one lane's slow receivers cannot delay another.
type Lane struct {
	Topics  []Topic
	Workers int
}

// ServingLanes separates the server's own work from deliveries that wait on a
// remote receiver. The internal lane carries the audit wake-up, which halts
// remediation; one worker keeps it in claim order within a node.
func ServingLanes() []Lane {
	return []Lane{
		{Topics: []Topic{TopicAuditEventRecorded, TopicNotificationFanOutRequested}, Workers: 1},
		{Topics: []Topic{TopicNotificationDeliveryRequested, TopicReportDigestReady}, Workers: 4},
	}
}

// DrainerSettings configures Run. Without Lanes it delivers every topic from
// one slot. Prepare runs on its own loop, whatever the queue holds.
type DrainerSettings struct {
	Lease        time.Duration
	PollInterval time.Duration
	Prepare      func(context.Context) (bool, error)
	Lanes        []Lane
}

// Drainer owns claim, dispatch and fenced completion for durable outbox rows.
type Drainer struct {
	pool        *pgxpool.Pool
	store       *PostgresStore
	settings    DrainerSettings
	dispatcher  Dispatcher
	telemetry   Telemetry
	topics      []string
	dispatchMu  sync.Mutex
	dispatching bool
}

// allTopics is the closed vocabulary as the claim filters on it.
func allTopics() []string {
	return []string{string(TopicAuditEventRecorded), string(TopicReportDigestReady), string(TopicNotificationDeliveryRequested), string(TopicNotificationFanOutRequested)}
}

func NewDrainer(pool *pgxpool.Pool, settings DrainerSettings, dispatcher Dispatcher, telemetry Telemetry) (*Drainer, error) {
	if pool == nil || settings.Lease <= 0 || settings.PollInterval <= 0 || dispatcher == nil || telemetry == nil {
		return nil, ErrInvalidDrainerConfiguration
	}
	for _, lane := range settings.Lanes {
		if lane.Workers < 1 || len(lane.Topics) == 0 {
			return nil, ErrInvalidDrainerConfiguration
		}
		for _, topic := range lane.Topics {
			if !slices.Contains(allTopics(), string(topic)) {
				return nil, ErrInvalidDrainerConfiguration
			}
		}
	}
	return &Drainer{pool: pool, store: NewPostgresStore(), settings: settings, dispatcher: dispatcher, telemetry: telemetry, topics: allTopics()}, nil
}

// workers is one claimant per lane worker, each with its own dispatch slot.
// Without lanes it is the drainer itself, which shares its slot with ProcessOne.
func (drainer *Drainer) workers() []*Drainer {
	if len(drainer.settings.Lanes) == 0 {
		return []*Drainer{drainer}
	}
	var workers []*Drainer
	for _, lane := range drainer.settings.Lanes {
		topics := make([]string, 0, len(lane.Topics))
		for _, topic := range lane.Topics {
			topics = append(topics, string(topic))
		}
		for range lane.Workers {
			workers = append(workers, &Drainer{pool: drainer.pool, store: drainer.store, settings: drainer.settings, dispatcher: drainer.dispatcher, telemetry: drainer.telemetry, topics: topics})
		}
	}
	return workers
}

// ProcessOne claims and dispatches at most one event. A false result means no
// row was currently available, including rows held by another claimant.
func (drainer *Drainer) ProcessOne(ctx context.Context) (bool, error) {
	return drainer.processOne(ctx, nil)
}

func (drainer *Drainer) processOne(ctx context.Context, tick *obs.WorkerTick) (bool, error) {
	if drainer == nil || drainer.pool == nil || ctx == nil {
		return false, ErrInvalidDrainerConfiguration
	}
	if !drainer.beginDispatch() {
		return false, ErrDispatcherUnavailable
	}
	dispatchOwnedByCaller := true
	defer func() {
		if dispatchOwnedByCaller {
			drainer.finishDispatch()
		}
	}()
	var claim Claim
	noEvent := false
	claimCtx := obs.WithOutboxTransactionTick(ctx, obs.TransactionOutboxClaim, tick)
	err := storepkg.WithTxDomain(claimCtx, obs.TransactionDomainOutbox, drainer.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		var claimErr error
		claim, claimErr = drainer.store.claim(ctx, tx, drainer.settings.Lease, drainer.topics)
		if errors.Is(claimErr, ErrNoEvent) {
			noEvent = true
			return nil
		}
		return claimErr
	})
	if err != nil {
		return false, err
	}
	if noEvent {
		return false, nil
	}
	delivery, err := decodeDelivery(claim)
	if err != nil {
		return true, err
	}
	if delivery.Topic == TopicNotificationDeliveryRequested && claim.Attempts > notificationLimits.MaximumAttempts {
		txCtx := obs.WithOutboxTransactionTick(ctx, obs.TransactionOutboxMarkDeadLetter, tick)
		err = storepkg.WithTxDomain(txCtx, obs.TransactionDomainOutbox, drainer.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
			return drainer.store.MarkDeadLetter(ctx, tx, claim.ID, claim.Generation)
		})
		if err != nil && !errors.Is(err, ErrLeaseLost) {
			return true, err
		}
		drainer.telemetry.RecordOutboxDelivery(ctx, DeliveryTelemetry{topic: delivery.Topic, outcome: DeliveryDispatchFailed})
		return true, nil
	}
	drainer.telemetry.RecordOutboxDelivery(ctx, DeliveryTelemetry{topic: delivery.Topic, outcome: DeliveryClaimed})
	leaseCheckStarted := time.Now()
	remainingLease, err := drainer.store.remainingLease(ctx, drainer.pool, claim.ID, claim.Generation)
	if errors.Is(err, ErrLeaseLost) {
		drainer.telemetry.RecordOutboxDelivery(ctx, DeliveryTelemetry{topic: delivery.Topic, outcome: DeliveryLeaseLost})
		return true, nil
	}
	if err != nil {
		return true, err
	}
	remainingLease -= time.Since(leaseCheckStarted)
	if remainingLease <= 0 {
		drainer.telemetry.RecordOutboxDelivery(ctx, DeliveryTelemetry{topic: delivery.Topic, outcome: DeliveryLeaseLost})
		return true, nil
	}
	deliveryCtx, cancelDelivery := context.WithTimeout(ctx, remainingLease)
	deliveryResult := make(chan error, 1)
	dispatchOwnedByCaller = false
	go func() {
		deliveryErr := drainer.dispatcher.Dispatch(deliveryCtx, delivery)
		drainer.finishDispatch()
		deliveryResult <- deliveryErr
	}()
	var deliveryErr error
	select {
	case deliveryErr = <-deliveryResult:
	case <-deliveryCtx.Done():
	}
	parentCanceled := ctx.Err() != nil
	leaseExpired := errors.Is(deliveryCtx.Err(), context.DeadlineExceeded)
	cancelDelivery()
	if parentCanceled {
		drainer.telemetry.RecordOutboxDelivery(ctx, DeliveryTelemetry{topic: delivery.Topic, outcome: DeliveryCanceled})
		return true, nil
	}
	if leaseExpired {
		drainer.telemetry.RecordOutboxDelivery(ctx, DeliveryTelemetry{topic: delivery.Topic, outcome: DeliveryLeaseLost})
		return true, nil
	}
	if deliveryErr != nil {
		if delivery.Topic == TopicNotificationDeliveryRequested || delivery.Topic == TopicNotificationFanOutRequested {
			// A fan-out is internal work that no destination can refuse, so it
			// backs off but is never given up, like the audit wake-up.
			deadLetter := delivery.Topic == TopicNotificationDeliveryRequested && claim.Attempts >= notificationLimits.MaximumAttempts
			operation := obs.TransactionOutboxScheduleRetry
			if deadLetter {
				operation = obs.TransactionOutboxMarkDeadLetter
			}
			txCtx := obs.WithOutboxTransactionTick(ctx, operation, tick)
			err = storepkg.WithTxDomain(txCtx, obs.TransactionDomainOutbox, drainer.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
				if deadLetter {
					return drainer.store.MarkDeadLetter(ctx, tx, claim.ID, claim.Generation)
				}
				return drainer.store.ScheduleRetry(ctx, tx, claim.ID, claim.Generation, claim.Attempts)
			})
			if err != nil && !errors.Is(err, ErrLeaseLost) {
				return true, err
			}
		}
		drainer.telemetry.RecordOutboxDelivery(ctx, DeliveryTelemetry{topic: delivery.Topic, outcome: DeliveryDispatchFailed})
		return true, nil
	}
	txCtx := obs.WithOutboxTransactionTick(ctx, obs.TransactionOutboxMarkDelivered, tick)
	err = storepkg.WithTxDomain(txCtx, obs.TransactionDomainOutbox, drainer.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		return drainer.store.MarkDelivered(ctx, tx, claim.ID, claim.Generation)
	})
	if errors.Is(err, ErrLeaseLost) {
		drainer.telemetry.RecordOutboxDelivery(ctx, DeliveryTelemetry{topic: delivery.Topic, outcome: DeliveryLeaseLost})
		return true, nil
	}
	if err != nil {
		return true, err
	}
	drainer.telemetry.RecordOutboxDelivery(ctx, DeliveryTelemetry{topic: delivery.Topic, outcome: DeliveryDelivered})
	return true, nil
}

func (drainer *Drainer) beginDispatch() bool {
	drainer.dispatchMu.Lock()
	defer drainer.dispatchMu.Unlock()
	if drainer.dispatching {
		return false
	}
	drainer.dispatching = true
	return true
}

func (drainer *Drainer) finishDispatch() {
	drainer.dispatchMu.Lock()
	drainer.dispatching = false
	drainer.dispatchMu.Unlock()
}

// Run drains each lane's currently available events before polling again, and
// runs Prepare beside them. The first hard fault stops every loop and is
// returned. Cancellation is a clean shutdown and interrupts both the idle wait
// and dispatcher context.
func (drainer *Drainer) Run(ctx context.Context) error {
	if drainer == nil || ctx == nil {
		return ErrInvalidDrainerConfiguration
	}
	obs.RecordWorkerTick(ctx, obs.WorkerOutbox, obs.WorkerStarted)
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	var loops []func(context.Context) error
	for _, worker := range drainer.workers() {
		loops = append(loops, worker.drain)
	}
	if drainer.settings.Prepare != nil {
		loops = append(loops, drainer.prepare)
	}
	var (
		group sync.WaitGroup
		once  sync.Once
		fault error
	)
	for _, loop := range loops {
		group.Add(1)
		go func() {
			defer group.Done()
			if err := loop(runCtx); err != nil {
				once.Do(func() {
					fault = err
					cancel()
				})
			}
		}()
	}
	group.Wait()
	return fault
}

func (drainer *Drainer) drain(ctx context.Context) error {
	for {
		if ctx.Err() != nil {
			return nil
		}
		tick := obs.StartWorkerTick(ctx, obs.WorkerOutbox)
		processed, err := drainer.processOne(ctx, &tick)
		if errors.Is(err, ErrDispatcherUnavailable) && ctx.Err() == nil {
			// An earlier dispatch is still in flight past its lease. The drainer is
			// healthy and waiting, so the poll is idle rather than a failed tick.
			tick.Idle()
		} else if err != nil {
			tick.Failed(obs.WorkerCauseUnavailable)
			if ctx.Err() != nil {
				return nil
			}
			if !storepkg.ConnectionInterrupted(err) {
				return err
			}
			// Poll again even if we lost the connection while settling
			// a delivery. The claim's lease still fences that attempt.
			processed = false
		} else if processed {
			tick.Completed()
		} else {
			tick.Idle()
		}
		if !processed && !drainer.wait(ctx) {
			return nil
		}
	}
}

// prepare runs scheduled work until none is due, then polls.
func (drainer *Drainer) prepare(ctx context.Context) error {
	for {
		if ctx.Err() != nil {
			return nil
		}
		prepared, err := drainer.settings.Prepare(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			if !storepkg.ConnectionInterrupted(err) {
				return err
			}
			prepared = false
		}
		if !prepared && !drainer.wait(ctx) {
			return nil
		}
	}
}

// wait sleeps one poll interval. It reports false when ctx ends first.
func (drainer *Drainer) wait(ctx context.Context) bool {
	timer := time.NewTimer(drainer.settings.PollInterval)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

// Start begins Run in one owned goroutine. The result channel receives one
// terminal value and then closes.
func (drainer *Drainer) Start(ctx context.Context) <-chan error {
	result := make(chan error, 1)
	go func() {
		result <- drainer.Run(ctx)
		close(result)
	}()
	return result
}

type auditEventRecordedPayload struct {
	AuditEventID string `json:"auditEventId"`
}

type reportDigestReadyPayload struct {
	ReportDigestID string `json:"reportDigestId"`
}

type notificationDeliveryRequestedPayload struct {
	SubscriptionID string `json:"subscriptionId"`
	EventRecordID  string `json:"eventRecordId"`
}

type notificationFanOutRequestedPayload struct {
	EventRecordID string `json:"eventRecordId"`
}

func decodeDelivery(claim Claim) (Delivery, error) {
	if _, err := brewcrypto.ParseRecordIdentity(claim.ID); err != nil || claim.Generation < 1 || claim.LeaseUntil.IsZero() {
		return Delivery{}, errors.New("outbox delivery is invalid")
	}
	switch Topic(claim.Topic) {
	case TopicAuditEventRecorded:
		var payload auditEventRecordedPayload
		if err := decodePayload(claim.Payload, &payload); err != nil {
			return Delivery{}, err
		}
		if _, err := brewcrypto.ParseRecordIdentity(payload.AuditEventID); err != nil {
			return Delivery{}, errors.New("outbox delivery is invalid")
		}
		return Delivery{ID: claim.ID, Topic: TopicAuditEventRecorded, AuditEventID: payload.AuditEventID}, nil
	case TopicReportDigestReady:
		var payload reportDigestReadyPayload
		if err := decodePayload(claim.Payload, &payload); err != nil {
			return Delivery{}, err
		}
		if _, err := brewcrypto.ParseRecordIdentity(payload.ReportDigestID); err != nil {
			return Delivery{}, errors.New("outbox delivery is invalid")
		}
		return Delivery{ID: claim.ID, Topic: TopicReportDigestReady, ReportDigestID: payload.ReportDigestID}, nil
	case TopicNotificationDeliveryRequested:
		var payload notificationDeliveryRequestedPayload
		if err := decodePayload(claim.Payload, &payload); err != nil {
			return Delivery{}, err
		}
		if _, err := brewcrypto.ParseRecordIdentity(payload.SubscriptionID); err != nil {
			return Delivery{}, errors.New("outbox delivery is invalid")
		}
		if _, err := brewcrypto.ParseRecordIdentity(payload.EventRecordID); err != nil {
			return Delivery{}, errors.New("outbox delivery is invalid")
		}
		if claim.Attempts < 1 || payload.SubscriptionID == everySubscriptionID {
			return Delivery{}, errors.New("outbox delivery is invalid")
		}
		return Delivery{ID: claim.ID, Topic: TopicNotificationDeliveryRequested, NotificationSubscriptionID: payload.SubscriptionID, NotificationEventRecordID: payload.EventRecordID, Attempts: claim.Attempts}, nil
	case TopicNotificationFanOutRequested:
		var payload notificationFanOutRequestedPayload
		if err := decodePayload(claim.Payload, &payload); err != nil {
			return Delivery{}, err
		}
		if _, err := brewcrypto.ParseRecordIdentity(payload.EventRecordID); err != nil || claim.Attempts < 1 {
			return Delivery{}, errors.New("outbox delivery is invalid")
		}
		return Delivery{ID: claim.ID, Topic: TopicNotificationFanOutRequested, NotificationEventRecordID: payload.EventRecordID, Attempts: claim.Attempts}, nil
	default:
		return Delivery{}, errors.New("outbox delivery is invalid")
	}
}

func decodePayload(encoded []byte, target any) error {
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return errors.New("outbox delivery is invalid")
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("outbox delivery is invalid")
	}
	return nil
}
