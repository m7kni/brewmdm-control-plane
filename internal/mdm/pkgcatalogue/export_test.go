package pkgcatalogue

import (
	"context"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appinstall"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/thirdpartypatcher"
)

// SetSourceTransferFloorForTest narrows the vendor fetch's rate floor and
// returns a function that restores it.
func SetSourceTransferFloorForTest(grace time.Duration, bytesPerSecond int64) func() {
	sourceTransferFloorForTest.Lock()
	previousGrace := sourceTransferGrace.Swap(int64(grace))
	previousRate := sourceMinimumBytesPerSecond.Swap(bytesPerSecond)
	return func() {
		sourceTransferGrace.Store(previousGrace)
		sourceMinimumBytesPerSecond.Store(previousRate)
		sourceTransferFloorForTest.Unlock()
	}
}

// sourceTransferFloorForTest lets one parallel test at a time narrow the floor,
// so that another's restore cannot lift it in the middle of a transfer.
var sourceTransferFloorForTest sync.Mutex

// SetHostedClockForTest replaces the database clock hosted URLs are issued and
// checked against.
func (s *Service) SetHostedClockForTest(clock func() time.Time) { s.hostedClock = clock }

// SetDefinitionSourceForTest replaces the reviewed tree, whose real bytes are
// not kept in this repository, with synthetic files.
func (s *Service) SetDefinitionSourceForTest(source thirdpartypatcher.DefinitionPayload) {
	s.definitionSource = func() thirdpartypatcher.DefinitionPayload { return source }
}

// SetDefinitionReaderForTest gives the legacy reader a synthetic allowlist.
func (s *Service) SetDefinitionReaderForTest(source thirdpartypatcher.DefinitionPayload) {
	s.legacyDefinitionReader = source
}

// SetSharedReaderForTest recognises the inert files in a shared publication.
func (s *Service) SetSharedReaderForTest(source thirdpartypatcher.DefinitionPayload) {
	s.sharedDefinitionReader = source
}

// SetPatcherReviewForTest replaces the check for an assignment that needs a new
// review, and returns the one it replaces. The synthetic reviews in this
// package's fixtures never match the content that the server ships.
func (s *Service) SetPatcherReviewForTest(needed func(context.Context, pgx.Tx, uuid.UUID) (bool, error)) func(context.Context, pgx.Tx, uuid.UUID) (bool, error) {
	previous := s.patcherNeedsReview
	s.patcherNeedsReview = needed
	return previous
}

// ProducerForTest is the producer the rollout queues its packages through.
func (w *DefinitionRollout) ProducerForTest() *appinstall.ScheduledCatalogueProducer {
	return w.sweep.producer
}

// SetPageSizeForTest lets a small synthetic fleet require multiple ticks.
func (worker *AssignmentSweep) SetPageSizeForTest(size int) { worker.limits.ReconcileEnrolments = size }

// OnNodeForTest is this worker as another server process runs it, over that
// process's own pool. Its time budgets are long enough to wait out a held lock.
func (worker *AssignmentSweep) OnNodeForTest(pool *pgxpool.Pool) *AssignmentSweep {
	limits := worker.limits
	limits.SweepLockBudget, limits.SweepTargetBudget, limits.SweepTickBudget = time.Minute, time.Minute, time.Minute
	return &AssignmentSweep{producer: worker.producer, limits: limits, catalogue: &Service{
		pool: pool, appender: worker.catalogue.appender, apps: worker.catalogue.apps, packageOrigin: worker.catalogue.packageOrigin,
		inventory: worker.catalogue.inventory, hosted: worker.catalogue.hosted, hostedClock: worker.catalogue.hostedClock,
		patcherNeedsReview: worker.catalogue.patcherNeedsReview, policyKeys: worker.catalogue.policyKeys,
	}}
}

// RunWakeOnlyForTest pairs the real listener and page loop without a periodic
// tick source. The listener still uses its production retry timer.
func (worker *AssignmentSweep) RunWakeOnlyForTest(ctx context.Context) error {
	listenCtx, cancel := context.WithCancel(ctx)
	done, wake := make(chan struct{}), make(chan struct{}, 1)
	go func() {
		defer close(done)
		worker.listenForWake(listenCtx, wake)
	}()
	defer func() {
		cancel()
		<-done
	}()
	return worker.runPages(ctx, nil, wake)
}

// CheckHostedDeliveryForTest checks the shared delivery authority without
// materialising a command or opening a package.
func (s *Service) CheckHostedDeliveryForTest(ctx context.Context, tx pgx.Tx, id uuid.UUID) error {
	_, err := s.loadHosted(ctx, tx, id)
	return err
}

// AuthorizeInstallForActorForTest exposes the service's actor-level install
// scope check so multi-assignment combinations (such as fleet-wide Auditor +
// limited Operator) can be tested against the SQL access functions directly.
func AuthorizeInstallForActorForTest(ctx context.Context, tx pgx.Tx, actor auth.Actor, itemID, revisionID uuid.UUID, enrolments ...uuid.UUID) error {
	return authorizeInstallForActor(ctx, tx, actor, false, itemID, revisionID, enrolments...)
}
