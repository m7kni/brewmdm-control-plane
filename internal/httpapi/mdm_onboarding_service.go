package httpapi

import (
	"context"
	"errors"

	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/store"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/onboarding"
)

// PostgresMDMPushOnboardingService holds native owner authority and onboarding
// state in one transaction. Production composition still requires a custody
// adapter; this constructor does not mount routes or resolve secrets.
type PostgresMDMPushOnboardingService struct {
	pool    *pgxpool.Pool
	custody onboarding.Custody
	signer  *onboarding.SigningClient
}

func NewMDMPushOnboardingService(pool *pgxpool.Pool, custody onboarding.Custody, signer *onboarding.SigningClient) (*PostgresMDMPushOnboardingService, error) {
	if pool == nil || custody == nil || signer == nil {
		return nil, onboarding.ErrUnavailable
	}
	return &PostgresMDMPushOnboardingService{pool: pool, custody: custody, signer: signer}, nil
}

// Status deliberately bypasses ceremony services, custody and the signer. The
// projection remains private until the Owner transaction has committed.
func (service *PostgresMDMPushOnboardingService) Status(ctx context.Context, session auth.Session) (onboarding.Status, error) {
	if service == nil || service.pool == nil {
		return onboarding.Status{}, onboarding.ErrUnavailable
	}
	var result onboarding.Status
	readStatus := func(tx pgx.Tx) error {
		repository, err := onboarding.NewPostgresRepository(tx)
		if err != nil {
			return err
		}
		result, err = repository.Status(ctx)
		return err
	}
	if session.AgentGrant != nil {
		err := store.WithTx(ctx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
			if err := auth.RequireAgentGrant(ctx, tx, session, authz.OperationsRead, true); err != nil {
				return err
			}
			if err := readStatus(tx); err != nil {
				return err
			}
			return auth.RequireAgentGrant(ctx, tx, session, authz.OperationsRead, true)
		})
		if errors.Is(err, auth.ErrSessionUnavailable) {
			return onboarding.Status{}, ErrOwnerEnrollmentForbidden
		}
		if err != nil {
			return onboarding.Status{}, err
		}
		return result, nil
	}
	err := service.withPushOwner(ctx, session, func(tx pgx.Tx) error {
		if err := readStatus(tx); err != nil {
			return err
		}
		// Initial capability resolution can wait after sampling its clock; so
		// can the projection. Revalidate with fresh DB time after both, under
		// the already-held authority locks, without rereading the projection.
		return requirePushCustodyOwner(ctx, tx, session)
	})
	if err != nil {
		return onboarding.Status{}, err
	}
	return result, nil
}

func (service *PostgresMDMPushOnboardingService) Start(ctx context.Context, session auth.Session, key string) (onboarding.StartResult, error) {
	var pending onboarding.Pending
	err := service.withPushOwner(ctx, session, func(tx pgx.Tx) error {
		repository, err := onboarding.NewPostgresRepository(tx)
		if err != nil {
			return err
		}
		if err := repository.Lock(ctx); err != nil {
			return err
		}
		custody, err := service.transactionCustody(tx)
		if err != nil {
			return err
		}
		operation, err := onboarding.NewService(custody, repository, service.signer)
		if err != nil {
			return err
		}
		if pending, err = operation.Prepare(ctx, key); err != nil {
			return err
		}
		return auth.RecordAgentResource(ctx, tx, pending.ID.String())
	})
	if err != nil {
		return onboarding.StartResult{}, err
	}
	// The pending state is committed. Recheck the owner capability immediately
	// before the outbound signer side effect without retaining a database lock.
	if err := service.withPushOwner(ctx, session, func(pgx.Tx) error { return nil }); err != nil {
		return onboarding.StartResult{}, err
	}
	return onboarding.SignPending(ctx, service.signer, pending)
}

func (service *PostgresMDMPushOnboardingService) Recover(ctx context.Context, session auth.Session) (onboarding.StartResult, error) {
	var pending onboarding.Pending
	err := service.withPushOwner(ctx, session, func(tx pgx.Tx) error {
		repository, err := onboarding.NewPostgresRepository(tx)
		if err != nil {
			return err
		}
		if pending, err = repository.LookupPending(ctx); err != nil {
			return err
		}
		return auth.RecordAgentResource(ctx, tx, pending.ID.String())
	})
	if err != nil {
		return onboarding.StartResult{}, err
	}
	if err := service.withPushOwner(ctx, session, func(pgx.Tx) error { return nil }); err != nil {
		return onboarding.StartResult{}, err
	}
	return onboarding.SignPending(ctx, service.signer, pending)
}

func (service *PostgresMDMPushOnboardingService) Import(ctx context.Context, session auth.Session, id string, certificate []byte, hint string) error {
	parsed, err := canonicalid.Read(id)
	if err != nil {
		return onboarding.ErrConflict
	}
	return service.withPushOwner(ctx, session, func(tx pgx.Tx) error {
		repository, err := onboarding.NewPostgresRepository(tx)
		if err != nil {
			return err
		}
		pending, err := repository.Lookup(ctx, parsed)
		if err != nil {
			return err
		}
		custody, err := service.transactionCustody(tx)
		if err != nil {
			return err
		}
		operation, err := onboarding.NewService(custody, repository, service.signer)
		if err != nil {
			return err
		}
		if err := operation.Import(ctx, parsed, pending, certificate, hint); err != nil {
			return err
		}
		return auth.RecordAgentResource(ctx, tx, parsed.String())
	})
}

// Push custody is structural native Owner authority, not the enrolment
// capability (whose narrow OIDC exception must not reach certificate custody).
// It is routine on the signed-in session (owner decision P4, #1550): the
// push private key is generated and held in custody and never returned, and
// the only upload is the Apple-signed certificate, which is public.
func (service *PostgresMDMPushOnboardingService) withPushOwner(ctx context.Context, session auth.Session, operation func(pgx.Tx) error) error {
	if service == nil || service.pool == nil || operation == nil {
		return onboarding.ErrUnavailable
	}
	return store.WithTx(ctx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := requirePushCustodyOwner(ctx, tx, session); err != nil {
			return err
		}
		return operation(tx)
	})
}

func requirePushCustodyOwner(ctx context.Context, tx pgx.Tx, session auth.Session) error {
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return onboarding.ErrUnavailable
	}
	err = auth.RequireActorOwner(ctx, tx, session, now, auth.SignedIn)
	if errors.Is(err, auth.ErrSessionUnavailable) {
		return ErrOwnerEnrollmentForbidden
	}
	return err
}

func (service *PostgresMDMPushOnboardingService) transactionCustody(tx pgx.Tx) (onboarding.Custody, error) {
	if custody, ok := service.custody.(*onboarding.PostgresCustody); ok {
		return custody.WithTransaction(tx)
	}
	return service.custody, nil
}
