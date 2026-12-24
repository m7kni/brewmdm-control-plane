package activationlock

import (
	"context"
	"crypto/rand"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// ServerProvider binds one credential generation and checks the supplied guard
// before every exchange, including session creation and refresh.
type ServerProvider func(context.Context, uuid.UUID, func(context.Context) error) (ade.ActivationLockAPI, func(), error)

// WithServerProvider enables explicit organisation-linked Activation Lock.
func (s *Service) WithServerProvider(provider ServerProvider) *Service {
	s.provider = provider
	return s
}

// ServerStatus describes the last request, never the current device lock state.
type ServerStatus struct {
	ConfirmationID uuid.UUID     `json:"confirmationId"`
	Outcome        ServerOutcome `json:"outcome"`
	EscrowCurrent  bool          `json:"escrowCurrent"`
}

func (s *Service) currentBinding(ctx context.Context, tx pgx.Tx, id uuid.UUID) (string, ServerBinding, error) {
	settings := runtimesettings.NewStore(s.pool, runtimesettings.Shipped).InTx(tx)
	value, err := runtimesettings.AppleBusinessBinding.Get(ctx, settings)
	if err != nil {
		return "", ServerBinding{}, err
	}
	server, _, ok := runtimesettings.ParseAppleBusinessBinding(value)
	if !ok {
		return "", ServerBinding{}, &ServerUnavailableError{Reason: ServerUnavailableNotConnected}
	}
	b, err := ReadServerBinding(ctx, tx, id, server)
	if errors.Is(err, ErrServerBindingStale) {
		return "", ServerBinding{}, serverUnavailable(ctx, tx, id)
	}
	if err != nil {
		return "", ServerBinding{}, err
	}
	// Only the active device channel may enable a lock. A retired channel can
	// still reveal a retained code through the separate recovery path.
	var active bool
	err = tx.QueryRow(ctx, `SELECT EXISTS (
 SELECT 1 FROM mdm_enrolments e JOIN mdm_devices d USING(device_channel_id)
 WHERE e.id=$1 AND e.enabled AND NOT e.checked_out AND d.platform='ios'
 AND d.device_channel_id=$2 AND d.authentication_generation=$3
 AND (d.serial_number IS NULL OR d.serial_number=$4)
 )`, id, b.Channel, b.AuthenticationGeneration, b.Serial).Scan(&active)
	if err != nil {
		return "", ServerBinding{}, err
	}
	if !active {
		return "", ServerBinding{}, serverUnavailable(ctx, tx, id)
	}
	return server, b, nil
}

// serverStatus reads the last server-code request and, while a request may
// still be made, whether this device can take one. platform is the device's
// platform: only an iPhone or iPad is told why it cannot.
func (s *Service) serverStatus(ctx context.Context, tx pgx.Tx, out *Status, platform string) error {
	var state ServerStatus
	err := tx.QueryRow(ctx, `SELECT latest_confirmation_id,COALESCE(latest_outcome,'pending'),escrow_current FROM mdm_activation_lock_server_code_status($1)`, out.EnrolmentID).Scan(&state.ConfirmationID, &state.Outcome, &state.EscrowCurrent)
	if err == nil {
		out.ServerCode = &state
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	if s.provider == nil || out.ServerCode != nil && (!state.EscrowCurrent || state.Outcome != ServerOutcomeUnknown) {
		return nil
	}
	_, _, err = s.currentBinding(ctx, tx, out.EnrolmentID)
	var unavailable *ServerUnavailableError
	switch {
	case errors.As(err, &unavailable):
		if platform == "ios" {
			out.ServerUnavailable = unavailable.Reason
		}
		return nil
	case errors.Is(err, ErrServerBindingStale):
		return nil
	}
	out.ServerEligible = err == nil
	return err
}

// EnableServerLock admits a single confirmed request from a person or agent
// credential that holds LockCapability. A nonzero previous ID reconfirms the
// last unknown result on its original immutable envelope.
func (s *Service) EnableServerLock(ctx context.Context, session auth.Session, id, previous uuid.UUID) (ServerOutcome, error) {
	if s == nil || s.provider == nil || s.appender == nil || s.pool == nil || s.custody == nil {
		return "", ErrUnavailable
	}
	if id == uuid.Nil {
		return "", ErrInvalid
	}
	actor, sid, err := auth.OperationIdentity(session)
	if err != nil {
		return "", ErrForbidden
	}
	a := ServerAdmission{CodeID: uuid.New(), ConfirmationID: uuid.New(), EnrolmentID: id, OwnerUserID: actor, OwnerSessionID: sid}
	fact := audit.MDMActivationLockAttempt{Confirmation: a.ConfirmationID, Previous: previous, Session: sid}
	if g := session.AgentGrant; g != nil {
		admitted, ok := auth.AdmittedAgent(ctx)
		if !ok || admitted.UserID != session.UserID || *admitted.AgentGrant != *g {
			return "", ErrForbidden
		}
		fact.Agent, fact.Use = g.TokenID, g.UseID
		a.OwnerSessionID = g.UseID
	}
	a.OwnerAuthority = auth.OperationDigest(session, "brewmdm.activation-lock.owner/v1:"+actor.String()+":"+a.OwnerSessionID.String())
	return s.requestServerLock(ctx, a, fact, func(ctx context.Context, tx pgx.Tx) error {
		return requireLockAuthority(ctx, tx, actor, sid)
	})
}

// requestServerLock seals a code, admits it and makes the one Apple request,
// for either authority. authorise re-proves that authority in every
// transaction: before the code is sealed, at admission and before each
// exchange. Both authorities take the same binding checks.
func (s *Service) requestServerLock(ctx context.Context, a ServerAdmission, fact audit.MDMActivationLockAttempt, authorise func(context.Context, pgx.Tx) error) (ServerOutcome, error) {
	id, actor, previous := a.EnrolmentID, a.OwnerUserID, fact.Previous
	var env ServerEnvelope
	check := func(ctx context.Context, tx pgx.Tx, initial bool) error {
		if err := authorise(ctx, tx); err != nil {
			return err
		}
		server, b, err := s.currentBinding(ctx, tx, id)
		if err != nil {
			return err
		}
		if initial {
			a.LinkageServerID, a.Binding = server, b
			fact.Credential = b.ADECredentialVersion
		} else if server != a.LinkageServerID || b != a.Binding {
			return ErrServerBindingStale
		}
		return nil
	}
	err := store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := check(ctx, tx, true); err != nil {
			return err
		}
		if previous == uuid.Nil {
			return nil
		}
		held, err := ReadServerEnvelope(ctx, tx, id)
		if err != nil {
			return err
		}
		if !held.LatestConfirmation.Valid || held.LatestConfirmation.UUID != previous || held.LatestOutcome == nil || *held.LatestOutcome != ServerOutcomeUnknown || held.AuthenticationGeneration != a.Binding.AuthenticationGeneration {
			return ErrConflict
		}
		env = held
		return nil
	})
	if err != nil {
		return "", err
	}
	var code *ServerBypassCode
	if previous == uuid.Nil {
		code, err = NewServerBypassCode(rand.Reader)
		if err != nil {
			return "", ErrUnavailable
		}
		defer code.Clear()
		a.Sealed, err = SealServerCode(ctx, s.custody, a.CodeID, code)
		if err != nil {
			return "", err
		}
	} else {
		a.CodeID = env.ID
		raw, err := OpenServerEnvelope(ctx, s.custody, env)
		if err != nil {
			return "", ErrUnavailable
		}
		code, err = ParseServerBypassCode(raw)
		clear(raw)
		if err != nil {
			return "", ErrUnavailable
		}
		defer code.Clear()
	}
	fact.Code = a.CodeID
	// The deadline covers admission and all exchanges and expires well before
	// maintenance can mark an abandoned attempt unknown.
	call, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	err = store.WithTx(call, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := authorise(call, tx); err != nil {
			return err
		}
		if _, err := mdmboundary.LockTargetMutationScope(call, tx, mdmboundary.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{id}}); err != nil {
			return err
		}
		if err := check(call, tx, false); err != nil {
			return err
		}
		var at time.Time
		if previous == uuid.Nil {
			admitted, err := AdmitServerCode(call, tx, a)
			if err != nil {
				return err
			}
			at = admitted
		} else {
			retry, err := RetryServerAttempt(call, tx, a.ConfirmationID, previous, id, a.LinkageServerID)
			if err != nil {
				return err
			}
			if retry.ServerCodeID != a.CodeID || retry.Serial != a.Binding.Serial || retry.ADECredentialVersion != a.Binding.ADECredentialVersion {
				return ErrConflict
			}
			at = retry.AdmittedAt
		}
		event, err := fact.Entry(audit.MDMActivationLockServerCodeAdmitted, actor, id, at.UTC())
		if err != nil {
			return err
		}
		return s.appender.Append(call, tx, event)
	})
	if err != nil {
		return "", err
	}
	guard := func(c context.Context) error {
		return store.WithTx(c, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
			if err := check(c, tx, false); err != nil {
				return err
			}
			var open bool
			if err := tx.QueryRow(c, `SELECT EXISTS(SELECT 1 FROM mdm_activation_lock_server_code_status($1) WHERE server_code_id=$2 AND latest_confirmation_id=$3 AND latest_outcome IS NULL)`, id, a.CodeID, a.ConfirmationID).Scan(&open); err != nil {
				return err
			}
			if !open {
				return ErrConflict
			}
			return nil
		})
	}
	provider, release, exchangeErr := s.provider(call, a.Binding.ADECredentialVersion, guard)
	var result ade.ActivationLockResult
	if exchangeErr == nil {
		defer release()
		result, exchangeErr = provider.ActivationLock(call, ade.ActivationLockRequest{Serial: a.Binding.Serial, EscrowKey: code.EscrowKey()})
	}
	outcome := OutcomeOf(result, exchangeErr)
	fact.Outcome = string(outcome)
	notSent := false
	if outcome == ServerOutcomeUnknown {
		var denied *ade.ExchangeGuardDeniedError
		switch {
		case errors.As(exchangeErr, &denied) && !denied.Sent:
			// The attempt stays unknown: only that lets a person confirm the
			// same code again.
			notSent = true
			fact.Cause = "not-sent"
		case denied != nil:
			fact.Cause = "guard-denied"
		case call.Err() != nil:
			fact.Cause = "cancelled"
		case provider == nil:
			fact.Cause = "credential"
		default:
			fact.Cause = "upstream"
		}
	} else {
		fact.Response = string(result.Status)
	}
	finish, stop := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer stop()
	err = store.WithTx(finish, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if notSent && a.SettingRevision > 0 {
			if err := closeUnsentEnrolmentHold(finish, tx, id, a.Binding.AuthenticationGeneration); err != nil {
				return err
			}
		}
		settled, err := SettleServerAttempt(finish, tx, a.ConfirmationID, outcome)
		if err != nil {
			return err
		}
		if !settled {
			return ErrConflict
		}
		now, err := store.DatabaseNow(finish, tx)
		if err != nil {
			return err
		}
		event, err := fact.Entry(audit.MDMActivationLockServerCodeSettled, actor, id, now)
		if err != nil {
			return err
		}
		return s.appender.Append(finish, tx, event)
	})
	if err != nil {
		return "", err
	}
	return outcome, nil
}

// Recovery never contacts the provider. Only a new explicit confirmation may
// start a successor, even if the interrupted call never left this process.
func recoverServerAttempts(ctx context.Context, pool *pgxpool.Pool) error {
	return store.WithTx(ctx, pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT enrolment_id,server_code_id,confirmation_id,settled_at FROM mdm_activation_lock_server_attempt_settle_stale(clock_timestamp()-interval '5 minutes',64)`)
		if err != nil {
			return err
		}
		type interrupted struct {
			Enrolment, Code, Confirmation uuid.UUID
			At                            time.Time
		}
		batch, err := pgx.CollectRows(rows, pgx.RowToStructByPos[interrupted])
		if err != nil {
			return err
		}
		appender := audit.NewPostgresAppender()
		for _, row := range batch {
			fact := audit.MDMActivationLockAttempt{Code: row.Code, Confirmation: row.Confirmation, Outcome: "unknown", Cause: "interrupted"}
			entry, err := fact.Entry(audit.MDMActivationLockServerCodeSettled, uuid.Nil, row.Enrolment, row.At.UTC())
			if err != nil {
				return err
			}
			if err = appender.Append(ctx, tx, entry); err != nil {
				return err
			}
		}
		return nil
	})
}
