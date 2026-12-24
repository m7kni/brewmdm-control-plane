package runtimesettings

import (
	"context"
	"errors"
	"slices"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/email"
	"github.com/m7kni/brewmdm-control-plane/internal/endpointsecret"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// This private row is not a registered setting. Only the sealed envelope and
// a test outcome belong in its value; the generic Settings API cannot expose
// or edit it. The audit event records presence, never the envelope.
const outboundMailKey = "mail.connection"

// The singleton's scope is fixed in AAD, not supplied by the stored envelope.
var outboundMailRecord = uuid.NewSHA1(uuid.NameSpaceOID, []byte("brewmdm/outbound-mail")).String()

// OutboundMail holds the saved connection and the revision loaded at startup.
// Network tests use the saved settings, not the process snapshot.
type OutboundMail struct {
	pool           *pgxpool.Pool
	cipher         endpointsecret.Cipher
	newSender      func(email.Config) (email.Sender, error)
	activeRevision int64
}

// LoadOutboundMail loads one immutable connection snapshot for the delivery workers.
func LoadOutboundMail(ctx context.Context, pool *pgxpool.Pool, cipher endpointsecret.Cipher, newSender func(email.Config) (email.Sender, error)) (*OutboundMail, email.Config, email.Sender, error) {
	mail := &OutboundMail{pool: pool, cipher: cipher, newSender: newSender}
	row, err := mail.saved(ctx)
	if err != nil {
		return nil, email.Config{}, nil, err
	}
	mail.activeRevision = row.revision
	cfg, err := row.config()
	if err != nil {
		return nil, email.Config{}, nil, err
	}
	sender, err := newSender(cfg)
	return mail, cfg, sender, err
}

// OutboundMailView contains no credential, ciphertext or test recipient.
type OutboundMailView struct {
	Revision       int64  `json:"revision"`
	RestartPending bool   `json:"restartPending"`
	State          string `json:"state"`
	Transport      string `json:"transport"`
	FromAddress    string `json:"fromAddress"`
	FromName       string `json:"fromName"`
	AccountID      string `json:"accountId"`
}

type savedMail struct {
	revision int64
	input    *email.ConnectionInput
	tested   *bool
}

func (row savedMail) config() (email.Config, error) {
	if row.input == nil {
		return email.Config{}, nil
	}
	return row.input.Config()
}

func (mail *OutboundMail) saved(ctx context.Context) (savedMail, error) {
	var row savedMail
	var err error
	row.revision, row.tested, row.input, err = readConnection[email.ConnectionInput](ctx, mail.pool, mail.cipher, outboundMailKey, outboundMailRecord)
	if err != nil {
		return savedMail{}, err
	}
	return row, nil
}

func (mail *OutboundMail) view(row savedMail) OutboundMailView {
	view := OutboundMailView{Revision: row.revision, RestartPending: row.revision != mail.activeRevision, State: "unconfigured"}
	if row.input != nil {
		view.Transport, view.FromAddress, view.FromName, view.AccountID = row.input.Transport, row.input.FromAddress, row.input.FromName, row.input.AccountID
		view.State = "not-tested"
		if row.tested != nil {
			view.State = "failed"
			if *row.tested {
				view.State = "usable"
			}
		}
	}
	return view
}

// Read returns the masked saved connection state.
func (mail *OutboundMail) Read(ctx context.Context, session auth.Session) (OutboundMailView, error) {
	if err := store.WithTx(ctx, mail.pool, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		return authorizeMail(ctx, tx, session, false, false)
	}); err != nil {
		return OutboundMailView{}, err
	}
	row, err := mail.saved(ctx)
	return mail.view(row), err
}

// Save replaces the connection and credential, or disconnects when input is nil.
func (mail *OutboundMail) Save(ctx context.Context, session auth.Session, expected int64, input *email.ConnectionInput) (OutboundMailView, error) {
	if expected < 0 {
		return OutboundMailView{}, ErrInvalidValue
	}
	if input != nil {
		if _, err := input.Config(); err != nil {
			return OutboundMailView{}, ErrInvalidValue
		}
	}
	next, err := saveConnection(ctx, mail.pool, mail.cipher, session, outboundMailKey, outboundMailRecord, expected, input)
	if err != nil {
		return OutboundMailView{}, err
	}
	return mail.view(savedMail{revision: next, input: input}), nil
}

// Test sends to the supplied address using the saved connection. It cannot
// attest a newer revision if the connection is replaced during the send.
func (mail *OutboundMail) Test(ctx context.Context, session auth.Session, expected int64, recipient string) (OutboundMailView, error) {
	to, err := email.CanonicalRecipient(recipient)
	if err != nil || expected < 1 {
		return OutboundMailView{}, ErrInvalidValue
	}
	// Finish the admission transaction before reading the saved connection or
	// calling the test sender. No authority or settings lock spans the send.
	if err := store.WithTx(ctx, mail.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		err := authorizeMailTest(ctx, tx, session)
		if errors.Is(err, ErrForbidden) {
			return store.ExpectedRollback(err)
		}
		return err
	}); err != nil {
		if errors.Is(err, ErrForbidden) {
			return OutboundMailView{}, ErrForbidden
		}
		return OutboundMailView{}, ErrUnavailable
	}
	row, err := mail.saved(ctx)
	if err != nil {
		return OutboundMailView{}, err
	}
	if row.revision != expected || row.input == nil {
		return OutboundMailView{}, ErrConflict
	}
	cfg, err := row.config()
	if err != nil {
		return OutboundMailView{}, ErrUnavailable
	}
	sender, err := mail.newSender(cfg)
	if err != nil {
		return OutboundMailView{}, ErrUnavailable
	}
	receipt, err := email.SendTest(ctx, sender, email.Message{To: []string{to}, From: cfg.From, Subject: "BrewMDM test email", Text: "Your outbound email connection sent this message.", HTML: "<p>Your outbound email connection sent this message.</p>"})
	outcome := audit.OutboundMailTestUnknown
	if err == nil {
		switch {
		case receipt.Accepted(to):
			outcome = audit.OutboundMailTestAccepted
		case !receipt.PriorAttemptInDoubt && slices.Contains(receipt.PermanentBounces, to):
			outcome = audit.OutboundMailTestNotAccepted
		}
	}
	if err := mail.recordTest(ctx, session, row.revision, outcome); err != nil {
		return OutboundMailView{}, err
	}
	succeeded := outcome == audit.OutboundMailTestAccepted
	row.tested = &succeeded
	return mail.view(row), nil
}

func authorizeMailTest(ctx context.Context, tx pgx.Tx, session auth.Session) error {
	if session.ReadGrant != nil {
		return ErrForbidden
	}
	if session.AgentGrant == nil {
		return authorizeMail(ctx, tx, session, true, false)
	}
	if _, _, err := auth.OperationIdentity(session); err != nil {
		return ErrForbidden
	}
	err := auth.RequireAgentGrant(ctx, tx, session, WriteCapability, true)
	if errors.Is(err, auth.ErrSessionUnavailable) {
		return ErrForbidden
	}
	if err != nil {
		return ErrUnavailable
	}
	return nil
}

func (mail *OutboundMail) recordTest(ctx context.Context, session auth.Session, revision int64, outcome audit.OutboundMailTestOutcome) error {
	err := store.WithTx(ctx, mail.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := authorizeMailTest(ctx, tx, session); err != nil {
			return ErrUnavailable
		}
		actor, sid, err := auth.OperationIdentity(session)
		if err != nil {
			return ErrUnavailable
		}
		result, err := tx.Exec(ctx, `UPDATE runtime_settings SET value=jsonb_build_array(value->0,$3::boolean) WHERE key=$1 AND revision=$2`, outboundMailKey, revision, outcome == audit.OutboundMailTestAccepted)
		if err != nil {
			return ErrUnavailable
		}
		if result.RowsAffected() != 1 {
			return store.ExpectedRollback(ErrConflict)
		}
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		fact, err := audit.NewOutboundMailTestRecorded(audit.OutboundMailTestFact{Actor: actor, Session: sid, Revision: revision, Outcome: outcome, At: now})
		if err != nil {
			return ErrUnavailable
		}
		auditCtx := ctx
		if session.AgentGrant != nil {
			auditCtx = audit.WithAgentUse(ctx, session.AgentGrant.UseID)
		}
		if err := audit.NewPostgresAppender().Append(auditCtx, tx, fact); err != nil {
			return ErrUnavailable
		}
		return nil
	})
	if errors.Is(err, ErrConflict) {
		return ErrConflict
	}
	if err != nil {
		// Nothing in this transaction can retract the test submission, and a
		// lost COMMIT reply is not proof that the settings update rolled back.
		return ErrUnavailable
	}
	return nil
}

func authorizeMail(ctx context.Context, tx pgx.Tx, session auth.Session, write, fresh bool) error {
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return ErrUnavailable
	}
	if write {
		err = auth.RequireActorCapability(ctx, tx, session, now, WriteCapability, auth.Proof(fresh))
	} else {
		err = auth.RequireActorCapabilityRead(ctx, tx, session, now, ReadCapability)
	}
	if errors.Is(err, auth.ErrSessionUnavailable) {
		return ErrForbidden
	}
	if err != nil {
		return ErrUnavailable
	}
	return nil
}
