// Package migrationwave keeps migration waves: named lists of serial numbers an
// administrator follows while devices move to this service from another MDM.
//
// A wave is a planning list, not an authority. A serial number in one confers
// no enrolment, admission or device authority, and adding it moves nothing. A
// device's status is derived at read time from facts the server already holds:
// its enrolment, the Apple Business organisation list and activities, and
// Automated Device Enrolment refusals.
package migrationwave

import (
	"context"
	"errors"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/applebusiness"
	"github.com/m7kni/brewmdm-control-plane/internal/secrettarget"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// ReadCapability and WriteCapability are the authorities a wave needs. A wave
// is a device list, so it takes the ones device lists and groups already use.
const (
	ReadCapability  = authz.FleetRead
	WriteCapability = authz.DeviceGroupsManage
)

var (
	// ErrInvalid refuses a request outside the bounds or grammar of a wave.
	ErrInvalid = errors.New("invalid migration wave request")
	// ErrForbidden refuses a caller without the authority the call needs.
	ErrForbidden = errors.New("migration wave access is forbidden")
	// ErrNotFound reports a wave that does not exist.
	ErrNotFound = errors.New("migration wave not found")
	// ErrUnavailable reports a failed dependency.
	ErrUnavailable = errors.New("migration waves are unavailable")
	// ErrNameTaken refuses a name another wave, open or closed, already has.
	ErrNameTaken = errors.New("migration wave name is taken")
	// ErrChanged refuses an edit built on a revision that is no longer current.
	ErrChanged = errors.New("migration wave changed since it was read")
	// ErrClosed refuses a change a closed wave does not take.
	ErrClosed = errors.New("migration wave is closed")
	// ErrTooManyWaves refuses a wave beyond the open wave bound.
	ErrTooManyWaves = errors.New("too many open migration waves")
	// ErrTooManyDevices refuses devices beyond the bound of one wave.
	ErrTooManyDevices = errors.New("too many devices in the migration wave")
	// ErrNotConnected refuses a request to Apple without a connection to make it.
	ErrNotConnected = errors.New("apple business is not connected")
	// ErrDestinationChanged refuses a request confirmed for another service.
	ErrDestinationChanged = errors.New("the confirmed apple business service changed")
	// ErrDeadline refuses a migration deadline that is too soon or too far away.
	ErrDeadline = errors.New("migration deadline is out of bounds")
	// ErrNotReady refuses to schedule a wave that has a readiness blocker.
	ErrNotReady = errors.New("migration wave has a readiness blocker")
)

// AppleBusiness is what a wave needs to know about the Apple Business
// connection: this service's ID there, whether it is connected now, and what
// makes a request to Apple. The zero value is a server without a connection.
type AppleBusiness struct {
	ServerID   string
	Connected  func(context.Context) bool
	Activities *applebusiness.ActivityService
}

func (a AppleBusiness) connected(ctx context.Context) bool {
	return a.ServerID != "" && a.Connected != nil && a.Connected(ctx)
}

// Service reads and writes migration waves. Every method checks the caller's
// authority inside its own transaction.
type Service struct {
	pool   *pgxpool.Pool
	audit  audit.Appender
	apple  AppleBusiness
	limits adminapi.MigrationWaveLimits
}

// NewService builds the service with the shipped limits.
func NewService(pool *pgxpool.Pool, appender audit.Appender, apple AppleBusiness) (*Service, error) {
	if pool == nil || appender == nil {
		return nil, ErrInvalid
	}
	limits, err := adminapi.MigrationWaveLimitsV1()
	if err != nil {
		return nil, err
	}
	return &Service{pool: pool, audit: appender, apple: apple, limits: limits}, nil
}

// Wave is a wave's own details.
type Wave struct {
	ID              string     `json:"id"`
	Name            string     `json:"name"`
	Note            *string    `json:"note"`
	PlannedDeadline *time.Time `json:"plannedDeadline"`
	Revision        int64      `json:"revision"`
	CreatedAt       time.Time  `json:"createdAt"`
	UpdatedAt       time.Time  `json:"updatedAt"`
	ClosedAt        *time.Time `json:"closedAt"`
}

// Details are what an administrator writes about a wave. PlannedDeadline is a
// planning date for people; it is never sent to Apple by itself.
type Details struct {
	Name            string
	Note            *string
	PlannedDeadline *time.Time
}

// normalise trims the details and checks them against the limits. An empty
// note means no note.
func (d Details) normalise(limits adminapi.MigrationWaveLimits) (Details, error) {
	name, ok := cleanText(d.Name, limits.NameBytes, false)
	if !ok || name == "" {
		return Details{}, ErrInvalid
	}
	clean := Details{Name: name}
	if d.Note != nil {
		note, ok := cleanText(*d.Note, limits.NoteBytes, true)
		if !ok {
			return Details{}, ErrInvalid
		}
		if note != "" {
			clean.Note = &note
		}
	}
	if d.PlannedDeadline != nil {
		// PostgreSQL keeps microseconds; a year outside 1 to 9999 has no JSON form.
		at := d.PlannedDeadline.UTC().Truncate(time.Microsecond)
		if at.Year() < 1 || at.Year() > 9999 {
			return Details{}, ErrInvalid
		}
		clean.PlannedDeadline = &at
	}
	return clean, nil
}

// cleanText trims text and refuses what cannot be shown: invalid UTF-8 and
// control characters, except line breaks and tabs where lines are allowed.
func cleanText(text string, maximumBytes int, lines bool) (string, bool) {
	text = strings.TrimSpace(text)
	if len(text) > maximumBytes || !utf8.ValidString(text) {
		return "", false
	}
	for _, character := range text {
		if unicode.IsControl(character) && (!lines || character != '\n' && character != '\r' && character != '\t') {
			return "", false
		}
	}
	return text, true
}

func (s *Service) valid() bool { return s != nil && s.pool != nil && s.audit != nil }

// moment is when a snapshot was taken, and whether Apple Business was
// connected then.
type moment struct {
	now       time.Time
	connected bool
}

// withRead runs one snapshot read for a caller who may read the fleet.
func (s *Service) withRead(ctx context.Context, session auth.Session, operation func(pgx.Tx, moment) error) error {
	if !s.valid() || ctx == nil {
		return ErrInvalid
	}
	// The connection check reads settings on its own connection, so it runs
	// before this read takes one.
	connected := s.apple.connected(ctx)
	return known(store.WithTx(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		if err := auth.RequireActorCapabilityRead(ctx, tx, session, now, ReadCapability); errors.Is(err, auth.ErrSessionUnavailable) {
			return refused(ErrForbidden)
		} else if err != nil {
			return err
		}
		return refused(operation(tx, moment{now: now, connected: connected}))
	}))
}

// actor is the caller of an admitted write, as its audit entry names it.
type actor struct {
	user    uuid.UUID
	session uuid.UUID
	grant   *auth.AgentGrant
	now     time.Time
}

// withWrite runs one change for a caller who may manage device groups, holding
// that authority through commit. READ COMMITTED lets each statement see what
// a write it waited for has committed.
func (s *Service) withWrite(ctx context.Context, session auth.Session, operation func(pgx.Tx, actor) error) error {
	return s.writeWave(ctx, session, uuid.Nil, operation)
}

// A rule reads the named wave's roster, even after the wave closes.
func (s *Service) writeWave(ctx context.Context, session auth.Session, roster uuid.UUID, operation func(pgx.Tx, actor) error) error {
	if !s.valid() || ctx == nil {
		return ErrInvalid
	}
	user, sessionID, err := auth.OperationIdentity(session)
	if err != nil || session.ReadGrant != nil {
		return ErrForbidden
	}
	return known(store.WithTx(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		if roster != uuid.Nil {
			if err := secrettarget.LockGroupDelivery(ctx, tx); err != nil {
				return err
			}
		}
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		if session.AgentGrant != nil {
			err = auth.RequireAgentGrant(ctx, tx, session, WriteCapability, true)
		} else {
			err = auth.RequireRoutineSessionCapability(ctx, tx, user, sessionID, now, WriteCapability)
		}
		if errors.Is(err, auth.ErrSessionUnavailable) {
			return refused(ErrForbidden)
		} else if err != nil {
			return err
		}
		if roster != uuid.Nil {
			predicates, err := secrettarget.AccessPredicates(ctx, tx, user.String(), "migration_wave")
			if err != nil {
				return err
			}
			for _, p := range predicates {
				if p.Value == roster.String() {
					return refused(ErrForbidden)
				}
			}
		}
		return refused(operation(tx, actor{user: user, session: sessionID, grant: session.AgentGrant, now: now}))
	}))
}

// record audits one committed change of a wave and links it to the agent
// credential use that made it, if any.
func (s *Service) record(ctx context.Context, tx pgx.Tx, by actor, wave uuid.UUID, fact audit.MDMMigrationWave) error {
	fact.Actor, fact.Wave, fact.At = by.user, wave, by.now
	if by.grant != nil {
		fact.AgentCredential, fact.AgentUse = by.grant.TokenID, by.grant.UseID
	} else {
		fact.Session = by.session
	}
	entry, err := audit.NewMDMMigrationWave(fact)
	if err != nil {
		return err
	}
	if err := s.audit.Append(ctx, tx, entry); err != nil {
		return err
	}
	return auth.RecordAgentResource(ctx, tx, wave.String())
}

// known passes this package's own errors through and hides every other one
// behind ErrUnavailable, keeping its cause for the log.
func known(err error) error {
	if err == nil {
		return nil
	}
	if refusal(err) || errors.Is(err, ErrUnavailable) {
		return err
	}
	return errors.Join(ErrUnavailable, err)
}

// refusal reports an answer to the caller, as opposed to a failure.
func refusal(err error) bool {
	for _, own := range []error{ErrInvalid, ErrForbidden, ErrNotFound, ErrNameTaken, ErrChanged, ErrClosed, ErrTooManyWaves, ErrTooManyDevices, ErrNotConnected, ErrDestinationChanged, ErrDeadline, ErrNotReady} {
		if errors.Is(err, own) {
			return true
		}
	}
	return false
}

// refused keeps a refusal out of the transaction failure count.
func refused(err error) error {
	if refusal(err) {
		return store.ExpectedRollback(err)
	}
	return err
}

func parseID(value string) (uuid.UUID, error) {
	id, err := canonicalid.Read(value)
	if err != nil {
		return uuid.Nil, ErrNotFound
	}
	return id, nil
}
