// Package appsession gives the management app on an iPhone or iPad a session for
// that one device. The server mints a single-use bootstrap value, delivers it in
// the app's managed configuration and exchanges it for a session token. Both are
// stored as SHA-256 digests only.
package appsession

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/clientaddr"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
)

var (
	// ErrRefused is every refused bootstrap: unknown, spent, expired, of an
	// earlier authentication or malformed. The caller learns nothing more.
	ErrRefused = errors.New("app bootstrap refused")
	// ErrUnauthorized is every session that is not accepted.
	ErrUnauthorized = errors.New("app session is not accepted")
)

// RateLimitedError is an attempt refused before anything was spent.
type RateLimitedError struct{ RetryAfter time.Duration }

func (*RateLimitedError) Error() string { return "app session attempts are rate limited" }

// Keys derives a bootstrap value from the instance key.
type Keys interface {
	AppBootstrapMACInTx(ctx context.Context, tx pgx.Tx, binding []byte) ([sha256.Size]byte, error)
}

// BundleSource reads the management app's bundle identifier named in Settings.
type BundleSource func(ctx context.Context, tx pgx.Tx) (string, error)

// Service mints bootstraps, exchanges them and resolves sessions.
type Service struct {
	pool    *pgxpool.Pool
	keys    Keys
	bundle  BundleSource
	devices *clientaddr.Limiter
	// refusals bounds the audit rows of refused exchanges. It refuses nothing.
	refusals *clientaddr.Limiter
}

// NewService builds the service.
func NewService(pool *pgxpool.Pool, keys Keys, bundle BundleSource) (*Service, error) {
	if pool == nil || keys == nil || bundle == nil {
		return nil, errors.New("app session database, key and settings dependencies are required")
	}
	return &Service{
		pool: pool, keys: keys, bundle: bundle,
		devices:  clientaddr.NewLimiter(limits.DeviceAttempts, limits.DeviceWindowSeconds, limits.TrackedLimiterKeys),
		refusals: clientaddr.NewLimiter(limits.RefusalAuditRows, limits.RefusalAuditWindowSeconds, limits.TrackedLimiterKeys),
	}, nil
}

// Session is what the app is given once. The token is not stored.
type Session struct {
	Token     string
	ExpiresAt time.Time
}

// Identity is the one enrolment a session belongs to.
type Identity struct {
	Session, Enrolment, Generation uuid.UUID
}

// sessionLiveSQL is liveSQL and, for a session, no report made since it began
// that the app is gone. A user can remove an app without the install record
// changing. A list of installed applications that leaves the app out says so
// (an incomplete or unreadable list is stored as invalid and says nothing), and
// so does declarative status for an app it manages. A bootstrap does not take
// these clauses: it waits in the configuration for the app to come back.
func sessionLiveSQL(alias, bundle string) string {
	return liveSQL(alias, bundle) + ` AND NOT EXISTS (SELECT 1 FROM mdm_inventory_facts l WHERE l.enrolment_id=` + alias + `.enrolment_id
  AND l.request_type='InstalledApplicationList' AND l.path='InstalledApplicationList/InstalledApplicationList'
  AND l.observed_at>` + alias + `.created_at AND l.value->>'state'='reported'
  AND NOT EXISTS (SELECT 1 FROM jsonb_array_elements(CASE WHEN jsonb_typeof(l.value->'items')='array' THEN l.value->'items' ELSE '[]'::jsonb END) app
   WHERE lower(app->>'Identifier')=lower(` + bundle + `)))
 AND NOT EXISTS (SELECT 1 FROM mdm_declaration_status_facts f WHERE f.enrolment_id=` + alias + `.enrolment_id AND f.status_item='app.managed.list'
  AND lower(f.path)=lower('app.managed.list[' || ` + bundle + ` || ']') AND f.value->>'state'='managed-but-uninstalled' AND f.observed_at>` + alias + `.created_at
  AND ` + statusfacts.CurrentGenerationFactPredicate("f") + `)`
}

// liveSQL holds while the row named alias can still belong to the app: its
// enrolment has not authenticated again, left or been erased, and the install
// the row was made for is still there and still the management app's. bundle is
// the query parameter holding the app's bundle identifier.
func liveSQL(alias, bundle string) string {
	return `EXISTS (SELECT 1 FROM mdm_enrolments e JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id
 JOIN mdm_apps_books_installs i ON i.enrolment_id=e.id AND i.id=` + alias + `.install_id AND i.retired_at IS NULL
 JOIN mdm_apps_books_asset_bundles ab ON ab.adam_id=i.adam_id AND lower(ab.bundle_identifier)=lower(` + bundle + `)
 WHERE e.id=` + alias + `.enrolment_id AND e.enabled AND NOT e.checked_out AND e.enrolment_type IN ('device','user-enrollment-device') AND e.user_channel_id IS NULL
 AND d.authentication_generation=` + alias + `.authentication_generation
 AND NOT EXISTS (SELECT 1 FROM mdm_retired_device_channels r WHERE r.device_channel_id=e.device_channel_id)
 AND NOT EXISTS (SELECT 1 FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id
  WHERE q.enrolment_id=e.id AND c.request_type='EraseDevice' AND q.state='acknowledged' AND q.updated_at>=` + alias + `.created_at))`
}

// lockEnrolment serialises minting and exchange for one enrolment. The row lock
// comes first, so that a caller already holding the enrolment cannot deadlock
// with one holding only the advisory lock.
func lockEnrolment(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID) error {
	if _, err := tx.Exec(ctx, `SELECT 1 FROM mdm_enrolments WHERE id=$1 FOR KEY SHARE`, enrolment); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "brewmdm.app-session/v1:"+enrolment.String())
	return err
}

func (s *Service) value(ctx context.Context, tx pgx.Tx, id, enrolment, generation uuid.UUID) (string, error) {
	binding := make([]byte, 0, 3*len(id))
	binding = append(append(append(binding, id[:]...), enrolment[:]...), generation[:]...)
	mac, err := s.keys.AppBootstrapMACInTx(ctx, tx, binding)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(mac[:]), nil
}

// Bootstrap answers the bootstrap the device's managed configuration carries
// now, minting one when the device has the app, no live session and no value
// still to be used. A session never used and no longer new is not live: it is
// ended here. It answers a zero id and an empty value otherwise. Repeated
// calls answer the same value until it is spent or expires.
func (s *Service) Bootstrap(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, bundle string) (uuid.UUID, string, error) {
	var install uuid.UUID
	var generation pgtype.UUID
	err := tx.QueryRow(ctx, `SELECT i.id,d.authentication_generation
 FROM mdm_enrolments e JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id
 JOIN mdm_apps_books_installs i ON i.enrolment_id=e.id AND i.retired_at IS NULL
 JOIN mdm_apps_books_asset_bundles b ON b.adam_id=i.adam_id AND lower(b.bundle_identifier)=lower($2)
 WHERE e.id=$1 AND e.enabled AND NOT e.checked_out AND e.enrolment_type IN ('device','user-enrollment-device') AND e.user_channel_id IS NULL
 ORDER BY i.created_at DESC,i.id LIMIT 1`, enrolment, bundle).Scan(&install, &generation)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && !generation.Valid {
		return uuid.Nil, "", nil
	}
	if err != nil {
		return uuid.Nil, "", err
	}
	current := uuid.UUID(generation.Bytes)
	if err := lockEnrolment(ctx, tx, enrolment); err != nil {
		return uuid.Nil, "", err
	}
	// An app removed and put back gets a new bootstrap.
	if err := s.EndLost(ctx, tx, enrolment, bundle); err != nil {
		return uuid.Nil, "", err
	}
	// A session no request has used may be one whose answer never reached the
	// app, which then holds a spent bootstrap and nothing else. After a short
	// wait it stops standing in the way of a new one.
	if err := endUnreceived(ctx, tx, enrolment); err != nil {
		return uuid.Nil, "", err
	}
	var live bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM mdm_app_sessions WHERE enrolment_id=$1 AND ended_at IS NULL)`, enrolment).Scan(&live); err != nil || live {
		return uuid.Nil, "", err
	}
	var id uuid.UUID
	err = tx.QueryRow(ctx, `SELECT b.id FROM mdm_app_bootstraps b
 WHERE b.enrolment_id=$1 AND b.spent_at IS NULL AND b.expires_at>clock_timestamp() AND b.install_id=$3 AND `+liveSQL("b", "$2")+`
 ORDER BY b.created_at DESC,b.id LIMIT 1`, enrolment, bundle, install).Scan(&id)
	if err == nil {
		value, err := s.value(ctx, tx, id, enrolment, current)
		return id, value, err
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, "", err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM mdm_app_bootstraps WHERE enrolment_id=$1 AND spent_at IS NULL`, enrolment); err != nil {
		return uuid.Nil, "", err
	}
	id = uuid.New()
	value, err := s.value(ctx, tx, id, enrolment, current)
	if err != nil {
		return uuid.Nil, "", err
	}
	digest := sha256.Sum256([]byte(value))
	if _, err := tx.Exec(ctx, `INSERT INTO mdm_app_bootstraps(id,enrolment_id,authentication_generation,install_id,value_digest,created_at,expires_at)
 VALUES($1,$2,$3,$4,$5,clock_timestamp(),clock_timestamp()+make_interval(secs => $6))`, id, enrolment, current, install, digest[:], limits.BootstrapLifetimeSeconds); err != nil {
		return uuid.Nil, "", err
	}
	return id, value, nil
}

// endUnreceived ends the sessions no request has used in time, and records each.
func endUnreceived(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID) error {
	rows, err := tx.Query(ctx, `UPDATE mdm_app_sessions SET ended_at=clock_timestamp()
 WHERE enrolment_id=$1 AND ended_at IS NULL AND last_seen_at IS NULL AND created_at<=clock_timestamp()-make_interval(secs => $2)
 RETURNING id`, enrolment, limits.UnreceivedSessionSeconds)
	if err != nil {
		return err
	}
	ended, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil {
		return err
	}
	for _, session := range ended {
		if err := record(ctx, tx, func(at time.Time) (audit.Entry, error) {
			return audit.NewMDMAppSessionEnded(enrolment, session, at)
		}); err != nil {
			return err
		}
	}
	return nil
}

// Exchange spends a bootstrap and returns a session for its enrolment, ending
// any earlier one. Every refusal takes the same single lookup, whatever is
// wrong with the value; a malformed value is passed as empty.
func (s *Service) Exchange(ctx context.Context, value string) (Session, error) {
	digest := sha256.Sum256([]byte(value))
	var session Session
	var refusal error
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		session, refusal = Session{}, nil
		bundle, err := s.bundle(ctx, tx)
		if err != nil {
			return err
		}
		var bootstrap, enrolment, generation, install uuid.UUID
		var usable bool
		err = tx.QueryRow(ctx, `SELECT b.id,b.enrolment_id,b.authentication_generation,b.install_id,
 b.spent_at IS NULL AND b.expires_at>clock_timestamp() AND `+liveSQL("b", "$2")+`
 FROM mdm_app_bootstraps b WHERE b.value_digest=$1`, digest[:], bundle).Scan(&bootstrap, &enrolment, &generation, &install, &usable)
		if errors.Is(err, pgx.ErrNoRows) {
			// A stranger's value counts against no device: only the audit
			// rows such values write are bounded, all of them together.
			refusal = ErrRefused
			return s.recordRefusal(ctx, tx, "unknown", audit.NewMDMAppSessionRefused)
		}
		if err != nil {
			return err
		}
		if !usable {
			refusal = ErrRefused
			return s.recordRefusal(ctx, tx, "bootstrap:"+bootstrap.String(), audit.NewMDMAppSessionRefused)
		}
		if wait, ok := s.devices.Take(enrolment.String(), time.Now()); !ok {
			refusal = &RateLimitedError{RetryAfter: wait}
			return s.recordRefusal(ctx, tx, "device:"+enrolment.String(), func(at time.Time) (audit.Entry, error) {
				return audit.NewMDMAppSessionRateLimited(enrolment, at)
			})
		}
		if err := lockEnrolment(ctx, tx, enrolment); err != nil {
			return err
		}
		spent, err := tx.Exec(ctx, `UPDATE mdm_app_bootstraps SET spent_at=clock_timestamp() WHERE id=$1 AND spent_at IS NULL`, bootstrap)
		if err != nil {
			return err
		}
		if spent.RowsAffected() != 1 {
			refusal = ErrRefused
			return s.recordRefusal(ctx, tx, "bootstrap:"+bootstrap.String(), audit.NewMDMAppSessionRefused)
		}
		if _, err := tx.Exec(ctx, `UPDATE mdm_app_sessions SET ended_at=clock_timestamp() WHERE enrolment_id=$1 AND ended_at IS NULL`, enrolment); err != nil {
			return err
		}
		secret := make([]byte, sha256.Size)
		if _, err := rand.Read(secret); err != nil {
			return err
		}
		token := base64.RawURLEncoding.EncodeToString(secret)
		tokenDigest := sha256.Sum256([]byte(token))
		id := uuid.New()
		var expires time.Time
		if err := tx.QueryRow(ctx, `INSERT INTO mdm_app_sessions(id,enrolment_id,authentication_generation,install_id,bootstrap_id,token_digest,created_at,expires_at)
 VALUES($1,$2,$3,$4,$5,$6,clock_timestamp(),clock_timestamp()+make_interval(secs => $7)) RETURNING expires_at`,
			id, enrolment, generation, install, bootstrap, tokenDigest[:], limits.SessionLifetimeSeconds).Scan(&expires); err != nil {
			return err
		}
		session = Session{Token: token, ExpiresAt: expires.UTC()}
		return record(ctx, tx, func(at time.Time) (audit.Entry, error) {
			return audit.NewMDMAppSessionCreated(enrolment, id, at)
		})
	})
	if err != nil {
		return Session{}, err
	}
	if refusal != nil {
		return Session{}, refusal
	}
	return session, nil
}

// recordRefusal writes a refusal's audit row while key has rows left in its
// window.
func (s *Service) recordRefusal(ctx context.Context, tx pgx.Tx, key string, build func(time.Time) (audit.Entry, error)) error {
	if _, ok := s.refusals.Take(key, time.Now()); !ok {
		return nil
	}
	return record(ctx, tx, build)
}

func record(ctx context.Context, tx pgx.Tx, build func(time.Time) (audit.Entry, error)) error {
	var at time.Time
	if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&at); err != nil {
		return err
	}
	// The driver answers in the local zone; an audit time is UTC.
	entry, err := build(at.UTC())
	if err != nil {
		return err
	}
	return audit.NewPostgresAppender().Append(ctx, tx, entry)
}

// Resolve answers the one enrolment behind a session token, inside the caller's
// transaction, and records when the app last called and its version. A route
// reads only that enrolment's data; none takes a device identifier.
func (s *Service) Resolve(ctx context.Context, tx pgx.Tx, token, appVersion string) (Identity, error) {
	if token == "" || len(token) > limits.SessionTokenMaxBytes {
		return Identity{}, ErrUnauthorized
	}
	bundle, err := s.bundle(ctx, tx)
	if err != nil {
		return Identity{}, err
	}
	if len(appVersion) > limits.AppVersionMaxBytes {
		appVersion = ""
	}
	digest := sha256.Sum256([]byte(token))
	var identity Identity
	err = tx.QueryRow(ctx, `UPDATE mdm_app_sessions s SET last_seen_at=clock_timestamp(),app_version=COALESCE(NULLIF($3::text,''),s.app_version)
 WHERE s.token_digest=$1 AND s.ended_at IS NULL AND s.expires_at>clock_timestamp() AND `+sessionLiveSQL("s", "$2")+`
 RETURNING s.id,s.enrolment_id,s.authentication_generation`, digest[:], bundle, appVersion).Scan(&identity.Session, &identity.Enrolment, &identity.Generation)
	if errors.Is(err, pgx.ErrNoRows) {
		return Identity{}, ErrUnauthorized
	}
	if err != nil {
		return Identity{}, err
	}
	return identity, nil
}

// EndLost ends for good the session of an enrolment that is no longer
// acceptable, so that a later report cannot revive it.
func (s *Service) EndLost(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, bundle string) error {
	_, err := tx.Exec(ctx, `UPDATE mdm_app_sessions s SET ended_at=clock_timestamp()
 WHERE s.enrolment_id=$1 AND s.ended_at IS NULL AND (s.expires_at<=clock_timestamp() OR NOT (`+sessionLiveSQL("s", "$2")+`))`, enrolment, bundle)
	return err
}

// endRefused is EndLost for the token Resolve refused. It takes a transaction
// of its own, because the refusing one rolls back.
func (s *Service) endRefused(ctx context.Context, token string) error {
	if token == "" || len(token) > limits.SessionTokenMaxBytes {
		return nil
	}
	digest := sha256.Sum256([]byte(token))
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var enrolment uuid.UUID
		err := tx.QueryRow(ctx, `SELECT enrolment_id FROM mdm_app_sessions WHERE token_digest=$1 AND ended_at IS NULL`, digest[:]).Scan(&enrolment)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		bundle, err := s.bundle(ctx, tx)
		if err != nil {
			return err
		}
		return s.EndLost(ctx, tx, enrolment, bundle)
	})
}
