package appsbooks

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
)

var (
	ErrCustody          = errors.New("apps and books custody unavailable")
	ErrCustodyForbidden = errors.New("apps and books custody forbidden")
	ErrCustodyDisabled  = errors.New("apps and books custody disabled")
)

// CustodyEnvelope requires new, dedicated cryptographic purpose methods. No
// ADE/push envelope implements this contract by coincidence. The concrete DEK
// manager adapter is root-owned and deliberately not composed in this slice.
type CustodyEnvelope interface {
	SealMDMAppsBooksToken(context.Context, string, []byte, int) ([]byte, error)
	OpenMDMAppsBooksToken(context.Context, string, []byte, int) ([]byte, error)
	SealMDMAppsBooksWebhook(context.Context, string, []byte, int) ([]byte, error)
	OpenMDMAppsBooksWebhook(context.Context, string, []byte, int) ([]byte, error)
}
type VerifiedLibrary struct {
	LibraryUID string
	MdmInfo    MdmInfo
	ExpiresAt  time.Time
}

// This injected process edge returns typed evidence from a bounded read-only
// verification request. There is no production provider implementation here.
type CandidateVerifier func(context.Context, []byte, Unit) (VerifiedLibrary, error)
type CustodyConfig struct {
	Enabled    bool
	Pool       *pgxpool.Pool
	InstanceID uuid.UUID
	Envelope   CustodyEnvelope
	Verify     CandidateVerifier
}
type Custody struct {
	config CustodyConfig
	bounds custodyBounds
}

func NewCustody(config CustodyConfig) (*Custody, error) {
	b, err := readCustodyBounds(limitsJSON)
	if err != nil {
		return nil, ErrCustody
	}
	c := &Custody{config: config, bounds: b}
	if !config.Enabled {
		return c, nil
	}
	if config.Pool == nil || config.InstanceID == uuid.Nil || config.Envelope == nil || config.Verify == nil {
		return nil, ErrCustody
	}
	return c, nil
}
func (c *Custody) enabled() error {
	if c == nil || !c.config.Enabled {
		return ErrCustodyDisabled
	}
	return nil
}
func (c *Custody) operation(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, time.Duration(c.bounds.RequestSeconds)*time.Second)
}

type custodyAdmission func(context.Context, pgx.Tx, auth.Session, time.Time) error

func (c *Custody) tx(ctx context.Context, session *auth.Session, f func(pgx.Tx, time.Time) error, finalChecks ...func(pgx.Tx, time.Time) error) error {
	return c.authorizedTx(ctx, session, c.authorize, f, finalChecks...)
}

// stepUpTx is tx for an operation that carries the Apps and Books token
// itself (secret material): it keeps the step-up (owner decision P4, #1550).
func (c *Custody) stepUpTx(ctx context.Context, session *auth.Session, f func(pgx.Tx, time.Time) error, finalChecks ...func(pgx.Tx, time.Time) error) error {
	return c.authorizedTx(ctx, session, c.authorizeStepUp, f, finalChecks...)
}

func (c *Custody) authorizedTx(ctx context.Context, session *auth.Session, admit custodyAdmission, f func(pgx.Tx, time.Time) error, finalChecks ...func(pgx.Tx, time.Time) error) error {
	tx, err := c.config.Pool.Begin(ctx)
	if err != nil {
		return ErrCustody
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err = tx.Exec(ctx, `SELECT set_config('lock_timeout',$1,true)`, (time.Duration(c.bounds.CustodyLockSeconds) * time.Second).String()); err != nil {
		return ErrCustody
	}
	now, err := databaseTime(ctx, tx)
	if err != nil {
		return ErrCustody
	}
	if session != nil {
		if err = admit(ctx, tx, *session, now); err != nil {
			return err
		}
	}
	if err = f(tx, now); err != nil {
		return closedCustodyError(err)
	}
	now, err = databaseTime(ctx, tx)
	if err != nil {
		return ErrCustody
	}
	if session != nil {
		if err = admit(ctx, tx, *session, now); err != nil {
			return err
		}
	}
	for _, check := range finalChecks {
		if err = check(tx, now); err != nil {
			return closedCustodyError(err)
		}
	}
	if err = tx.Commit(ctx); err != nil {
		return ErrCustody
	}
	return nil
}
func databaseTime(ctx context.Context, tx pgx.Tx) (time.Time, error) {
	var now time.Time
	err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now)
	return now.UTC(), err
}

// authorize is custody authority on the signed-in native Owner session:
// Apps and Books custody is routine (owner decision P4, #1550) except where
// the operation carries the token itself (authorizeStepUp).
func (c *Custody) authorize(ctx context.Context, tx pgx.Tx, s auth.Session, now time.Time) error {
	return c.authorizeOwner(ctx, tx, s, now, auth.SignedIn)
}

// authorizeStepUp is authorize with the passkey window: uploading the Apps
// and Books token (StageImport, OwnerSetup.Register) is a secret-bearing
// upload and keeps the step-up.
func (c *Custody) authorizeStepUp(ctx context.Context, tx pgx.Tx, s auth.Session, now time.Time) error {
	return c.authorizeOwner(ctx, tx, s, now, auth.StepUp)
}

func (c *Custody) authorizeOwner(ctx context.Context, tx pgx.Tx, s auth.Session, now time.Time, proof auth.Proof) error {
	err := auth.RequireActorAdministrative(ctx, tx, s, now, proof)
	if errors.Is(err, auth.ErrSessionUnavailable) {
		return ErrCustodyForbidden
	}
	if err != nil {
		return ErrCustody
	}
	return c.authorizeInstance(ctx, tx)
}

func (c *Custody) authorizeInstance(ctx context.Context, tx pgx.Tx) error {
	var instance uuid.UUID
	if tx.QueryRow(ctx, `SELECT instance_id FROM brewmdm_instance_identity WHERE singleton`).Scan(&instance) != nil || instance != c.config.InstanceID {
		return ErrCustody
	}
	return nil
}
func closedCustodyError(err error) error {
	for _, known := range []error{ErrInvalid, ErrConflict, ErrOwnership, ErrCustody, ErrCustodyForbidden, ErrCustodyDisabled} {
		if errors.Is(err, known) {
			return known
		}
	}
	return ErrCustody
}

type custodyHead struct {
	revision    int64
	version     pgtype.UUID
	eligibility int64
	quarantined bool
	unit        Unit
}

func lockCustody(ctx context.Context, tx pgx.Tx, id uuid.UUID) (custodyHead, error) {
	unit, err := lockUnit(ctx, tx, id)
	if err != nil {
		return custodyHead{}, err
	}
	if _, err = tx.Exec(ctx, `INSERT INTO mdm_apps_books_custody_heads(unit_id) VALUES($1) ON CONFLICT DO NOTHING`, id); err != nil {
		return custodyHead{}, err
	}
	h := custodyHead{unit: unit}
	err = tx.QueryRow(ctx, `SELECT revision,credential_version,eligibility_revision,quarantined FROM mdm_apps_books_custody_heads WHERE unit_id=$1 FOR UPDATE`, id).Scan(&h.revision, &h.version, &h.eligibility, &h.quarantined)
	return h, err
}

type custodyBinding struct {
	FormatVersion   int        `json:"formatVersion"`
	RecordKind      string     `json:"recordKind"`
	InstanceID      uuid.UUID  `json:"instanceId"`
	UnitID          uuid.UUID  `json:"unitId"`
	LibraryUID      string     `json:"libraryUid"`
	RecordID        uuid.UUID  `json:"recordId"`
	MdmInfo         MdmInfo    `json:"expectedMdmInfo"`
	ExpiresAt       time.Time  `json:"expiresAt"`
	SupportedExpiry *time.Time `json:"supportedInputExpiry,omitempty"`
	SourceCandidate *uuid.UUID `json:"sourceCandidate,omitempty"`
	EndpointID      *uuid.UUID `json:"endpointId,omitempty"`
	Material        []byte     `json:"material"`
}

func (custodyBinding) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "[apps and books binding redacted]")
}

type custodyRecord struct {
	actor                                 uuid.UUID
	id, unit, instance                    uuid.UUID
	kind, uid                             string
	claim                                 MdmInfo
	expected                              int64
	source                                pgtype.UUID
	supported, expiry, provider, verified pgtype.Timestamptz
	endpoint                              pgtype.UUID
	sealed                                []byte
}

func readCustodyRecord(ctx context.Context, q interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}, id uuid.UUID) (custodyRecord, error) {
	var r custodyRecord
	var claim []byte
	err := q.QueryRow(ctx, `SELECT id,unit_id,instance_id,kind,library_uid,mdm_info,expected_revision,source_candidate,supported_expiry,expires_at,provider_expiry,verified_at,endpoint_id,sealed,imported_by FROM mdm_apps_books_custody_records WHERE id=$1`, id).Scan(&r.id, &r.unit, &r.instance, &r.kind, &r.uid, &claim, &r.expected, &r.source, &r.supported, &r.expiry, &r.provider, &r.verified, &r.endpoint, &r.sealed, &r.actor)
	if err != nil || json.Unmarshal(claim, &r.claim) != nil {
		return r, ErrCustody
	}
	return r, nil
}
func (c *Custody) seal(ctx context.Context, b custodyBinding) ([]byte, error) {
	raw, err := json.Marshal(b)
	if err != nil {
		return nil, ErrCustody
	}
	defer clear(raw)
	if len(raw) > c.bounds.CustodyPlaintextBytes {
		return nil, ErrInvalid
	}
	if b.RecordKind == "webhook-secret" {
		return c.config.Envelope.SealMDMAppsBooksWebhook(ctx, b.RecordID.String(), raw, c.bounds.CustodyPlaintextBytes)
	}
	return c.config.Envelope.SealMDMAppsBooksToken(ctx, b.RecordID.String(), raw, c.bounds.CustodyPlaintextBytes)
}
func (c *Custody) open(ctx context.Context, r custodyRecord) (custodyBinding, error) {
	var b custodyBinding
	var raw []byte
	var err error
	if len(r.sealed) > c.bounds.CustodyPlaintextBytes+c.bounds.ResponseBytes {
		return b, ErrCustody
	}
	if r.kind == "webhook-secret" {
		raw, err = c.config.Envelope.OpenMDMAppsBooksWebhook(ctx, r.id.String(), r.sealed, c.bounds.CustodyPlaintextBytes)
	} else {
		raw, err = c.config.Envelope.OpenMDMAppsBooksToken(ctx, r.id.String(), r.sealed, c.bounds.CustodyPlaintextBytes)
	}
	defer clear(raw)
	if err != nil || len(raw) > c.bounds.CustodyPlaintextBytes || strictBindingJSON(raw, &b) != nil {
		clear(b.Material)
		return custodyBinding{}, ErrCustody
	}
	invalid := func() (custodyBinding, error) { clear(b.Material); return custodyBinding{}, ErrCustody }
	if b.FormatVersion != 1 || b.RecordKind != r.kind || b.RecordID != r.id || b.InstanceID != c.config.InstanceID || b.InstanceID != r.instance || b.UnitID != r.unit || b.LibraryUID != r.uid || b.MdmInfo != r.claim || !b.ExpiresAt.Equal(r.expiry.Time) || len(b.Material) == 0 {
		return invalid()
	}
	switch r.kind {
	case "import-candidate":
		if b.SourceCandidate != nil || b.EndpointID != nil || b.SupportedExpiry == nil || !r.supported.Valid || !b.SupportedExpiry.Equal(r.supported.Time) || len(b.Material) > c.bounds.CustodyTokenBytes {
			return invalid()
		}
	case "runtime-token":
		if b.EndpointID != nil || b.SupportedExpiry == nil || !r.supported.Valid || !b.SupportedExpiry.Equal(r.supported.Time) || b.SourceCandidate == nil || !r.source.Valid || *b.SourceCandidate != uuid.UUID(r.source.Bytes) || !r.provider.Valid || !r.verified.Valid || !r.expiry.Time.Equal(earlier(r.supported.Time, r.provider.Time)) || len(b.Material) > c.bounds.CustodyTokenBytes {
			return invalid()
		}
	case "webhook-secret":
		if b.SourceCandidate != nil || b.SupportedExpiry != nil || b.EndpointID == nil || !r.endpoint.Valid || *b.EndpointID != uuid.UUID(r.endpoint.Bytes) || len(b.Material) != c.bounds.WebhookSecretBytes {
			return invalid()
		}
	default:
		return invalid()
	}
	return b, nil
}
func earlier(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}
func deadline(now time.Time, seconds int) (time.Time, error) {
	d := now.Add(time.Duration(seconds) * time.Second)
	if !d.After(now) || d.Year() > 9999 {
		return time.Time{}, ErrInvalid
	}
	return d.UTC().Truncate(time.Microsecond), nil
}
func insertCustodyRecord(ctx context.Context, tx pgx.Tx, b custodyBinding, expected int64, actor uuid.UUID, sealed []byte, provider, verified *time.Time) error {
	claim, _ := json.Marshal(b.MdmInfo)
	_, err := tx.Exec(ctx, `INSERT INTO mdm_apps_books_custody_records(id,unit_id,instance_id,kind,library_uid,mdm_info,expected_revision,source_candidate,supported_expiry,expires_at,provider_expiry,verified_at,endpoint_id,sealed,imported_by) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)`, b.RecordID, b.UnitID, b.InstanceID, b.RecordKind, b.LibraryUID, claim, expected, b.SourceCandidate, b.SupportedExpiry, b.ExpiresAt, provider, verified, b.EndpointID, sealed, actor)
	return err
}
func custodyEvent(ctx context.Context, tx pgx.Tx, unit, version, actor uuid.UUID, kind string) error {
	var versionID any = version
	if version == uuid.Nil {
		versionID = nil
	}
	_, err := tx.Exec(ctx, `INSERT INTO mdm_apps_books_custody_events(id,unit_id,kind,version_id,actor_id,revision,eligibility_revision) SELECT $1,unit_id,$3,$4,$5,revision,eligibility_revision FROM mdm_apps_books_custody_heads WHERE unit_id=$2`, uuid.New(), unit, kind, versionID, actor)
	return err
}

// StageImport is a bounded source operation, not a host-file import or a library
// ownership claim. The caller supplies approved expected unit and head coordinates.
func (c *Custody) StageImport(ctx context.Context, session auth.Session, unit uuid.UUID, expected int64, token []byte, inputExpiry time.Time) (uuid.UUID, error) {
	if err := c.enabled(); err != nil {
		return uuid.Nil, err
	}
	ctx, cancel := c.operation(ctx)
	defer cancel()
	if unit == uuid.Nil || expected < 0 || len(token) == 0 || len(token) > c.bounds.CustodyTokenBytes || inputExpiry.IsZero() {
		return uuid.Nil, ErrInvalid
	}
	var head custodyHead
	var now time.Time
	err := c.stepUpTx(ctx, &session, func(tx pgx.Tx, t time.Time) error {
		var err error
		head, err = lockCustody(ctx, tx, unit)
		now = t
		if err != nil {
			return err
		}
		if head.quarantined || head.revision != expected {
			return ErrConflict
		}
		if !inputExpiry.After(t) {
			return ErrInvalid
		}
		return nil
	})
	if err != nil {
		return uuid.Nil, err
	}
	until, err := deadline(now, c.bounds.CustodyCandidateSeconds)
	if err != nil {
		return uuid.Nil, err
	}
	until = earlier(until, inputExpiry.UTC().Truncate(time.Microsecond))
	expiry := inputExpiry.UTC().Truncate(time.Microsecond)
	b := custodyBinding{FormatVersion: 1, RecordKind: "import-candidate", InstanceID: c.config.InstanceID, UnitID: unit, LibraryUID: head.unit.UID, RecordID: uuid.New(), MdmInfo: head.unit.MdmInfo, ExpiresAt: until, SupportedExpiry: &expiry, Material: append([]byte(nil), token...)}
	defer clear(b.Material)
	sealed, err := c.seal(ctx, b)
	if err != nil {
		return uuid.Nil, ErrCustody
	}
	err = c.stepUpTx(ctx, &session, func(tx pgx.Tx, _ time.Time) error {
		h, err := lockCustody(ctx, tx, unit)
		if err != nil {
			return err
		}
		t, err := databaseTime(ctx, tx)
		if err != nil {
			return err
		}
		if h.quarantined || h.revision != expected || h.unit != head.unit || !b.ExpiresAt.After(t) {
			return ErrConflict
		}
		return insertCustodyRecord(ctx, tx, b, expected, uuid.MustParse(session.UserID), sealed, nil, nil)
	}, func(_ pgx.Tx, t time.Time) error {
		if !b.ExpiresAt.After(t) {
			return ErrConflict
		}
		return nil
	})
	if err != nil {
		return uuid.Nil, err
	}
	return b.RecordID, nil
}
func (c *Custody) VerifyAndActivate(ctx context.Context, session auth.Session, candidate uuid.UUID) (uuid.UUID, error) {
	if err := c.enabled(); err != nil {
		return uuid.Nil, err
	}
	ctx, cancel := c.operation(ctx)
	defer cancel()
	var r custodyRecord
	var h custodyHead
	err := c.tx(ctx, &session, func(tx pgx.Tx, t time.Time) error {
		var err error
		r, err = readCustodyRecord(ctx, tx, candidate)
		if err != nil {
			return err
		}
		h, err = lockCustody(ctx, tx, r.unit)
		if err != nil {
			return err
		}
		if r.actor != uuid.MustParse(session.UserID) {
			return ErrCustodyForbidden
		}
		if r.kind != "import-candidate" || h.quarantined || h.revision != r.expected || !r.expiry.Time.After(t) {
			return ErrConflict
		}
		return nil
	})
	if err != nil {
		return uuid.Nil, err
	}
	b, err := c.open(ctx, r)
	if err != nil {
		return uuid.Nil, ErrCustody
	}
	defer clear(b.Material)
	if b.LibraryUID != h.unit.UID || b.MdmInfo != h.unit.MdmInfo {
		return uuid.Nil, ErrOwnership
	}

	// Opening key material is deliberately outside locks. Re-establish admission
	// afterwards; an earlier fresh session/head cannot authorize this later use.
	err = c.tx(ctx, &session, func(tx pgx.Tx, _ time.Time) error {
		current, err := lockCustody(ctx, tx, r.unit)
		if err != nil {
			return err
		}
		exact, err := readCustodyRecord(ctx, tx, candidate)
		if err != nil {
			return err
		}
		now, err := databaseTime(ctx, tx)
		if err != nil {
			return err
		}
		if current.quarantined || current.revision != r.expected || current.unit != h.unit || exact.actor != uuid.MustParse(session.UserID) || exact.unit != r.unit || exact.instance != r.instance || exact.kind != "import-candidate" || exact.uid != r.uid || exact.claim != r.claim || exact.expected != r.expected || !exact.expiry.Time.Equal(r.expiry.Time) || sha256.Sum256(exact.sealed) != sha256.Sum256(r.sealed) || !exact.expiry.Time.After(now) {
			return ErrConflict
		}
		return custodyEvent(ctx, tx, r.unit, candidate, uuid.MustParse(session.UserID), "verification-admitted")
	}, func(_ pgx.Tx, now time.Time) error {
		if !r.expiry.Time.After(now) {
			return ErrConflict
		}
		return nil
	})
	if err != nil {
		return uuid.Nil, err
	}
	verifyMaterial := append([]byte(nil), b.Material...)
	defer clear(verifyMaterial)
	facts, err := c.config.Verify(ctx, verifyMaterial, h.unit)
	if err != nil {
		return uuid.Nil, ErrCustody
	}
	if facts.LibraryUID != b.LibraryUID || facts.MdmInfo != b.MdmInfo {
		return uuid.Nil, ErrOwnership
	}
	expiry := earlier(*b.SupportedExpiry, facts.ExpiresAt.UTC().Truncate(time.Microsecond))
	if facts.ExpiresAt.IsZero() {
		return uuid.Nil, ErrCustody
	}
	final := b
	final.RecordKind = "runtime-token"
	final.RecordID = uuid.New()
	final.SourceCandidate = &candidate
	final.ExpiresAt = expiry
	sealed, err := c.seal(ctx, final)
	if err != nil {
		return uuid.Nil, ErrCustody
	}
	provider := facts.ExpiresAt.UTC().Truncate(time.Microsecond)
	err = c.tx(ctx, &session, func(tx pgx.Tx, _ time.Time) error {
		current, err := lockCustody(ctx, tx, r.unit)
		if err != nil {
			return err
		}
		t, err := databaseTime(ctx, tx)
		if err != nil {
			return err
		}
		if current.quarantined || current.revision != r.expected || current.unit != h.unit || !r.expiry.Time.After(t) || !expiry.After(t) {
			return ErrConflict
		}
		if err = insertCustodyRecord(ctx, tx, final, r.expected, uuid.MustParse(session.UserID), sealed, &provider, &t); err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `UPDATE mdm_apps_books_custody_heads SET revision=revision+1,credential_version=$2 WHERE unit_id=$1 AND revision=$3`, r.unit, final.RecordID, r.expected); err != nil {
			return err
		}
		return custodyEvent(ctx, tx, r.unit, final.RecordID, uuid.MustParse(session.UserID), "activated")
	}, func(_ pgx.Tx, t time.Time) error {
		if !r.expiry.Time.After(t) || !expiry.After(t) {
			return ErrConflict
		}
		return nil
	})
	if err != nil {
		return uuid.Nil, err
	}
	return final.RecordID, nil
}

// withCurrentToken is deliberately package-private: this slice does not expose
// or compose a production resolver. Decryption never runs under domain locks.
func (c *Custody) withCurrentToken(ctx context.Context, unit, version uuid.UUID, use func([]byte) error) error {
	if err := c.enabled(); err != nil {
		return err
	}
	if use == nil {
		return ErrInvalid
	}
	ctx, cancel := c.operation(ctx)
	defer cancel()
	var r custodyRecord
	err := c.tx(ctx, nil, func(tx pgx.Tx, _ time.Time) error {
		h, err := lockCustody(ctx, tx, unit)
		if err != nil {
			return err
		}
		t, err := databaseTime(ctx, tx)
		if err != nil {
			return err
		}
		if h.quarantined || !h.version.Valid || uuid.UUID(h.version.Bytes) != version {
			return ErrConflict
		}
		r, err = readCustodyRecord(ctx, tx, version)
		if err != nil {
			return err
		}
		if r.kind != "runtime-token" || r.unit != unit || r.uid != h.unit.UID || r.claim != h.unit.MdmInfo || !r.expiry.Time.After(t) {
			return ErrCustody
		}
		return nil
	})
	if err != nil {
		return err
	}
	b, err := c.open(ctx, r)
	if err != nil {
		return ErrCustody
	}
	defer clear(b.Material)
	// Recheck exact head and DB expiry after slow key opening. This is a historical
	// callback admission witness, never permission for later local native effects.
	err = c.tx(ctx, nil, func(tx pgx.Tx, _ time.Time) error {
		h, err := lockCustody(ctx, tx, unit)
		if err != nil {
			return err
		}
		t, err := databaseTime(ctx, tx)
		if err != nil {
			return err
		}
		if h.quarantined || !h.version.Valid || uuid.UUID(h.version.Bytes) != version || !r.expiry.Time.After(t) {
			return ErrConflict
		}
		return nil
	})
	if err != nil {
		return err
	}
	if use(b.Material) != nil {
		return ErrCustody
	}
	return nil
}
func (c *Custody) Quarantine(ctx context.Context, session auth.Session, unit uuid.UUID, expected int64) error {
	if err := c.enabled(); err != nil {
		return err
	}
	ctx, cancel := c.operation(ctx)
	defer cancel()
	return c.tx(ctx, &session, func(tx pgx.Tx, _ time.Time) error {
		h, err := lockCustody(ctx, tx, unit)
		if err != nil {
			return err
		}
		if h.revision != expected {
			return ErrConflict
		}
		if _, err = tx.Exec(ctx, `UPDATE mdm_apps_books_custody_heads SET quarantined=true,revision=revision+1,eligibility_revision=eligibility_revision+1 WHERE unit_id=$1`, unit); err != nil {
			return err
		}
		return custodyEvent(ctx, tx, unit, uuid.Nil, uuid.MustParse(session.UserID), "quarantined")
	})
}

// Keep crypto/rand the only secret generator. No configurable deterministic
// randomness is accepted by production custody; tests mock the envelope edge.
func (c *Custody) randomWebhook() ([]byte, error) {
	secret := make([]byte, c.bounds.WebhookSecretBytes)
	if _, err := rand.Read(secret); err != nil {
		clear(secret)
		return nil, ErrCustody
	}
	return secret, nil
}
