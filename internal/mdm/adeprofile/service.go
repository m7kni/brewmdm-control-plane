package adeprofile

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"math"
	"sort"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/codeownership"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/aderead"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adesync"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// Service reads profiles and changes, and records new changes. It calls no
// provider: the Runner carries a recorded change out.
type Service struct {
	origin    string
	pool      *pgxpool.Pool
	appender  audit.Appender
	api       adminapi.Limits
	limits    Limits
	validator *adesync.Service
	contact   func(context.Context, pgx.Tx) (adesync.ContactDefaults, error)
	wake      chan struct{}
}

// NewService needs the device origin the profiles enrol at, and the source of
// the organisation's support contact for a field a definition leaves out.
func NewService(pool *pgxpool.Pool, appender audit.Appender, api adminapi.Limits, origin string, contact func(context.Context, pgx.Tx) (adesync.ContactDefaults, error)) (*Service, error) {
	if pool == nil || appender == nil || contact == nil || api.PageItems == 0 || api.PageItems >= math.MaxInt32 || api.CursorUTF8Bytes == 0 {
		return nil, ErrInvalid
	}
	limits, err := LimitsV1()
	if err != nil {
		return nil, err
	}
	validator, err := newValidator(origin)
	if err != nil {
		return nil, ErrInvalid
	}
	return &Service{origin: origin, pool: pool, appender: appender, api: api, limits: limits, validator: validator, contact: contact, wake: make(chan struct{}, 1)}, nil
}

// Wake receives after a change is recorded.
func (s *Service) Wake() <-chan struct{} { return s.wake }

// read authorises and projects in one read-only snapshot. server is empty when
// no server token is stored.
func (s *Service) read(ctx context.Context, session auth.Session, fn func(tx pgx.Tx, at time.Time, server string) error) error {
	if s == nil || ctx == nil {
		return ErrForbidden
	}
	return closed(store.WithTx(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		at, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		if err = auth.RequireActorCapabilityRead(ctx, tx, session, at, ReadCapability); err != nil {
			if errors.Is(err, auth.ErrSessionUnavailable) {
				return ErrForbidden
			}
			return err
		}
		server, err := registeredServer(ctx, tx)
		if err != nil {
			return err
		}
		return fn(tx, at, server)
	}))
}

// closed keeps this package's own classifications and hides every other cause.
func closed(err error) error {
	if err == nil {
		return nil
	}
	var owned *codeownership.Conflict
	if errors.As(err, &owned) {
		return owned
	}
	for _, known := range []error{ErrInvalid, ErrNonRemovableUnsupervised, ErrForbidden, ErrNotFound, ErrNoToken, ErrBusy, ErrConflict, ErrProfileInUse, ErrProfileIsDefault, ErrUnknownDevice} {
		if errors.Is(err, known) {
			return known
		}
	}
	return ErrUnavailable
}

// registeredServer is the account the stored server token names. It scopes
// local records only and is not usable token authentication.
func registeredServer(ctx context.Context, tx pgx.Tx) (string, error) {
	return RegisteredServer(ctx, tx)
}

// RegisteredServer reads the account of the stored server token. It is empty
// when no token is stored.
func RegisteredServer(ctx context.Context, tx interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}) (string, error) {
	var server *string
	err := tx.QueryRow(ctx, `SELECT server_uuid FROM mdm_instance_credentials WHERE credential_kind='ade-token' AND secret_reference='postgres:mdm-ade-token'`).Scan(&server)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if server == nil || *server == "" {
		return "", ErrUnavailable
	}
	return *server, nil
}

// List reads one page of profiles. The profiles other servers defined and the
// recent changes come with the first page only.
func (s *Service) List(ctx context.Context, session auth.Session, cursor string) (Page, error) {
	after := ""
	if cursor != "" {
		var err error
		if after, err = aderead.Serial(cursor); err != nil || uint64(len(cursor)) > s.api.CursorUTF8Bytes {
			return Page{}, ErrInvalid
		}
	}
	out := Page{Status: "no-token", Profiles: []Profile{}, Unmatched: []Unmatched{}, Changes: []Change{}}
	err := s.read(ctx, session, func(tx pgx.Tx, at time.Time, server string) error {
		out.AsOf, out.DevicesPerAssignment = at, s.limits.AssignmentDevices
		if server == "" {
			return nil
		}
		out.Status = "observed"
		var err error
		out.DefaultEligibleDevices, err = adesync.DefaultEligibleDevices(ctx, tx, server)
		if err != nil {
			return err
		}
		if out.Profiles, out.NextCursor, err = s.profiles(ctx, tx, server, after); err != nil || after != "" {
			return err
		}
		if out.Unmatched, err = s.unmatched(ctx, tx, server); err != nil {
			return err
		}
		out.Changes, err = s.changes(ctx, tx, server, nil, s.limits.RecentChanges)
		return err
	})
	if err != nil {
		return Page{}, err
	}
	return out, nil
}

func (s *Service) profiles(ctx context.Context, tx pgx.Tx, server, after string) ([]Profile, *string, error) {
	rows, err := tx.Query(ctx, `WITH observed AS (
 SELECT document->>'profile_uuid' AS profile_uuid,count(*) AS devices FROM mdm_ade_devices
 WHERE server_id=$1 AND NOT deleted AND document->>'profile_status' IN ('assigned','pushed') GROUP BY 1
) SELECT p.profile_uuid,p.platform,p.os_major,p.os_minor,p.definition,p.defined_credential_version IS NOT NULL,COALESCE(o.devices,0),q.profile_uuid IS NOT NULL,p.retired_at IS NOT NULL, COALESCE(si.prefill_primary_account,false),COALESCE(si.lock_primary_account,false)
 FROM mdm_ade_profiles p LEFT JOIN mdm_ade_sign_in_policies si ON si.server_id=p.server_id AND si.profile_uuid=p.profile_uuid LEFT JOIN observed o ON o.profile_uuid=p.profile_uuid
 LEFT JOIN mdm_ade_profile_defaults q ON q.server_id=p.server_id AND q.platform=p.platform AND q.profile_uuid=p.profile_uuid AND p.retired_at IS NULL
 WHERE p.server_id=$1 AND (p.retired_at IS NULL OR o.devices IS NOT NULL) AND p.profile_uuid COLLATE "C">$2 COLLATE "C" ORDER BY p.profile_uuid COLLATE "C" LIMIT $3`, server, after, s.api.PageItems+1)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	out := []Profile{}
	for rows.Next() {
		var p Profile
		var raw []byte
		var definition ade.ProfileDefinition
		if err = rows.Scan(&p.ProfileUUID, &p.Platform, &p.OSMajor, &p.OSMinor, &raw, &p.DefinedHere, &p.ObservedDevices, &p.IsDefault, &p.Retired, &p.PrefillPrimaryAccount, &p.LockPrimaryAccount); err != nil {
			return nil, nil, err
		}
		if json.Unmarshal(raw, &definition) != nil {
			return nil, nil, ErrUnavailable
		}
		p.ID = aderead.RecordID(p.ProfileUUID)
		p.RequireSignIn = definition.ConfigurationWebURL != ""
		p.ProfileName, p.IsSupervised, p.IsMandatory, p.IsMDMRemovable, p.AwaitDeviceConfigured = definition.ProfileName, definition.IsSupervised, definition.IsMandatory, definition.IsMDMRemovable, definition.AwaitDeviceConfigured
		p.SkipSetupItems = append([]string{}, definition.SkipSetupItems...)
		p.AutoAdvanceSetup, p.Language, p.Region = definition.AutoAdvanceSetup, definition.Language, definition.Region
		p.Department, p.SupportEmailAddress, p.SupportPhoneNumber = definition.Department, definition.SupportEmailAddress, definition.SupportPhoneNumber
		out = append(out, p)
	}
	if err = rows.Err(); err != nil {
		return nil, nil, err
	}
	rows.Close()
	if err = defaultOwnership(ctx, tx, server, out); err != nil {
		return nil, nil, err
	}
	if uint64(len(out)) <= s.api.PageItems {
		return out, nil, nil
	}
	out = out[:s.api.PageItems]
	next := out[len(out)-1].ID
	return out, &next, nil
}

func (s *Service) unmatched(ctx context.Context, tx pgx.Tx, server string) ([]Unmatched, error) {
	rows, err := tx.Query(ctx, `SELECT o.profile_uuid,o.devices FROM (
 SELECT document->>'profile_uuid' AS profile_uuid,count(*) AS devices FROM mdm_ade_devices
 WHERE server_id=$1 AND NOT deleted AND document->>'profile_status' IN ('assigned','pushed') GROUP BY 1
) o WHERE o.profile_uuid IS NOT NULL AND NOT EXISTS(SELECT 1 FROM mdm_ade_profiles p WHERE p.server_id=$1 AND p.profile_uuid=o.profile_uuid)
 ORDER BY o.devices DESC,o.profile_uuid LIMIT $2`, server, s.limits.UnmatchedProfiles)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Unmatched{}
	for rows.Next() {
		var u Unmatched
		if err = rows.Scan(&u.ProfileUUID, &u.ObservedDevices); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// changes reads the newest changes of server, or the one named by id.
func (s *Service) changes(ctx context.Context, tx pgx.Tx, server string, id *uuid.UUID, limit int) ([]Change, error) {
	rows, err := tx.Query(ctx, `SELECT c.id::text,c.kind,c.profile_uuid,COALESCE(c.definition->>'profile_name',p.definition->>'profile_name'),c.outcome,c.started_at IS NOT NULL,c.cause,c.device_count,c.assigned_count,c.readback_current,c.readback_not_current,c.requested_at,c.resolved_at,c.requested_by_user_id IS NULL
 FROM mdm_ade_profile_changes c LEFT JOIN mdm_ade_profiles p ON p.server_id=c.server_id AND p.profile_uuid=c.profile_uuid
 WHERE c.server_id=$1 AND ($2::uuid IS NULL OR c.id=$2::uuid) ORDER BY c.requested_at DESC,c.id DESC LIMIT $3`, server, id, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Change{}
	for rows.Next() {
		var c Change
		var current, notCurrent *int
		if err = rows.Scan(&c.ID, &c.Kind, &c.ProfileUUID, &c.ProfileName, &c.Outcome, &c.Started, &c.Cause, &c.DeviceCount, &c.AssignedCount, &current, &notCurrent, &c.RequestedAt, &c.ResolvedAt, &c.Automatic); err != nil {
			return nil, err
		}
		if current != nil && notCurrent != nil {
			c.Readback = &Readback{Current: *current, NotCurrent: *notCurrent}
		}
		c.RequestedAt = c.RequestedAt.UTC()
		if c.ResolvedAt != nil {
			resolved := c.ResolvedAt.UTC()
			c.ResolvedAt = &resolved
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Service) change(ctx context.Context, tx pgx.Tx, server string, id uuid.UUID) (Change, error) {
	found, err := s.changes(ctx, tx, server, &id, 1)
	if err != nil {
		return Change{}, err
	}
	if len(found) != 1 {
		return Change{}, ErrNotFound
	}
	return found[0], nil
}

// Change reads one change and its selected devices.
func (s *Service) Change(ctx context.Context, session auth.Session, id uuid.UUID) (ChangeDetail, error) {
	out := ChangeDetail{Devices: []ChangeDevice{}}
	err := s.read(ctx, session, func(tx pgx.Tx, _ time.Time, server string) error {
		if server == "" || id == uuid.Nil {
			return ErrNotFound
		}
		var err error
		if out.Change, err = s.change(ctx, tx, server, id); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT d.serial_number,d.result,o.document->>'profile_uuid',o.document->>'profile_status',u.serial_number IS NOT NULL
 FROM mdm_ade_profile_change_devices d
 LEFT JOIN mdm_ade_devices o ON o.server_id=$1 AND o.serial_number=d.serial_number AND NOT o.deleted
 LEFT JOIN (SELECT DISTINCT unnest(i.serials) AS serial_number FROM mdm_ade_assignment_intents i
  WHERE i.server_id=$1 AND NOT EXISTS(SELECT 1 FROM mdm_ade_assignment_completions k WHERE k.intent_id=i.intent_id)) u ON u.serial_number=d.serial_number
 WHERE d.change_id=$2 ORDER BY d.serial_number`, server, id)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var d ChangeDevice
			if err = rows.Scan(&d.Serial, &d.Result, &d.ObservedProfileUUID, &d.ObservedProfileStatus, &d.UnansweredRequest); err != nil {
				return err
			}
			d.ID = aderead.RecordID(d.Serial)
			out.Devices = append(out.Devices, d)
		}
		return rows.Err()
	})
	if err != nil {
		return ChangeDetail{}, err
	}
	return out, nil
}

// Options lists the Setup Assistant panes a profile for target may skip.
func (s *Service) Options(ctx context.Context, session auth.Session, target adesync.Target) (Options, error) {
	out := Options{Platform: target.Platform, OSMajor: target.Major, OSMinor: target.Minor, OffersAutoAdvance: target.OffersAutoAdvance()}
	err := s.read(ctx, session, func(pgx.Tx, time.Time, string) error { return nil })
	if err != nil {
		return Options{}, err
	}
	if out.SetupItems, err = offered(ctx, s.validator, target); err != nil {
		return Options{}, ErrInvalid
	}
	return out, nil
}

// BackupRestoreDestination checks the writer and returns the local
// destination account for the review. Define checks both again at admission.
func (s *Service) BackupRestoreDestination(ctx context.Context, session auth.Session) (string, error) {
	if _, _, err := auth.OperationIdentity(session); err != nil || s == nil || ctx == nil {
		return "", ErrForbidden
	}
	var server string
	err := closed(store.WithTx(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		at, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		if err = auth.RequireActorCapabilityRead(ctx, tx, session, at, WriteCapability); err != nil {
			if errors.Is(err, auth.ErrSessionUnavailable) {
				return ErrForbidden
			}
			return err
		}
		server, err = registeredServer(ctx, tx)
		if err == nil && server == "" {
			return ErrNoToken
		}
		return err
	}))
	return server, err
}

// Define validates a definition with the definition service's own checks and
// records the request. The organisation's support contact fills the contact
// fields the administrator left to it, so the record is what will be published.
func (s *Service) Define(ctx context.Context, session auth.Session, input DefineInput) (Change, error) {
	if s == nil || ctx == nil || session.ReadGrant != nil {
		return Change{}, ErrForbidden
	}
	r, err := s.defineRequest(input)
	if err != nil {
		return Change{}, err
	}
	return s.record(ctx, session, r)
}

// DefineForApplyTx records a definition for a fleet configuration apply, in the
// caller's transaction, and returns the account it is for. The caller has
// admitted the API token and holds its minter's lock. Nothing is sent to Apple
// until the Runner claims the change after the commit; call Notify then.
func (s *Service) DefineForApplyTx(ctx context.Context, tx pgx.Tx, actor uuid.UUID, input DefineInput) (string, error) {
	if s == nil || tx == nil || actor == uuid.Nil || input.BackupDigest != "" || input.BackupDestination != "" {
		return "", ErrInvalid
	}
	r, err := s.defineRequest(input)
	if err != nil {
		return "", err
	}
	if err = auth.RequireActiveUserCapability(ctx, tx, actor, ApplyCapability); err != nil {
		if errors.Is(err, auth.ErrSessionUnavailable) {
			return "", ErrForbidden
		}
		return "", err
	}
	server, err := registeredServer(ctx, tx)
	if err != nil {
		return "", err
	}
	if server == "" {
		return "", ErrNoToken
	}
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return "", err
	}
	return server, s.insertChange(ctx, tx, server, actor, now, r)
}

// Notify wakes the Runner after a change is committed. It never blocks.
func (s *Service) Notify() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// defineRequest runs the checks that need no stored state.
func (s *Service) defineRequest(input DefineInput) (request, error) {
	profile := input.Profile
	profile.SkipSetupItems = append([]string{}, input.Profile.SkipSetupItems...)
	// The profile URL is this server's own and never an administrator's choice.
	if input.ChangeID == uuid.Nil || profile.URL != "" || profile.ConfigurationWebURL != "" || input.LockPrimaryAccount && !input.PrefillPrimaryAccount || input.PrefillPrimaryAccount && (!input.RequireSignIn || input.Target.Platform != "macos" || !profile.AwaitDeviceConfigured) {
		return request{}, ErrInvalid
	}
	if input.RequireSignIn {
		profile.ConfigurationWebURL = s.origin + "/mdm/v1/ade/auth"
	}
	digest, err := requestDigest(struct {
		Prefill bool `json:",omitempty"`
		Lock    bool `json:",omitempty"`
		Kind    string
		Target  adesync.Target
		Profile ade.ProfileDefinition
		Omitted []string
		Backup  string `json:",omitempty"`
	}{input.PrefillPrimaryAccount, input.LockPrimaryAccount, KindDefine, input.Target, profile, input.OmittedContact, input.BackupDigest})
	if err != nil {
		return request{}, ErrInvalid
	}
	prepare := func(ctx context.Context, tx pgx.Tx) ([]byte, error) {
		// Use a request-local validator so its defaults use this transaction,
		// without changing the validator shared by the options and write routes.
		validator := *s.validator
		validator.WithContactDefaults(func(ctx context.Context) (adesync.ContactDefaults, error) {
			return s.contact(ctx, tx)
		})
		if _, err := validator.DefaultContact(ctx, &profile, input.OmittedContact); err != nil {
			if errors.Is(err, adesync.ErrInvalid) {
				return nil, ErrInvalid
			}
			return nil, ErrUnavailable
		}
		if err := validate(ctx, &validator, input.Target, profile); err != nil {
			return nil, err
		}
		definition, err := json.Marshal(profile)
		if err != nil {
			return nil, ErrInvalid
		}
		return definition, nil
	}
	return request{prefill: input.PrefillPrimaryAccount, lock: input.LockPrimaryAccount, id: input.ChangeID, kind: KindDefine, digest: digest, target: &input.Target, prepareDefinition: prepare, expectedServer: input.BackupDestination}, nil
}

// Assign records a request to assign one recorded profile to devices the last
// sync reported for this account.
func (s *Service) Assign(ctx context.Context, session auth.Session, input AssignInput) (Change, error) {
	if s == nil || ctx == nil {
		return Change{}, ErrForbidden
	}
	serials := append([]string{}, input.Serials...)
	sort.Strings(serials)
	if input.ChangeID == uuid.Nil || input.ProfileUUID == "" || len(serials) == 0 || len(serials) > s.limits.AssignmentDevices {
		return Change{}, ErrInvalid
	}
	for n, serial := range serials {
		if serial == "" || n > 0 && serial == serials[n-1] {
			return Change{}, ErrInvalid
		}
	}
	digest, err := requestDigest(struct {
		Kind, Profile string
		Serials       []string
	}{KindAssign, input.ProfileUUID, serials})
	if err != nil {
		return Change{}, ErrInvalid
	}
	profile := input.ProfileUUID
	return s.record(ctx, session, request{id: input.ChangeID, kind: KindAssign, digest: digest, profile: &profile, serials: serials})
}

type request struct {
	prefill, lock     bool
	id                uuid.UUID
	kind              string
	digest            [sha256.Size]byte
	profile           *string
	target            *adesync.Target
	prepareDefinition func(context.Context, pgx.Tx) ([]byte, error)
	expectedServer    string
	serials           []string
}

func requestDigest(value any) ([sha256.Size]byte, error) {
	raw, err := json.Marshal(value)
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	return sha256.Sum256(raw), nil
}

// record authorises, admits and stores one change with its audit event in one
// transaction. A repeat of the same request answers the change already stored.
func (s *Service) record(ctx context.Context, session auth.Session, r request) (Change, error) {
	actor, _, err := auth.OperationIdentity(session)
	if err != nil || session.ReadGrant != nil {
		return Change{}, ErrForbidden
	}
	var out Change
	err = closed(store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		if err = auth.RequireActorCapability(ctx, tx, session, now, WriteCapability, auth.SignedIn); err != nil {
			if errors.Is(err, auth.ErrSessionUnavailable) {
				return ErrForbidden
			}
			return err
		}
		server, err := registeredServer(ctx, tx)
		if err != nil {
			return err
		}
		if server == "" {
			return ErrNoToken
		}
		if r.expectedServer != "" && r.expectedServer != server {
			return ErrConflict
		}
		var storedActor uuid.UUID
		var storedDigest []byte
		err = tx.QueryRow(ctx, `SELECT requested_by_user_id,request_digest FROM mdm_ade_profile_changes WHERE id=$1 AND requested_by_user_id IS NOT NULL`, r.id).Scan(&storedActor, &storedDigest)
		if err == nil {
			if storedActor != actor || string(storedDigest) != string(r.digest[:]) {
				return ErrConflict
			}
			out, err = s.change(ctx, tx, server, r.id)
			return err
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if r.kind == KindAssign {
			if err = admitAssignment(ctx, tx, server, *r.profile, r.serials); err != nil {
				return err
			}
		}
		auditCtx := ctx
		if session.AgentGrant != nil {
			auditCtx = audit.WithAgentUse(ctx, session.AgentGrant.UseID)
		}
		if err = s.insertChange(auditCtx, tx, server, actor, now, r); err != nil {
			return err
		}
		if err = auth.RecordAgentResource(ctx, tx, r.id.String()); err != nil {
			return err
		}
		out, err = s.change(ctx, tx, server, r.id)
		return err
	}))
	if err != nil {
		return Change{}, err
	}
	s.Notify()
	return out, nil
}

// insertChange stores one admitted request and its audit event. Only one change
// may wait for an account at a time.
func (s *Service) insertChange(ctx context.Context, tx pgx.Tx, server string, actor uuid.UUID, now time.Time, r request) error {
	var platform *string
	var major, minor *int
	var definition []byte
	var err error
	if r.prepareDefinition != nil {
		if definition, err = r.prepareDefinition(ctx, tx); err != nil {
			return err
		}
		platform, major, minor = &r.target.Platform, &r.target.Major, &r.target.Minor
	}
	tag, err := tx.Exec(ctx, `INSERT INTO mdm_ade_profile_changes(id,server_id,kind,profile_uuid,platform,os_major,os_minor,definition,device_count,request_digest,requested_by_user_id,requested_at,outcome,prefill_primary_account,lock_primary_account)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,'pending',$13,$14) ON CONFLICT DO NOTHING`,
		r.id, server, r.kind, r.profile, platform, major, minor, definition, len(r.serials), r.digest[:], actor, now, r.prefill, r.lock)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return ErrBusy
	}
	if _, err = tx.Exec(ctx, `INSERT INTO mdm_ade_profile_change_devices(change_id,serial_number) SELECT $1,unnest($2::text[])`, r.id, r.serials); err != nil {
		return err
	}
	entry, err := audit.NewMDMADEProfileChangeRequested(actor, r.id, r.kind, len(r.serials), now)
	if err != nil {
		return err
	}
	return s.appender.Append(ctx, tx, entry)
}

// admitAssignment refuses a profile or device the account's local records do
// not hold. The assignment service checks again when the change is carried out.
func admitAssignment(ctx context.Context, tx pgx.Tx, server, profile string, serials []string) error {
	var active bool
	if err := tx.QueryRow(ctx, `SELECT retired_at IS NULL FROM mdm_ade_profiles WHERE server_id=$1 AND profile_uuid=$2 FOR SHARE`, server, profile).Scan(&active); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		return err
	}
	if !active {
		return ErrNotFound
	}
	var known int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM mdm_ade_devices WHERE server_id=$1 AND serial_number=ANY($2::text[]) AND NOT deleted`, server, serials).Scan(&known); err != nil {
		return err
	}
	if known != len(serials) {
		return ErrUnknownDevice
	}
	return nil
}
