package aderead

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

type Service struct {
	pool          *pgxpool.Pool
	limits        adminapi.Limits
	maximumItems  uint64
	assignmentAge time.Duration
}

// assignmentAge comes from adesync's sole ade-bridge-limits.v1.json, not an
// independent console policy. maximumItems is the existing fleet snapshot bound.
func NewService(pool *pgxpool.Pool, limits adminapi.Limits, maximumItems uint64, assignmentAge time.Duration) (*Service, error) {
	if pool == nil || limits.PageItems == 0 || limits.PageItems >= math.MaxInt32 || limits.ResponseBytes == 0 || maximumItems == 0 || maximumItems >= math.MaxInt32 || assignmentAge <= 0 {
		return nil, ErrInvalid
	}
	return &Service{pool: pool, limits: limits, maximumItems: maximumItems, assignmentAge: assignmentAge}, nil
}

type snapshot struct {
	tx              pgx.Tx
	at              time.Time
	server, version string
	expires         time.Time
	sync            Sync
	agents          map[string]Agent
}

// Every selector, session check and projection shares one read-only RR snapshot.
// AsOf is a DB-clock observation after entry, not an authority/lock guarantee.
func (s *Service) snapshot(ctx context.Context, session auth.Session, fn func(*snapshot) error) error {
	if s == nil || ctx == nil {
		return ErrForbidden
	}
	err := store.WithTx(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		out := &snapshot{tx: tx, sync: Sync{Status: "unknown"}}
		if tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&out.at) != nil {
			return ErrUnavailable
		}
		if err := auth.RequireActorCapabilityRead(ctx, tx, session, out.at, authz.FleetRead); err != nil {
			if errors.Is(err, auth.ErrSessionUnavailable) {
				return ErrForbidden
			}
			return ErrUnavailable
		}
		// Registered credential metadata scopes observations only. It is not usable
		// token authentication and cannot authorize a lifecycle transition.
		err := tx.QueryRow(ctx, `SELECT server_uuid,secret_version_locator,expires_at FROM mdm_instance_credentials WHERE credential_kind='ade-token' AND secret_reference='postgres:mdm-ade-token'`).Scan(&out.server, &out.version, &out.expires)
		if errors.Is(err, pgx.ErrNoRows) {
			return fn(out)
		}
		if err != nil || out.server == "" || out.version == "" {
			return ErrUnavailable
		}
		if err = s.readSync(ctx, out); err != nil {
			return err
		}
		return fn(out)
	})
	if err != nil && !errors.Is(err, ErrForbidden) && !errors.Is(err, ErrInvalid) && !errors.Is(err, ErrNotFound) {
		return ErrUnavailable
	}
	return err
}
func (s *Service) readSync(ctx context.Context, snap *snapshot) error {
	var version string
	var started, completed *time.Time
	var latest bool
	err := snap.tx.QueryRow(ctx, `SELECT state.credential_version,r.sync_started_at,r.sync_completed_at,
 COALESCE(r.attempt_id=(SELECT max(attempt_id) FROM mdm_ade_sync_attempts WHERE server_id=state.server_id AND credential_version=$2),false)
 FROM mdm_ade_sync_state state LEFT JOIN (mdm_ade_sync_receipts r JOIN mdm_ade_sync_receipts baseline ON baseline.receipt_id=r.baseline_receipt_id AND baseline.server_id=r.server_id AND baseline.credential_version=r.credential_version AND baseline.full_fetch AND baseline.sync_completed_at<=r.sync_completed_at) ON r.receipt_id=state.bridge_receipt_id AND r.server_id=state.server_id AND r.credential_version=state.credential_version
 WHERE state.server_id=$1`, snap.server, snap.version).Scan(&version, &started, &completed, &latest)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return ErrUnavailable
	}
	snap.sync.StartedAt, snap.sync.CompletedAt = started, completed
	if started == nil || completed == nil {
		return nil
	}
	snap.sync.Status = "stale"
	if version == snap.version && latest && !started.After(*completed) && !completed.After(snap.at) && snap.at.Sub(*started) < s.assignmentAge && snap.at.Before(snap.expires) {
		snap.sync.Status = "current"
	}
	return nil
}
func (s *Service) List(ctx context.Context, session auth.Session, cursor string) (Page, error) {
	return s.Search(ctx, session, cursor, "")
}

// Search applies a literal search in the registered server's snapshot, before
// paging or loading any of the matching rows' enrolment and assignment evidence.
func (s *Service) Search(ctx context.Context, session auth.Session, cursor, search string) (Page, error) {
	if s == nil {
		return Page{}, ErrForbidden
	}
	if uint64(len(search)) > s.limits.CursorUTF8Bytes || !utf8.ValidString(search) || strings.ContainsRune(search, 0) {
		return Page{}, ErrInvalid
	}
	var after string
	if cursor != "" {
		var err error
		after, err = Serial(cursor)
		if err != nil || uint64(len(cursor)) > s.limits.CursorUTF8Bytes {
			return Page{}, ErrInvalid
		}
	}
	return s.page(ctx, session, after, "", "", strings.TrimSpace(search))
}
func (s *Service) ForEnrolment(ctx context.Context, session auth.Session, id string) (Page, error) {
	if !canonicalUUID(id) {
		return Page{}, ErrInvalid
	}
	return s.page(ctx, session, "", id, "", "")
}
func (s *Service) ForDevice(ctx context.Context, session auth.Session, id string) (Page, error) {
	if !canonicalUUID(id) {
		return Page{}, ErrInvalid
	}
	return s.page(ctx, session, "", "", id, "")
}
func canonicalUUID(id string) bool { return canonicalid.Valid(id) }

// adeRecordSerials is the shared registered-server population, including retained evidence.
const adeRecordSerials = `SELECT serial_number FROM mdm_ade_devices WHERE server_id=$1
 UNION SELECT serial_number FROM mdm_ade_device_operations WHERE server_id=$1
 UNION SELECT serial_number FROM mdm_ade_profile_provenance WHERE server_id=$1
 UNION SELECT o.serial_number FROM mdm_ade_bridge_observations o JOIN mdm_ade_sync_receipts r USING(receipt_id) WHERE r.server_id=$1`

func (s *Service) page(ctx context.Context, session auth.Session, after, enrolment, agent, search string) (Page, error) {
	out := Page{Status: "no-token", Sync: Sync{Status: "unknown"}, Devices: []Device{}}
	err := s.snapshot(ctx, session, func(snap *snapshot) error {
		out.AsOf, out.Sync = snap.at, snap.sync
		if snap.server == "" {
			return nil
		}
		out.Status = "observed"
		if enrolment != "" || agent != "" {
			var exists bool
			query := `SELECT EXISTS(SELECT 1 FROM mdm_enrolments WHERE id=$1)`
			id := enrolment
			if agent != "" {
				query = `SELECT EXISTS(SELECT 1 FROM managed_endpoints WHERE id=$1)`
				id = agent
			}
			if snap.tx.QueryRow(ctx, query, id).Scan(&exists) != nil {
				return ErrUnavailable
			}
			if !exists {
				return ErrNotFound
			}
		}
		// Include retained operation/provenance serials after reset, never infer that
		// absence from the latest full fetch is a deletion or an enrollment verdict.
		limit := s.limits.PageItems
		if enrolment != "" || agent != "" {
			limit = s.maximumItems
		}
		var rows pgx.Rows
		var err error
		switch {
		case enrolment != "":
			// Exact persisted UUID, including terminal/unproven history, before
			// any per-serial provider or lineage projection.
			rows, err = snap.tx.Query(ctx, `SELECT DISTINCT serial_number COLLATE "C" FROM mdm_ade_enrolment_bridges WHERE server_id=$1 AND actual_enrolment_id=$2 ORDER BY serial_number COLLATE "C" LIMIT $3`, snap.server, enrolment, limit+1)
		case agent != "":
			channels, correlationErr := s.agentChannels(ctx, snap, agent)
			if correlationErr != nil {
				return correlationErr
			}
			// Channels come only from the complete, unique current tuple contract,
			// never from ADE serial or a stored attribution alone. devices() below
			// still qualifies the current active lineage and exact endpoint ID.
			rows, err = snap.tx.Query(ctx, `SELECT DISTINCT serial_number COLLATE "C" FROM mdm_ade_enrolment_bridges WHERE server_id=$1 AND device_channel_id=ANY($2::text[]) ORDER BY serial_number COLLATE "C" LIMIT $3`, snap.server, channels, limit+1)
		default:
			// Match the page projection: provider model first if a row exists,
			// otherwise the latest operation. Compare normalised UTC op_date
			// without the Z suffix to preserve subsecond order and precision.
			rows, err = snap.tx.Query(ctx, `SELECT serial_number FROM (`+adeRecordSerials+`) records
 WHERE serial_number COLLATE "C">$2 COLLATE "C" AND (
   $4::text='' OR strpos(lower(serial_number),lower($4))>0
   OR strpos(lower(translate(rtrim(encode(convert_to(serial_number,'UTF8'),'base64'),'='), E'+/\n','-_')),lower($4))>0
   OR strpos(lower(
      CASE WHEN EXISTS (SELECT 1 FROM mdm_ade_devices d WHERE d.server_id=$1 AND d.serial_number=records.serial_number)
           THEN (SELECT d.document->>'model' FROM mdm_ade_devices d WHERE d.server_id=$1 AND d.serial_number=records.serial_number)
           ELSE (SELECT o.document->>'model' FROM mdm_ade_device_operations o WHERE o.server_id=$1 AND o.serial_number=records.serial_number
                 ORDER BY rtrim(o.op_date, 'Z') COLLATE "C" DESC, o.op_type LIMIT 1) END
   ),lower($4))>0
 ) ORDER BY serial_number COLLATE "C" LIMIT $3`, snap.server, after, limit+1, search)
		}
		if err != nil {
			return ErrUnavailable
		}
		serials := []string{}
		for rows.Next() {
			var serial string
			if rows.Scan(&serial) != nil {
				rows.Close()
				return ErrUnavailable
			}
			serials = append(serials, serial)
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return ErrUnavailable
		}
		if uint64(len(serials)) > limit {
			if enrolment != "" || agent != "" {
				return ErrUnavailable
			}
			serials = serials[:limit]
			id := RecordID(serials[len(serials)-1])
			out.NextCursor = &id
		}
		devices, err := s.devices(ctx, snap, serials)
		if err != nil {
			return err
		}
		for _, d := range devices {
			if agent != "" && (d.Enrollment.Active == nil || d.Enrollment.Active.Agent.DeviceID == nil || *d.Enrollment.Active.Agent.DeviceID != agent) {
				continue
			}
			out.Devices = append(out.Devices, d)
		}
		return s.boundPage(&out, enrolment != "" || agent != "", &out)
	})
	return out, err
}
func (s *Service) boundPage(out *Page, reverse bool, wire any) error {
	for {
		body, err := json.Marshal(wire)
		if err != nil {
			return ErrUnavailable
		}
		if uint64(len(body)) <= s.limits.ResponseBytes {
			return nil
		}
		if reverse || len(out.Devices) <= 1 {
			return ErrUnavailable
		}
		out.Devices = out.Devices[:len(out.Devices)-1]
		id := out.Devices[len(out.Devices)-1].ID
		out.NextCursor = &id
	}
}
func (s *Service) Get(ctx context.Context, session auth.Session, id string) (Detail, error) {
	serial, err := Serial(id)
	if err != nil || uint64(len(id)) > s.limits.CursorUTF8Bytes {
		return Detail{}, ErrInvalid
	}
	out := Detail{Status: "no-token", Sync: Sync{Status: "unknown"}}
	err = s.snapshot(ctx, session, func(snap *snapshot) error {
		out.AsOf, out.Sync = snap.at, snap.sync
		if snap.server == "" {
			return nil
		}
		out.Status = "observed"
		var exists bool
		if snap.tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_ade_devices WHERE server_id=$1 AND serial_number=$2 UNION ALL SELECT 1 FROM mdm_ade_device_operations WHERE server_id=$1 AND serial_number=$2 UNION ALL SELECT 1 FROM mdm_ade_profile_provenance WHERE server_id=$1 AND serial_number=$2 UNION ALL SELECT 1 FROM mdm_ade_bridge_observations o JOIN mdm_ade_sync_receipts r USING(receipt_id) WHERE r.server_id=$1 AND o.serial_number=$2)`, snap.server, serial).Scan(&exists) != nil {
			return ErrUnavailable
		}
		if !exists {
			return ErrNotFound
		}
		devices, err := s.devices(ctx, snap, []string{serial})
		if err != nil {
			return err
		}
		out.Device = &devices[0]
		body, err := json.Marshal(out)
		if err != nil || uint64(len(body)) > s.limits.ResponseBytes {
			return ErrUnavailable
		}
		return nil
	})
	return out, err
}

// deviceChunk bounds the devices that one set of statements reads. A page is
// smaller. Only a reverse lookup can hold more.
const deviceChunk = 500

// devices returns the whole record of each serial, in order.
func (s *Service) devices(ctx context.Context, snap *snapshot, serials []string) ([]Device, error) {
	out := make([]Device, 0, len(serials))
	for chunk := range slices.Chunk(serials, deviceChunk) {
		devices, err := s.providers(ctx, snap, chunk)
		if err != nil {
			return nil, err
		}
		enrolments, err := s.enrollments(ctx, snap, chunk)
		if err != nil {
			return nil, err
		}
		for _, e := range enrolments {
			if e.err != nil {
				return nil, e.err
			}
		}
		if err = s.attachAgents(ctx, snap, enrolments); err != nil {
			return nil, err
		}
		attempts, err := signIns(ctx, snap, chunk)
		if err != nil {
			return nil, err
		}
		for i := range devices {
			devices[i].Enrollment, devices[i].SignIn = enrolments[i].Enrollment, attempts[devices[i].Serial]
		}
		out = append(out, devices...)
	}
	return out, nil
}

// Show the latest attempt, excluding siblings settled by the winning
// browser. A later tab must not hide the person who received the profile.
func signIns(ctx context.Context, snap *snapshot, serials []string) (map[string]*SignIn, error) {
	rows, err := snap.tx.Query(ctx, `SELECT wanted.serial_number,latest.* FROM unnest($2::text[]) AS wanted(serial_number) CROSS JOIN LATERAL (
 SELECT CASE WHEN a.state IN ('started','authenticated') AND a.expires_at<=$3 THEN 'abandoned' ELSE a.state END AS state,
 a.failure_reason,a.started_at,a.authenticated_at,CASE WHEN a.state='issued' THEN COALESCE(u.display_name,s.user_name,i.subject) END AS signed_in_user
 FROM mdm_ade_sign_in_attempts a LEFT JOIN users u ON u.id=a.user_id LEFT JOIN oidc_identities i ON i.id=a.oidc_identity_id
 LEFT JOIN scim_identities s ON s.oidc_identity_id=i.id WHERE a.server_id=$1 AND a.serial_number=wanted.serial_number AND a.closed_reason IS DISTINCT FROM 'another-issued' ORDER BY a.started_at DESC,a.id DESC LIMIT 1
 ) latest`, snap.server, serials, snap.at)
	if err != nil {
		return nil, ErrUnavailable
	}
	out := map[string]*SignIn{}
	var serial string
	var attempt SignIn
	if _, err = pgx.ForEachRow(rows, []any{&serial, &attempt.State, &attempt.Reason, &attempt.StartedAt, &attempt.SignedInAt, &attempt.User}, func() error {
		latest := attempt
		out[serial] = &latest
		return nil
	}); err != nil {
		return nil, ErrUnavailable
	}
	return out, nil
}

// providerEvidence is what the provider tables hold for one serial.
type providerEvidence struct {
	refusal   *Refusal
	document  []byte
	present   bool
	deleted   bool
	byDefault bool
	latest    *ade.Device
}

// providers returns the provider half of each serial's record, in order.
func (s *Service) providers(ctx context.Context, snap *snapshot, serials []string) ([]Device, error) {
	if len(serials) == 0 {
		return []Device{}, nil
	}
	evidence := make(map[string]*providerEvidence, len(serials))
	for _, serial := range serials {
		evidence[serial] = &providerEvidence{}
	}
	var serial string
	var refusal Refusal
	rows, err := snap.tx.Query(ctx, `SELECT serial_number,stage,cause,refused_at FROM mdm_ade_device_refusals WHERE server_id=$1 AND serial_number=ANY($2::text[])`, snap.server, serials)
	if err != nil {
		return nil, ErrUnavailable
	}
	if _, err = pgx.ForEachRow(rows, []any{&serial, &refusal.Stage, &refusal.Cause, &refusal.RefusedAt}, func() error {
		last := refusal
		evidence[serial].refusal = &last
		return nil
	}); err != nil {
		return nil, ErrUnavailable
	}
	var document []byte
	var deleted, byDefault bool
	rows, err = snap.tx.Query(ctx, `SELECT o.serial_number,o.document,o.deleted, COALESCE((
 SELECT i.intent_id IS NOT NULL AND r.profile_uuid=o.document->>'profile_uuid'
 FROM mdm_ade_bridge_assignment_receipts r LEFT JOIN mdm_ade_default_assignment_intents i USING (intent_id)
 WHERE r.server_id=o.server_id AND r.serial_number=o.serial_number AND r.state='SUCCESS'
 ORDER BY r.assignment_receipt_id DESC LIMIT 1
 ),false) AND NOT o.deleted AND COALESCE(o.document->>'profile_status' IN ('assigned','pushed'),false)
 FROM mdm_ade_devices o WHERE o.server_id=$1 AND o.serial_number=ANY($2::text[])`, snap.server, serials)
	if err != nil {
		return nil, ErrUnavailable
	}
	if _, err = pgx.ForEachRow(rows, []any{&serial, &document, &deleted, &byDefault}, func() error {
		e := evidence[serial]
		e.document, e.present, e.deleted, e.byDefault = document, true, deleted, byDefault
		return nil
	}); err != nil {
		return nil, ErrUnavailable
	}
	operations := map[string]uint64{}
	rows, err = snap.tx.Query(ctx, `SELECT serial_number,document FROM mdm_ade_device_operations WHERE server_id=$1 AND serial_number=ANY($2::text[]) LIMIT $3`, snap.server, serials, s.maximumItems*uint64(len(serials))+1)
	if err != nil {
		return nil, ErrUnavailable
	}
	if _, err = pgx.ForEachRow(rows, []any{&serial, &document}, func() error {
		operations[serial]++
		var op ade.Device
		if json.Unmarshal(document, &op) != nil || op.SerialNumber != serial || op.OpDate == nil || op.OpType == nil {
			return ErrUnavailable
		}
		e := evidence[serial]
		if e.latest == nil || op.OpDate.After(*e.latest.OpDate) {
			e.latest = &op
		} else if op.OpDate.Equal(*e.latest.OpDate) && *op.OpType != *e.latest.OpType {
			return ErrUnavailable
		}
		return s.withinBound(operations[serial])
	}); err != nil {
		return nil, ErrUnavailable
	}
	out := make([]Device, len(serials))
	profiles := []string{}
	for i, serial := range serials {
		if out[i], err = providerDevice(serial, evidence[serial]); err != nil {
			return nil, err
		}
		if out[i].namesProfile() {
			profiles = append(profiles, *out[i].ProfileUUID)
		}
	}
	names, err := profileNames(ctx, snap, profiles)
	if err != nil {
		return nil, err
	}
	for i := range out {
		if out[i].namesProfile() {
			out[i].ProfileName = names[*out[i].ProfileUUID]
		}
	}
	return out, nil
}

// namesProfile reports whether the device has a profile whose name to show.
func (d Device) namesProfile() bool {
	return d.ProfileUUID != nil && *d.ProfileUUID != "" && (d.ProfileStatus == nil || (*d.ProfileStatus != "empty" && *d.ProfileStatus != "removed"))
}

func profileNames(ctx context.Context, snap *snapshot, profiles []string) (map[string]*string, error) {
	out := map[string]*string{}
	if len(profiles) == 0 {
		return out, nil
	}
	rows, err := snap.tx.Query(ctx, `SELECT profile_uuid,NULLIF(btrim(definition->>'profile_name'),'')
 FROM mdm_ade_profiles WHERE server_id=$1 AND profile_uuid=ANY($2::text[]) AND jsonb_typeof(definition->'profile_name')='string'`, snap.server, profiles)
	if err != nil {
		return nil, ErrUnavailable
	}
	var profile string
	var name *string
	if _, err = pgx.ForEachRow(rows, []any{&profile, &name}, func() error {
		out[profile] = name
		return nil
	}); err != nil {
		return nil, ErrUnavailable
	}
	return out, nil
}

func providerDevice(serial string, evidence *providerEvidence) (Device, error) {
	latest := evidence.latest
	d := Device{ID: RecordID(serial), Serial: serial, AssignmentState: "unknown", LastRefusal: evidence.refusal, AssignedByDefault: evidence.byDefault}
	if latest != nil {
		d.LastSyncOp = &Operation{Type: string(*latest.OpType), Date: *latest.OpDate}
	}
	var provider ade.Device
	if evidence.present {
		if json.Unmarshal(evidence.document, &provider) != nil || provider.SerialNumber != serial {
			return d, ErrUnavailable
		}
		d.AssignmentState = "assigned"
		if evidence.deleted {
			d.AssignmentState = "no-longer-assigned"
		}
	} else if latest != nil {
		provider = *latest
		if *latest.OpType == "deleted" {
			d.AssignmentState = "no-longer-assigned"
		}
	}
	d.Model, d.ProfileUUID, d.AssignedDate = provider.Model, provider.ProfileUUID, provider.DeviceAssignedDate
	d.MigrationDeadline = provider.MDMMigrationDeadline
	if provider.ProfileStatus != nil {
		v := string(*provider.ProfileStatus)
		switch v {
		case "empty", "assigned", "pushed", "removed":
			d.ProfileStatus = &v
		default:
			return d, ErrUnavailable
		}
	}
	if d.LastSyncOp == nil && provider.OpType != nil && provider.OpDate != nil {
		d.LastSyncOp = &Operation{Type: string(*provider.OpType), Date: *provider.OpDate}
	}
	return d, nil
}
