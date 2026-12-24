package capture

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/micromdm/nanomdm/mdm"
	"github.com/micromdm/plist"
)

// Capture owns one arming. Witnesses are never exported. Acceptance occurs
// under the normal lifecycle scope and mu; disk I/O occurs after both release.
type Capture struct {
	mu           sync.Mutex
	writers      sync.WaitGroup
	closeOnce    sync.Once
	closeError   error
	settings     Settings
	sourceSHA    string
	pool         *pgxpool.Pool
	root         *os.Root
	now          func() time.Time
	key          []byte
	channel      string
	directory    string
	authenticate []byte
	authKeys     []string
	authTime     time.Time
	witness      mdmboundary.AuthenticationWitness
	revision     uint64
	done         bool
	persist      func(string, []byte) error
}

func New(settings Settings, pool *pgxpool.Pool) (*Capture, error) {
	now := time.Now()
	if err := settings.validate(now); err != nil {
		return nil, err
	}
	if !settings.Until.After(now) {
		return nil, nil
	}
	if pool == nil {
		return nil, errors.New("MDM capture storage unavailable")
	}
	if settings.EnrolmentID != uuid.Nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		tx, err := pool.Begin(ctx)
		if err != nil {
			return nil, errors.New("MDM capture target unavailable")
		}
		defer func() { _ = tx.Rollback(ctx) }()
		if _, err := mdmboundary.LockTargetMutationScope(ctx, tx, mdmboundary.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{settings.EnrolmentID}}); err != nil {
			return nil, errors.New("MDM capture target unavailable")
		}
		var valid bool
		err = tx.QueryRow(ctx, `SELECT e.user_channel_id IS NULL AND e.enrolment_type='device' AND e.normalised_id=e.device_channel_id AND NOT EXISTS(SELECT 1 FROM mdm_retired_device_channels r WHERE r.device_channel_id=e.device_channel_id) AND NOT EXISTS(SELECT 1 FROM mdm_certificate_auth_associations a JOIN mdm_scep_identities i USING(certificate_sha256) WHERE a.device_channel_id=e.device_channel_id AND (i.device_channel_id IS DISTINCT FROM e.device_channel_id OR i.certificate_sha256<>sha256(i.certificate_der))) AND NOT EXISTS(SELECT 1 FROM mdm_certificate_auth_associations a JOIN mdm_issued_profile_identities issued USING(certificate_sha256) JOIN mdm_retired_profile_lineages retired USING(challenge_sha256) WHERE a.device_channel_id=e.device_channel_id) FROM mdm_enrolments e WHERE e.id=$1`, settings.EnrolmentID).Scan(&valid)
		if err != nil || !valid {
			return nil, errors.New("MDM capture target unavailable")
		}
		if err := tx.Rollback(ctx); err != nil {
			return nil, errors.New("MDM capture target unavailable")
		}
	}
	root, err := os.OpenRoot(settings.Directory)
	if err != nil {
		return nil, errors.New("MDM capture directory unavailable")
	}
	info, err := root.Stat(".")
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		_ = root.Close()
		return nil, errors.New("MDM capture directory is not private")
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		_ = root.Close()
		return nil, errors.New("MDM capture key unavailable")
	}
	capture := &Capture{settings: settings, sourceSHA: BuildSourceSHA, pool: pool, root: root, now: time.Now, key: key, directory: "capture-" + settings.Until.UTC().Format("20060102T150405.000000000Z")}
	capture.persist = capture.write
	// The arming reservation is exclusive, including restarts and partial pairs.
	if err := root.Mkdir(capture.directory, 0700); err != nil {
		unavailable()
		if errors.Is(err, os.ErrExist) {
			// A private directory from an earlier arming is never reused.
			info, statErr := root.Lstat(capture.directory)
			if statErr == nil && info.IsDir() && info.Mode().Perm()&0077 == 0 {
				capture.finish()
				return capture, nil
			}
		}
		_ = capture.Close()
		return nil, errors.New("MDM capture reservation unavailable")
	}
	return capture, nil
}

func (capture *Capture) Close() error {
	if capture == nil {
		return nil
	}
	capture.mu.Lock()
	capture.finish()
	capture.mu.Unlock()
	// Add occurs only under mu while active; Close seals it before waiting.
	capture.writers.Wait()
	capture.closeOnce.Do(func() { capture.closeError = capture.root.Close() })
	return capture.closeError
}

func (capture *Capture) active() bool {
	if capture.done {
		return false
	}
	if !capture.settings.Until.After(capture.now()) {
		capture.finish()
		return false
	}
	return true
}

func (capture *Capture) finish() {
	clear(capture.key)
	clear(capture.authenticate)
	capture.key = nil
	capture.authenticate = nil
	capture.channel = ""
	capture.authKeys = nil
	capture.witness = mdmboundary.AuthenticationWitness{}
	capture.done = true
	capture.revision++
}

// Authenticate is the retained error-only callback adapter. It has no committed
// provenance and therefore cannot produce evidence. No lifecycle call holds mu.
func (capture *Capture) Authenticate(_ context.Context, _ *mdm.Enrollment, _ []byte, next func() error) error {
	if capture != nil {
		capture.mu.Lock()
		capture.active()
		capture.mu.Unlock()
	}
	return next()
}

// current validates a frozen committed witness while the caller retains the
// target scope. It never takes the capture mutex or decides request authority.
func (capture *Capture) current(ctx context.Context, tx pgx.Tx, witness mdmboundary.AuthenticationWitness, active bool) (bool, time.Time) {
	if witness.DeviceChannelID == "" || !witness.Generation.Valid {
		return false, time.Time{}
	}
	generation, err := mdmboundary.ReadAuthenticationGeneration(ctx, tx, witness.DeviceChannelID)
	if err != nil || generation != witness.Generation {
		return false, time.Time{}
	}
	if err := mdmboundary.RequireActiveDeviceChannel(ctx, tx, witness.DeviceChannelID); err != nil {
		return false, time.Time{}
	}
	if witness.EnrolmentID.Valid {
		var valid bool
		err := tx.QueryRow(ctx, `SELECT normalised_id=device_channel_id AND user_channel_id IS NULL AND enrolment_type IN('device','user-enrollment-device') AND (NOT $3 OR (enabled AND NOT checked_out)) FROM mdm_enrolments WHERE id=$1 AND device_channel_id=$2`, witness.EnrolmentID, witness.DeviceChannelID, active).Scan(&valid)
		if err != nil || !valid {
			return false, time.Time{}
		}
	} else if active {
		return false, time.Time{}
	}
	var valid bool
	var der []byte
	var expires pgtype.Timestamptz
	var deadline time.Time
	err = tx.QueryRow(ctx, `SELECT (i.certificate_sha256 IS NULL OR (i.device_channel_id=a.device_channel_id AND i.revoked_at IS NULL AND i.expires_at>clock_timestamp() AND i.certificate_sha256=sha256(i.certificate_der))) AND NOT EXISTS(SELECT 1 FROM mdm_issued_profile_identities issued JOIN mdm_retired_profile_lineages retired USING(challenge_sha256) WHERE issued.certificate_sha256=a.certificate_sha256), i.certificate_der,i.expires_at FROM mdm_certificate_auth_associations a LEFT JOIN mdm_scep_identities i USING(certificate_sha256) WHERE a.device_channel_id=$1 AND a.certificate_sha256=$2`, witness.DeviceChannelID, witness.SignerSHA256[:]).Scan(&valid, &der, &expires)
	if err != nil || !valid {
		return false, time.Time{}
	}
	if expires.Valid {
		deadline = expires.Time
	}
	if der != nil {
		cert, err := x509.ParseCertificate(der)
		now := capture.now()
		if err != nil || now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) {
			return false, time.Time{}
		}
		if deadline.IsZero() || cert.NotAfter.Before(deadline) {
			deadline = cert.NotAfter
		}
	}
	return true, deadline
}

func (capture *Capture) ObserveAuthenticate(ctx context.Context, outcome mdmboundary.AuthenticateOutcome, raw []byte) {
	if capture == nil {
		return
	}
	message, err := mdm.DecodeCheckin(raw)
	if err != nil {
		return
	}
	auth, ok := message.(*mdm.Authenticate)
	if !ok {
		return
	}
	channel, err := mdmboundary.ResolveEnrolmentChannel(&auth.Enrollment)
	if err != nil || channel.UserChannelID != "" || channel.DeviceChannelID != outcome.Witness.DeviceChannelID {
		return
	}
	capture.mu.Lock()
	if !capture.active() || capture.channel != "" || (capture.settings.EnrolmentID == uuid.Nil && outcome.KnownChannel) || (capture.settings.EnrolmentID != uuid.Nil && (channel.Type != "device" || !outcome.Witness.EnrolmentID.Valid || uuid.UUID(outcome.Witness.EnrolmentID.Bytes) != capture.settings.EnrolmentID)) {
		capture.mu.Unlock()
		return
	}
	revision := capture.revision
	key := append([]byte(nil), capture.key...)
	capture.mu.Unlock()
	redacted, keys, err := redact(raw, key)
	clear(key)
	if err != nil {
		unavailable()
		capture.mu.Lock()
		if capture.revision == revision {
			capture.finish()
		}
		capture.mu.Unlock()
		return
	}
	defer func() { clear(redacted) }()
	bounded, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	tx, err := capture.pool.Begin(bounded)
	if err != nil {
		unavailable()
		return
	}
	defer func() { _ = tx.Rollback(bounded) }()
	if _, err := mdmboundary.LockTargetMutationScope(bounded, tx, mdmboundary.TargetMutationPlan{DeviceChannelIDs: []string{channel.DeviceChannelID}, CertificateSHA256: [][]byte{outcome.Witness.SignerSHA256[:]}}); err != nil {
		return
	}
	valid, deadline := capture.current(bounded, tx, outcome.Witness, false)
	if !valid {
		return
	}
	capture.mu.Lock()
	defer capture.mu.Unlock()
	if capture.revision != revision || !capture.active() || capture.channel != "" || bounded.Err() != nil {
		return
	}
	acceptedAt := capture.now().UTC()
	if !capture.settings.Until.After(acceptedAt) || (!deadline.IsZero() && !deadline.After(acceptedAt)) || bounded.Err() != nil {
		capture.finish()
		return
	}
	capture.authenticate = redacted
	capture.authKeys = keys
	capture.authTime = acceptedAt
	capture.channel = channel.DeviceChannelID
	capture.witness = outcome.Witness
	capture.revision++
	redacted = nil
}

func (capture *Capture) DeviceInformation(ctx context.Context, outcome mdmboundary.DeviceInformationOutcome, raw []byte) {
	if capture == nil || outcome.QueueID == uuid.Nil || outcome.CommandID == uuid.Nil {
		return
	}
	result, err := mdm.DecodeCommandResults(raw)
	if err != nil || result.Status != "Acknowledged" || result.CommandUUID != outcome.CommandUUID {
		return
	}
	resolved, err := mdmboundary.ResolveEnrolmentChannel(&result.Enrollment)
	if err != nil || resolved.UserChannelID != "" || resolved.DeviceChannelID != outcome.Witness.DeviceChannelID {
		return
	}
	var body struct{ QueryResponses map[string]any }
	if plist.Unmarshal(raw, &body) != nil {
		return
	}
	if value, present := body.QueryResponses["UDID"]; present && result.UDID != "" && value != result.UDID {
		return
	}
	capture.mu.Lock()
	if !capture.active() || capture.channel == "" || capture.channel != outcome.Witness.DeviceChannelID || (capture.settings.EnrolmentID != uuid.Nil && resolved.Type != "device") {
		capture.mu.Unlock()
		return
	}
	revision, authWitness := capture.revision, capture.witness
	key := append([]byte(nil), capture.key...)
	capture.mu.Unlock()
	defer clear(key)
	if authWitness.Generation != outcome.Witness.Generation || authWitness.SignerSHA256 != outcome.Witness.SignerSHA256 || (authWitness.EnrolmentID.Valid && authWitness.EnrolmentID != outcome.Witness.EnrolmentID) {
		return
	}
	redacted, keys, err := redact(raw, key)
	clear(key)
	if err != nil {
		unavailable()
		capture.mu.Lock()
		if capture.revision == revision {
			capture.finish()
		}
		capture.mu.Unlock()
		return
	}
	defer clear(redacted)
	bounded, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	tx, err := capture.pool.Begin(bounded)
	if err != nil {
		unavailable()
		return
	}
	defer func() { _ = tx.Rollback(bounded) }()
	if _, err := mdmboundary.LockTargetMutationScope(bounded, tx, mdmboundary.TargetMutationPlan{DeviceChannelIDs: []string{outcome.Witness.DeviceChannelID}, CertificateSHA256: [][]byte{outcome.Witness.SignerSHA256[:]}}); err != nil {
		return
	}
	valid, deadline := capture.current(bounded, tx, outcome.Witness, true)
	if !valid {
		return
	}
	capture.mu.Lock()
	if capture.revision != revision || !capture.active() || bounded.Err() != nil {
		capture.mu.Unlock()
		return
	}
	// Independently owned bytes survive finish and concurrent Close.
	authenticate := append([]byte(nil), capture.authenticate...)
	defer clear(authenticate)
	acceptedAt := capture.now().UTC()
	if !capture.settings.Until.After(acceptedAt) || (!deadline.IsZero() && !deadline.After(acceptedAt)) || bounded.Err() != nil {
		capture.finish()
		capture.mu.Unlock()
		return
	}
	mode := "new-channel"
	if capture.settings.EnrolmentID != uuid.Nil {
		mode = "existing-enrolment"
	}
	provenance := struct {
		SourceSHA        string                    `json:"sourceSha"`
		CaptureTime      time.Time                 `json:"captureTime"`
		AcceptedAt       time.Time                 `json:"acceptedAt"`
		AuthenticateTime time.Time                 `json:"authenticateTime"`
		ArmedUntil       time.Time                 `json:"armedUntil"`
		Mode             string                    `json:"mode"`
		Files            map[string]fileProvenance `json:"files"`
	}{capture.sourceSHA, acceptedAt, acceptedAt, capture.authTime, capture.settings.Until.UTC(), mode, map[string]fileProvenance{
		"authenticate.plist":       provenanceFor(authenticate, append([]string(nil), capture.authKeys...)),
		"device-information.plist": provenanceFor(redacted, keys),
	}}
	encoded, err := json.MarshalIndent(provenance, "", "  ")
	capture.writers.Add(1)
	capture.finish()
	capture.mu.Unlock()
	rollbackErr := tx.Rollback(bounded) // release lifecycle scope BEFORE any disk I/O
	defer capture.writers.Done()
	if rollbackErr != nil {
		unavailable()
		return
	}
	if err == nil {
		err = capture.persist("authenticate.plist", authenticate)
	}
	if err == nil {
		err = capture.persist("device-information.plist", redacted)
	}
	if err == nil {
		err = capture.persist("provenance.json", append(encoded, '\n'))
	}
	if err != nil {
		unavailable()
	}
}

type fileProvenance struct {
	SHA256       string   `json:"sha256"`
	RedactedKeys []string `json:"redactedKeys"`
}

func provenanceFor(raw []byte, keys []string) fileProvenance {
	digest := sha256.Sum256(raw)
	return fileProvenance{SHA256: hex.EncodeToString(digest[:]), RedactedKeys: keys}
}

func (capture *Capture) write(name string, body []byte) error {
	if !capture.settings.Until.After(capture.now()) {
		return errors.New("capture window expired")
	}
	info, err := capture.root.Stat(".")
	if err != nil || info.Mode().Perm()&0077 != 0 {
		return errors.New("capture directory no longer private")
	}
	file, err := capture.root.OpenFile(capture.directory+"/"+name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, writeErr := file.Write(body)
	if writeErr == nil {
		writeErr = file.Sync()
	}
	closeErr := file.Close()
	if writeErr != nil {
		return writeErr
	}
	return closeErr
}

// Deliberately omit error strings, paths, channel IDs and payloads from logs.
func unavailable() { obs.Logger(context.Background()).Warn("MDM redacted capture unavailable") }
