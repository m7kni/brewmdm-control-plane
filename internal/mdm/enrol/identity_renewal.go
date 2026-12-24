package enrol

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/commandorigin"
	"regexp"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	mdmschema "github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
	"github.com/micromdm/plist"
)

const identityRenewalRetry = 24 * time.Hour
const identityRenewalBatch = 100
const renewalChallengeMarker = "BREWMDM-SCEP-RENEWAL-CHALLENGE"
const renewalIdentityUUIDMarker = "BREWMDM-SCEP-RENEWAL-UUID"

// RetainRenewalProfile saves the exact issued profile shape without its bearer,
// in the issuance transaction. An identity without this record cannot be sent
// a guessed profile: Apple requires matching enrolment coordinates on update.
func RetainRenewalProfile(ctx context.Context, tx pgx.Tx, lineage [32]byte, config Config) error {
	topic, err := config.validate()
	if err != nil {
		return err
	}
	config.SCEPUUID = renewalIdentityUUIDMarker
	config.Issuance.challenge = renewalChallengeMarker
	// The retained template is the canonical shape for every lineage. The
	// issuer-specific identity payload is applied when a profile is rendered,
	// so an operator CA's challenge is never at rest outside custody.
	config.Issuance.caChallenge = ""
	template, err := marshalPlist(profileDictionary(config, mdmPayloadEntries(config, topic)))
	if err != nil {
		return err
	}
	if bytes.Count(template, []byte(renewalChallengeMarker)) != 1 || bytes.Count(template, []byte(config.SCEPUUID)) != 3 {
		return ErrReplacementRefused
	}
	_, err = tx.Exec(ctx, `INSERT INTO mdm_identity_renewal_profiles(lineage_sha256,template) VALUES($1,$2)`, lineage[:], template)
	return err
}

// IdentityRenewal queues and supplies same-profile replacement through the
// existing authenticated MDM command channel. Other InstallProfile deliveries
// continue to use their original materialiser.
type IdentityRenewal struct {
	pool      *pgxpool.Pool
	authority *SCEPAuthority
	signer    ProfileSigner
	fallback  command.SecretMaterialiser
}

func NewIdentityRenewal(pool *pgxpool.Pool, authority *SCEPAuthority, signer ProfileSigner, fallback command.SecretMaterialiser) *IdentityRenewal {
	return &IdentityRenewal{pool: pool, authority: authority, signer: signer, fallback: fallback}
}

// Share current-signer and rights checks between template restoration and
// delivery. User Enrollment and channels between enrolments are not targets.
const renewalTargetFrom = `
 FROM mdm_enrolments e
 JOIN mdm_certificate_auth_associations a USING(device_channel_id)
 JOIN mdm_scep_identities i USING(certificate_sha256,device_channel_id)
 JOIN mdm_issued_profile_identities p USING(certificate_sha256)
 JOIN mdm_issued_access_rights rights ON rights.enrolment_id=e.id`

const renewalTargetWhere = `
 WHERE e.enabled AND NOT e.checked_out AND e.enrolment_type='device' AND e.user_channel_id IS NULL
 AND i.revoked_at IS NULL AND i.expires_at>clock_timestamp()
 AND (rights.rights_mask & $1::bigint)=$1
 AND NOT EXISTS (SELECT 1 FROM mdm_retired_device_channels retired WHERE retired.device_channel_id=e.device_channel_id)
 AND NOT EXISTS (SELECT 1 FROM mdm_retired_profile_lineages retired WHERE retired.challenge_sha256=p.challenge_sha256)`

// renewalAttested selects an identity whose key the device attested over ACME.
const renewalAttested = `EXISTS(SELECT 1 FROM mdm_acme_enrolment_attestations att WHERE att.certificate_sha256=i.certificate_sha256)`

const renewalTarget = renewalTargetFrom + `
 JOIN mdm_identity_renewal_profiles r ON r.lineage_sha256=p.challenge_sha256` + renewalTargetWhere

// renewalReach is how far the CA a renewal would use can extend an identity.
type renewalReach struct {
	// builtIn reports whether the built-in CA can issue beyond the renewal
	// window. If it cannot, a replacement would be capped to the same expiry
	// and queued again and again.
	builtIn bool
	// external reports an active issuer of the operator's own. It takes every
	// renewal except that of an attested identity.
	external bool
	// externalUntil is when a certificate that issuer gave out now would end,
	// from the last lifetime observed. It is unset until the CA has issued
	// once, and the first certificate settles it.
	externalUntil *time.Time
}

// renewalQuerier is the pool or a transaction.
type renewalQuerier interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

func (s *IdentityRenewal) reach(ctx context.Context, q renewalQuerier, now time.Time, window time.Duration) (renewalReach, error) {
	reach := renewalReach{builtIn: s.authority.identityExpiry(now).After(now.Add(window))}
	if externalReserver() == nil {
		return reach, nil
	}
	var lifetime *int64
	err := q.QueryRow(ctx, `SELECT health.last_issued_lifetime_seconds FROM mdm_enrolment_issuers issuer
 LEFT JOIN mdm_enrolment_issuer_health health ON health.issuer_id=issuer.id WHERE issuer.state='active'`).Scan(&lifetime)
	if errors.Is(err, pgx.ErrNoRows) {
		return reach, nil
	}
	if err != nil {
		return renewalReach{}, err
	}
	reach.external = true
	if lifetime != nil {
		until := now.Add(time.Duration(*lifetime) * time.Second)
		reach.externalUntil = &until
	}
	return reach, nil
}

// Sweep queues at most one replacement per identity per retry interval. It
// leaves the device's signer in place until the successor Authenticates. The
// renewal window is the Owner's runtime setting, independent of the issuing
// CA's own guard band. An operator's CA may issue for less than that window,
// so an identity it issued, or will issue next, also waits until half of its
// life has passed.
func (s *IdentityRenewal) Sweep(ctx context.Context) error {
	var now time.Time
	if err := s.pool.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return err
	}
	settings := runtimesettings.NewStore(s.pool, runtimesettings.Shipped)
	window := runtimesettings.MDMIdentityRenewalWindow(ctx, settings)
	reach, err := s.reach(ctx, s.pool, now, window)
	if err != nil {
		return err
	}
	if !reach.builtIn && !reach.external {
		return nil
	}
	install := mdmschema.AppleAccessRightBits["AllowInstallationRemoval"]
	if install <= 0 {
		return ErrIdentityServiceUnavailable
	}
	const due = ` AND i.expires_at <= $2 AND NOT EXISTS (
 SELECT 1 FROM mdm_identity_renewal_attempts pending
 WHERE pending.enrolment_id=e.id AND pending.predecessor_sha256=i.certificate_sha256
 AND pending.created_at>$3)
 AND CASE WHEN $5::boolean AND NOT ` + renewalAttested + `
  THEN $6::timestamptz IS NULL OR i.expires_at<$6::timestamptz ELSE $4::boolean END
 AND (i.issuer_id IS NULL AND (NOT $5::boolean OR ` + renewalAttested + `)
  OR i.issued_at+(i.expires_at-i.issued_at)/2 <= $7::timestamptz)`
	rows, err := s.pool.Query(ctx, `SELECT e.id,e.device_channel_id`+renewalTarget+due+`
 ORDER BY i.expires_at,e.id LIMIT $8`, install, now.Add(window), now.Add(-identityRenewalRetry), reach.builtIn, reach.external, reach.externalUntil, now, identityRenewalBatch)
	if err != nil {
		return err
	}
	type target struct {
		id      uuid.UUID
		channel string
	}
	targets, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (target, error) {
		var t target
		err := row.Scan(&t.id, &t.channel)
		return t, err
	})
	if err != nil {
		return err
	}
	var result error
	for _, target := range targets {
		err := pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
			locked, err := mdmboundary.TryLockDeviceChannel(ctx, tx, target.channel)
			if err != nil || !locked {
				return err
			}
			if _, err = mdmboundary.LockTargetMutationScope(ctx, tx, mdmboundary.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{target.id}}); err != nil {
				return err
			}
			var current time.Time
			if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&current); err != nil {
				return err
			}
			window := runtimesettings.MDMIdentityRenewalWindow(ctx, settings.InTx(tx))
			reach, err := s.reach(ctx, tx, current, window)
			if err != nil {
				return err
			}
			var predecessor []byte
			var expires time.Time
			var protocol string
			err = tx.QueryRow(ctx, `SELECT i.certificate_sha256,i.expires_at,CASE WHEN `+renewalAttested+` THEN 'acme' ELSE 'scep' END`+renewalTarget+due+` AND e.id=$8`, install, current.Add(window), current.Add(-identityRenewalRetry), reach.builtIn, reach.external, reach.externalUntil, current, target.id).Scan(&predecessor, &expires, &protocol)
			if errors.Is(err, pgx.ErrNoRows) {
				return nil
			}
			if err != nil {
				return err
			}
			return queueIdentityRenewal(ctx, tx, target.id, uuid.New(), predecessor, current, expires, protocol, "expiry")
		})
		result = errors.Join(result, err)
		if ctx.Err() != nil {
			break
		}
	}
	return mdmboundary.TargetFailures(result)
}

func queueIdentityRenewal(ctx context.Context, tx pgx.Tx, id, commandID uuid.UUID, predecessor []byte, current, expires time.Time, protocol, reason string) error {
	until := minTime(current.Add(identityRenewalRetry), expires)
	if err := commandorigin.Insert(ctx, tx, commandorigin.Automatic("identity renewal"), commandID, commandID.String(), "InstallProfile", []byte("BREWMDM-SEALED:InstallProfile"), until); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state)
 SELECT $1,$2,$3,COALESCE(MAX(queue_position),0)+1,'queued' FROM mdm_enrolment_queue WHERE enrolment_id=$2`, uuid.New(), id, commandID); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `INSERT INTO mdm_identity_renewal_attempts(enrolment_id,command_id,predecessor_sha256,created_at,target_protocol,reason) VALUES($1,$2,$3,$4,$5,$6)`, id, commandID, predecessor, current, protocol, reason)
	return err
}

// Materialise signs the replacement only when the originally selected signer
// is still current. The sweep has already judged it due under the window then
// saved; an Owner changing the window does not strand a queued replacement.
// Only explicit protocol migration is independent of the expiry window.
// Every successor must still outlive its predecessor. Which CA issues it is
// decided here, not when the replacement was queued: a SCEP identity moves to
// the operator's CA while one is active, and back to the built-in CA after.
func (s *IdentityRenewal) Materialise(ctx context.Context, tx pgx.Tx, delivery command.SecretDelivery) ([]byte, error) {
	if delivery.RequestType != "InstallProfile" {
		return s.materialiseOther(ctx, tx, delivery)
	}
	var protocol, reason string
	if err := tx.QueryRow(ctx, `SELECT target_protocol,reason FROM mdm_identity_renewal_attempts WHERE command_id=$1`, delivery.CommandID).Scan(&protocol, &reason); err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	if protocol == "" {
		return s.materialiseOther(ctx, tx, delivery)
	}
	var template []byte
	var now, expires time.Time
	install := mdmschema.AppleAccessRightBits["AllowInstallationRemoval"]
	var attested bool
	err := tx.QueryRow(ctx, `SELECT r.template,clock_timestamp(),i.expires_at,`+renewalAttested+renewalTarget+`
 AND ($5::boolean OR i.expires_at <= clock_timestamp()+make_interval(secs=>$2))
 AND EXISTS (SELECT 1 FROM mdm_identity_renewal_attempts attempt
    WHERE attempt.command_id=$3 AND attempt.enrolment_id=e.id
    AND attempt.successor_sha256 IS NULL AND attempt.predecessor_sha256=i.certificate_sha256)
 AND e.id=$4`, install, runtimesettings.MaximumMDMIdentityRenewalWindow.Seconds(), delivery.CommandID, delivery.EnrolmentID, reason == "protocol-migration").Scan(&template, &now, &expires, &attested)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, command.ErrSecretUnavailable
	}
	if err != nil {
		return nil, err
	}
	issuer, caChallenge, err := s.renewalIssuer(ctx, tx, protocol, now, expires)
	if err != nil {
		return nil, err
	}
	migration := reason == "protocol-migration"
	if migration && (attested || protocol != "acme") || !migration && (protocol == "acme") != attested {
		return nil, command.ErrSecretUnavailable
	}
	if protocol == "acme" && (migration || !bytes.Contains(template, []byte("<string>com.apple.security.acme</string>"))) {
		target, err := otaTarget(ctx, tx, delivery.EnrolmentID, attested, delivery.CommandID)
		if errors.Is(err, ErrReplacementRefused) {
			return nil, command.ErrSecretUnavailable
		}
		if err != nil {
			return nil, err
		}
		template = target.template
	}
	if (protocol == "acme") != bytes.Contains(template, []byte("<string>com.apple.security.acme</string>")) {
		return nil, command.ErrSecretUnavailable
	}
	var secret [32]byte
	defer clear(secret[:])
	if _, err := rand.Read(secret[:]); err != nil {
		return nil, err
	}
	challenge := make([]byte, base64.RawURLEncoding.EncodedLen(len(secret)))
	defer clear(challenge)
	base64.RawURLEncoding.Encode(challenge, secret[:])
	digest := sha256.Sum256(challenge)
	if issuer.isExternal() {
		token := hex.EncodeToString(secret[:externalTokenLength/2])
		digest = sha256.Sum256([]byte(token))
		var ok bool
		if template, ok = externalRenewalTemplate(template, token); !ok {
			return nil, command.ErrSecretUnavailable
		}
		var escaped bytes.Buffer
		if err := xml.EscapeText(&escaped, []byte(caChallenge)); err != nil {
			return nil, err
		}
		challenge = escaped.Bytes()
		defer clear(challenge)
	}
	profile := bytes.ReplaceAll(template, []byte(renewalIdentityUUIDMarker), []byte(uuid.NewString()))
	defer clear(profile)
	payload := bytes.Replace(profile, []byte(renewalChallengeMarker), challenge, 1)
	defer clear(payload)
	if err := CheckReplacement(template, payload); err != nil {
		return nil, command.ErrSecretUnavailable
	}
	signed, err := s.signer.Sign(ctx, payload)
	defer clear(signed)
	if err != nil || !VerifyProfile(Profile{Payload: payload, Signed: signed}, s.authority.chain(), now) {
		return nil, ErrIdentityServiceUnavailable
	}
	wire, err := plist.Marshal(map[string]any{"CommandUUID": delivery.CommandUUID, "Command": map[string]any{"RequestType": "InstallProfile", "Payload": signed}})
	if err != nil {
		return nil, err
	}
	// A fresh short-lived challenge starts at delivery, not at scheduling.
	// A re-offer replaces the previous unspent challenge under the channel lock.
	if _, err = tx.Exec(ctx, `INSERT INTO mdm_scep_challenges(digest,expires_at,protocol,issuer_id) VALUES($1,$2,$3,$4)`, digest[:], minTime(now.Add(15*time.Minute), expires), issuer.challengeProtocol(protocol), issuer.id()); err != nil {
		return nil, err
	}
	if _, err = tx.Exec(ctx, `UPDATE mdm_identity_renewal_attempts SET challenge_sha256=$2 WHERE command_id=$1 AND successor_sha256 IS NULL`, delivery.CommandID, digest[:]); err != nil {
		return nil, err
	}
	return wire, nil
}

// renewalIssuer decides which CA issues a renewal of the given protocol, and
// answers the operator CA's own challenge when it is that one. A CA that could
// not outlive the current identity is refused, and so is one whose stored
// connection cannot be read: the command is parked and the sweep tries again.
func (s *IdentityRenewal) renewalIssuer(ctx context.Context, tx pgx.Tx, protocol string, now, expires time.Time) (tokenIssuer, string, error) {
	if reserver := externalReserver(); protocol == "scep" && reserver != nil {
		reservation, active, err := reserver.ActiveExternalIssuer(ctx, tx)
		if err != nil || active && (reservation.IssuerID == uuid.Nil || reservation.CAChallenge == "") {
			return tokenIssuer{}, "", command.ErrSecretUnavailable
		}
		if active {
			var lifetime int64
			err := tx.QueryRow(ctx, `SELECT COALESCE(max(last_issued_lifetime_seconds),0) FROM mdm_enrolment_issuer_health WHERE issuer_id=$1`, reservation.IssuerID).Scan(&lifetime)
			if err != nil {
				return tokenIssuer{}, "", err
			}
			if lifetime > 0 && !now.Add(time.Duration(lifetime)*time.Second).After(expires) {
				return tokenIssuer{}, "", command.ErrSecretUnavailable
			}
			return tokenIssuer{external: reservation.IssuerID}, reservation.CAChallenge, nil
		}
	}
	if !s.authority.identityExpiry(now).After(expires) {
		return tokenIssuer{}, "", command.ErrSecretUnavailable
	}
	return tokenIssuer{}, "", nil
}

// renewalCommonName finds the subject common name of the SCEP payload in the
// retained template, where it is the identity payload's own UUID.
var renewalCommonName = regexp.MustCompile(`(<string>CN</string>\s*<string>)` + renewalIdentityUUIDMarker + `(</string>)`)

// externalRenewalTemplate gives the retained template the external shape: the
// one-time token is the subject common name, because the challenge field
// carries the operator CA's own challenge.
func externalRenewalTemplate(template []byte, token string) ([]byte, bool) {
	if len(renewalCommonName.FindAllIndex(template, 2)) != 1 {
		return nil, false
	}
	return renewalCommonName.ReplaceAll(template, []byte("${1}"+token+"${2}")), true
}

func (s *IdentityRenewal) materialiseOther(ctx context.Context, tx pgx.Tx, delivery command.SecretDelivery) ([]byte, error) {
	if s.fallback == nil {
		return nil, command.ErrSecretUnavailable
	}
	return s.fallback.Materialise(ctx, tx, delivery)
}

// ObserveSecretResult preserves the existing observers on the wrapped queue.
func (s *IdentityRenewal) ObserveSecretResult(ctx context.Context, tx pgx.Tx, result command.SecretResult) error {
	if observer, ok := s.fallback.(command.SecretResultObserver); ok {
		return observer.ObserveSecretResult(ctx, tx, result)
	}
	return nil
}

// replacementPredecessor resolves only an unspent renewal challenge sent to
// the active identity. The attempt names the payload family, and the challenge
// names the CA it was rendered for, so only that CA's certificate can spend it.
// The predicate is used again after taking its locks.
const replacementPredecessor = `SELECT i.certificate_der
 FROM mdm_identity_renewal_attempts attempt
 JOIN mdm_scep_challenges challenge ON challenge.digest=attempt.challenge_sha256
 JOIN mdm_enrolments e ON e.id=attempt.enrolment_id
 JOIN mdm_certificate_auth_associations a ON a.device_channel_id=e.device_channel_id AND a.certificate_sha256=attempt.predecessor_sha256
 JOIN mdm_scep_identities i ON i.certificate_sha256=a.certificate_sha256 AND i.device_channel_id=a.device_channel_id
 JOIN mdm_enrolment_queue q ON q.command_id=attempt.command_id AND q.enrolment_id=e.id
 WHERE challenge.digest=$1 AND challenge.protocol=$2::text AND challenge.issuer_id IS NOT DISTINCT FROM $3::uuid
 AND attempt.target_protocol=CASE $2::text WHEN 'scep-external' THEN 'scep' ELSE $2::text END AND challenge.consumed_at IS NULL AND challenge.expires_at>clock_timestamp()
 AND attempt.successor_sha256 IS NULL AND e.enabled AND NOT e.checked_out AND e.user_channel_id IS NULL
 AND q.state IN ('in_flight','acknowledged') AND i.revoked_at IS NULL AND i.expires_at>clock_timestamp()`

func (store *PostgresIdentityStore) consumeReplacement(ctx context.Context, digest [32]byte, cert *x509.Certificate, order *acmeOrder, issuer tokenIssuer) (bool, error) {
	var der []byte
	if err := store.pool.QueryRow(ctx, replacementPredecessor, digest[:], issuer.protocol(order), issuer.id()).Scan(&der); err != nil {
		return false, err
	}
	previous, err := x509.ParseCertificate(der)
	if err != nil {
		return false, ErrIdentityRefused
	}
	if !cert.NotAfter.After(previous.NotAfter) {
		return false, ErrIdentityRefused
	}
	err = store.renewADE(ctx, previous, cert, &digest, order, issuer)
	if errors.Is(err, errIssuerInactive) {
		return false, nil
	}
	return err == nil, err
}
