package servicecert

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net/url"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrol"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/serviceca"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// The built-in service CA (#2948) is a two-tier hierarchy. The Owner keeps the
// root offline. The instance generates the issuing key, seals it under the
// instance DEK (the custody the APNs push key uses) and shows its CSR; the Owner
// signs that CSR with the root and uploads the issuing certificate and the root.
// The issuing CA then signs device certificates and publishes a CRL. Its key
// never leaves the instance, and no route returns it.

// CACustody seals and opens the issuing key under the instance DEK.
// internal/crypto.InstanceDEKManager implements it.
type CACustody interface {
	SealMDMServiceCAKey(context.Context, string, []byte) (brewcrypto.SealedMDMServiceCAKey, error)
	OpenMDMServiceCAKey(context.Context, string, brewcrypto.SealedMDMServiceCAKey) ([]byte, error)
}

// Built-in CA states, as the Owner status reports them.
const (
	CAStateUnconfigured = "unconfigured"
	CAStatePending      = "pending"
	CAStateActive       = "active"
)

// The public device-origin paths of one issuing CA: its CRL (the CRL
// distribution point of every certificate it signs) and its certificate (the
// authority information access caIssuers URL). They carry the issuing CA id so
// a certificate signed before a rotation still finds its own issuer's CRL.
const (
	ServiceCAIssuerPathPrefix  = "/mdm/v1/service-ca/issuers/"
	ServiceCACRLSuffix         = "/crl"
	ServiceCACertificateSuffix = "/certificate"
)

// issuingCommonName names the issuing CA in its CSR. The Owner's root may
// rewrite the subject when it signs; the instance only checks the key.
const issuingCommonName = "BrewMDM Service Issuing CA"

// BuiltInCA stores and operates the built-in service CA.
type BuiltInCA struct {
	pool         *pgxpool.Pool
	acme         *enrol.ACMEIssuer
	custody      CACustody
	limits       adminapi.ServiceCertificateLimits
	deviceOrigin string
	random       io.Reader
}

// NewBuiltInCA wires the built-in CA. deviceOrigin is the origin devices and
// relying parties reach (the MDM device origin): CRL and issuer URLs use it.
func NewBuiltInCA(pool *pgxpool.Pool, custody CACustody, limits adminapi.ServiceCertificateLimits, deviceOrigin string) (*BuiltInCA, error) {
	parsed, err := url.Parse(deviceOrigin)
	if pool == nil || custody == nil || limits.ServiceCAKeyBits == 0 || limits.ServiceCACertificateBytes == 0 || limits.ServiceCACRLValiditySeconds == 0 ||
		limits.ServiceCACRLRefreshSeconds == 0 || err != nil || (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.Host == "" || (parsed.Path != "" && parsed.Path != "/") ||
		parsed.RawQuery != "" || parsed.Fragment != "" || parsed.User != nil {
		return nil, errors.New("built-in service CA dependencies are required")
	}
	ca := &BuiltInCA{pool: pool, custody: custody, limits: limits, deviceOrigin: parsed.Scheme + "://" + parsed.Host, random: rand.Reader}
	if manager, ok := custody.(*brewcrypto.InstanceDEKManager); ok && parsed.Scheme == "https" {
		ca.acme, err = enrol.NewServiceACMEIssuer(ca.deviceOrigin, pool, manager, ca.issueACME)
		if err != nil {
			return nil, err
		}
	}
	return ca, nil
}

// CRLURL is the CRL distribution point of the issuing CA with this id.
func (ca *BuiltInCA) CRLURL(issuerID uuid.UUID) string {
	return ca.deviceOrigin + ServiceCAIssuerPathPrefix + issuerID.String() + ServiceCACRLSuffix
}

// IssuerURL is the caIssuers URL of the issuing CA with this id.
func (ca *BuiltInCA) IssuerURL(issuerID uuid.UUID) string {
	return ca.deviceOrigin + ServiceCAIssuerPathPrefix + issuerID.String() + ServiceCACertificateSuffix
}

// CAStatus is the Owner view of the built-in CA. It carries public material
// only: the pending CSR, and the active chain for relying parties.
type CAStatus struct {
	State   string     `json:"state"`
	Pending *CAPending `json:"pending,omitempty"`
	Active  *CAActive  `json:"active,omitempty"`
}

// CAPending is an issuing key waiting for its certificate.
type CAPending struct {
	ID          string    `json:"id"`
	RequestedAt time.Time `json:"requestedAt"`
	// CSR is the PEM certificate signing request the Owner signs offline.
	CSR string `json:"csr"`
}

// CAActive is the issuing CA that signs device certificates.
type CAActive struct {
	ID                    string    `json:"id"`
	Subject               string    `json:"subject"`
	NotBefore             time.Time `json:"notBefore"`
	NotAfter              time.Time `json:"notAfter"`
	SHA256Fingerprint     string    `json:"sha256Fingerprint"`
	RootSubject           string    `json:"rootSubject"`
	RootNotAfter          time.Time `json:"rootNotAfter"`
	RootSHA256Fingerprint string    `json:"rootSha256Fingerprint"`
	ActivatedAt           time.Time `json:"activatedAt"`
	// Chain is the PEM issuing CA then root, for RADIUS, VPN and other relying
	// parties. Device trust anchors are configured separately.
	Chain  string `json:"chain"`
	CRLURL string `json:"crlUrl"`
}

// Status reads the built-in CA state.
func (ca *BuiltInCA) Status(ctx context.Context, session auth.Session) (CAStatus, error) {
	if ca == nil {
		return CAStatus{}, ErrUnavailable
	}
	var status CAStatus
	err := store.WithTx(ctx, ca.pool, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if _, _, err := authorize(ctx, tx, session, configurationCapability, readAuthority); err != nil {
			return err
		}
		var err error
		status, err = ca.status(ctx, tx)
		return err
	})
	return status, err
}

func (ca *BuiltInCA) status(ctx context.Context, tx pgx.Tx) (CAStatus, error) {
	status := CAStatus{State: CAStateUnconfigured}
	rows, err := tx.Query(ctx, `SELECT id,state,csr_der,requested_at,issuer_der,root_der,activated_at FROM mdm_service_ca_issuers WHERE state IN ('pending','active') ORDER BY state`)
	if err != nil {
		return CAStatus{}, ErrUnavailable
	}
	defer rows.Close()
	for rows.Next() {
		var id uuid.UUID
		var state string
		var csr, issuerDER, rootDER []byte
		var requestedAt time.Time
		var activatedAt *time.Time
		if rows.Scan(&id, &state, &csr, &requestedAt, &issuerDER, &rootDER, &activatedAt) != nil {
			return CAStatus{}, ErrUnavailable
		}
		switch state {
		case CAStatePending:
			status.Pending = &CAPending{ID: id.String(), RequestedAt: requestedAt.UTC(), CSR: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr}))}
		case CAStateActive:
			issuer, issuerErr := x509.ParseCertificate(issuerDER)
			root, rootErr := x509.ParseCertificate(rootDER)
			if issuerErr != nil || rootErr != nil || activatedAt == nil {
				return CAStatus{}, ErrUnavailable
			}
			chain := serviceca.Authority{Issuer: issuer, Root: root}.ChainPEM()
			status.Active = &CAActive{
				ID: id.String(), Subject: issuer.Subject.String(), NotBefore: issuer.NotBefore.UTC(), NotAfter: issuer.NotAfter.UTC(),
				SHA256Fingerprint: fingerprint(issuerDER), RootSubject: root.Subject.String(), RootNotAfter: root.NotAfter.UTC(),
				RootSHA256Fingerprint: fingerprint(rootDER), ActivatedAt: activatedAt.UTC(), Chain: string(chain), CRLURL: ca.CRLURL(id),
			}
		}
	}
	if rows.Err() != nil {
		return CAStatus{}, ErrUnavailable
	}
	if status.Active != nil {
		status.State = CAStateActive
	} else if status.Pending != nil {
		status.State = CAStatePending
	}
	return status, nil
}

func fingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

// BeginIssuingCA generates a new issuing key, seals it and stores it pending
// with its CSR. A pending request the Owner never completed is replaced; an
// active issuing CA keeps signing until the new one is activated.
func (ca *BuiltInCA) BeginIssuingCA(ctx context.Context, session auth.Session) (CAStatus, error) {
	if ca == nil {
		return CAStatus{}, ErrUnavailable
	}
	// Refuse before spending a key generation on a session that may not set up
	// the CA. The write below checks again under its own transaction.
	// The fresh Owner check takes row locks, even on this preflight.
	if err := store.WithTx(ctx, ca.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		_, _, err := authorize(ctx, tx, session, configurationCapability, stepUpNativeAuthority)
		return err
	}); err != nil {
		return CAStatus{}, err
	}
	id := uuid.New()
	key, err := rsa.GenerateKey(ca.random, int(ca.limits.ServiceCAKeyBits)) // #nosec G115 -- the limits parser bounds every value below MaxInt32.
	if err != nil {
		return CAStatus{}, ErrUnavailable
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return CAStatus{}, ErrUnavailable
	}
	sealed, err := ca.custody.SealMDMServiceCAKey(ctx, id.String(), private)
	clear(private)
	if err != nil {
		return CAStatus{}, ErrUnavailable
	}
	public, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return CAStatus{}, ErrUnavailable
	}
	csr, err := x509.CreateCertificateRequest(ca.random, &x509.CertificateRequest{Subject: pkix.Name{CommonName: issuingCommonName}}, key)
	if err != nil {
		return CAStatus{}, ErrUnavailable
	}
	var status CAStatus
	err = store.WithTx(ctx, ca.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		actor, now, err := authorize(ctx, tx, session, configurationCapability, stepUpNativeAuthority)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('mdm_service_ca_issuers'))`); err != nil {
			return ErrUnavailable
		}
		if _, err := tx.Exec(ctx, `SELECT discard_pending_mdm_service_ca_issuer()`); err != nil {
			return ErrUnavailable
		}
		if _, err := tx.Exec(ctx, `INSERT INTO mdm_service_ca_issuers(id,state,key_dek_generation,key_aad_version,key_nonce,key_ciphertext,key_tag,public_key_der,csr_der,requested_by_user_id,requested_at)
VALUES($1,'pending',$2,$3,$4,$5,$6,$7,$8,$9,$10)`, id, int64(sealed.DEKGeneration), int32(sealed.AADVersion), sealed.Nonce, sealed.Ciphertext, sealed.Tag, public, csr, actor, now); err != nil {
			return ErrUnavailable
		}
		entry, err := audit.NewMDMServiceCAIssuingRequestedEvent(actor.String(), id.String())
		if err := appendAudit(ctx, tx, entry, err); err != nil {
			return err
		}
		status, err = ca.status(ctx, tx)
		return err
	})
	if err != nil {
		return CAStatus{}, err
	}
	return status, nil
}

// ActivateIssuingCA installs the issuing certificate the Owner's root signed
// for the pending key, and the root itself. Both arrive as PEM. The pending key
// must be the certificate's key, and the pair must form a valid issuing
// hierarchy; the previously active issuing CA, if any, is retired: it signs no
// new certificate but keeps publishing its CRL.
func (ca *BuiltInCA) ActivateIssuingCA(ctx context.Context, session auth.Session, issuerPEM, rootPEM []byte) (CAStatus, error) {
	if ca == nil {
		return CAStatus{}, ErrUnavailable
	}
	issuerDER, issuerOK := singleCertificatePEM(issuerPEM, ca.limits.ServiceCACertificateBytes)
	rootDER, rootOK := singleCertificatePEM(rootPEM, ca.limits.ServiceCACertificateBytes)
	if !issuerOK || !rootOK {
		return CAStatus{}, ErrInvalid
	}
	issuer, issuerErr := x509.ParseCertificate(issuerDER)
	root, rootErr := x509.ParseCertificate(rootDER)
	if issuerErr != nil || rootErr != nil {
		return CAStatus{}, ErrInvalid
	}
	var pendingID uuid.UUID
	var sealed brewcrypto.SealedMDMServiceCAKey
	var public []byte
	var now time.Time
	if err := store.WithTx(ctx, ca.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		var err error
		if _, now, err = authorize(ctx, tx, session, configurationCapability, stepUpNativeAuthority); err != nil {
			return err
		}
		var generation int64
		var version int32
		err = tx.QueryRow(ctx, `SELECT id,key_dek_generation,key_aad_version,key_nonce,key_ciphertext,key_tag,public_key_der FROM mdm_service_ca_issuers WHERE state='pending'`).
			Scan(&pendingID, &generation, &version, &sealed.Nonce, &sealed.Ciphertext, &sealed.Tag, &public)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil || generation < 0 || generation > int64(^uint32(0)) || version < 0 || version > int32(^uint16(0)) {
			return ErrUnavailable
		}
		sealed.DEKGeneration, sealed.AADVersion = uint32(generation), uint16(version) // #nosec G115 -- range checked above.
		return nil
	}); err != nil {
		return CAStatus{}, err
	}
	if !bytes.Equal(issuer.RawSubjectPublicKeyInfo, public) {
		return CAStatus{}, ErrInvalid
	}
	signer, err := ca.openKey(ctx, nil, pendingID, sealed, public)
	if err != nil {
		return CAStatus{}, err
	}
	if (serviceca.Authority{Issuer: issuer, Root: root, Signer: signer}).Validate(now, int(ca.limits.ServiceCAKeyBits)) != nil { // #nosec G115 -- the limits parser bounds every value below MaxInt32.
		return CAStatus{}, ErrInvalid
	}
	var status CAStatus
	err = store.WithTx(ctx, ca.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		actor, now, err := authorize(ctx, tx, session, configurationCapability, stepUpNativeAuthority)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('mdm_service_ca_issuers'))`); err != nil {
			return ErrUnavailable
		}
		var current uuid.UUID
		err = tx.QueryRow(ctx, `SELECT id FROM mdm_service_ca_issuers WHERE state='pending'`).Scan(&current)
		if errors.Is(err, pgx.ErrNoRows) || err == nil && current != pendingID {
			// Another set-up replaced or completed this request meanwhile.
			return ErrConflict
		}
		if err != nil {
			return ErrUnavailable
		}
		if _, err := tx.Exec(ctx, `UPDATE mdm_service_ca_issuers SET state='retired',retired_at=$1 WHERE state='active'`, now); err != nil {
			return ErrUnavailable
		}
		if _, err := tx.Exec(ctx, `UPDATE mdm_service_ca_issuers SET state='active',issuer_der=$2,root_der=$3,activated_by_user_id=$4,activated_at=$5 WHERE id=$1 AND state='pending'`, pendingID, issuerDER, rootDER, actor, now); err != nil {
			return ErrUnavailable
		}
		entry, err := audit.NewMDMServiceCAIssuingActivatedEvent(actor.String(), pendingID.String())
		if err := appendAudit(ctx, tx, entry, err); err != nil {
			return err
		}
		status, err = ca.status(ctx, tx)
		return err
	})
	if err != nil {
		return CAStatus{}, err
	}
	return status, nil
}

// singleCertificatePEM reads exactly one CERTIFICATE block, with nothing but
// white space around it, whose DER fits maximum.
func singleCertificatePEM(raw []byte, maximum uint64) ([]byte, bool) {
	// pem.Decode searches forward for a valid block. Require a single opening
	// marker at the start so it cannot silently skip text or a malformed block.
	raw = bytes.TrimSpace(raw)
	const openingMarker = "-----" + "BEGIN "
	body, ok := bytes.CutPrefix(raw, []byte(openingMarker+"CERTIFICATE-----"))
	if !ok || bytes.Contains(body, []byte(openingMarker)) {
		return nil, false
	}
	block, rest := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 ||
		len(block.Bytes) == 0 || uint64(len(block.Bytes)) > maximum {
		return nil, false
	}
	return block.Bytes, true
}

// openKey opens a sealed issuing key and checks it is the stored public key.
func (ca *BuiltInCA) openKey(ctx context.Context, tx pgx.Tx, id uuid.UUID, sealed brewcrypto.SealedMDMServiceCAKey, public []byte) (*rsa.PrivateKey, error) {
	var plaintext []byte
	var err error
	if tx != nil {
		manager, ok := ca.custody.(*brewcrypto.InstanceDEKManager)
		if !ok {
			return nil, ErrUnavailable
		}
		plaintext, err = manager.OpenMDMServiceCAKeyInTx(ctx, tx, id.String(), sealed)
	} else {
		plaintext, err = ca.custody.OpenMDMServiceCAKey(ctx, id.String(), sealed)
	}
	if err != nil {
		return nil, ErrUnavailable
	}
	defer clear(plaintext)
	parsed, err := x509.ParsePKCS8PrivateKey(plaintext)
	if err != nil {
		return nil, ErrUnavailable
	}
	key, ok := parsed.(*rsa.PrivateKey)
	if !ok {
		return nil, ErrUnavailable
	}
	derived, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil || !bytes.Equal(derived, public) {
		return nil, ErrUnavailable
	}
	return key, nil
}

// authority loads the issuing CA with this id, active or retired, with its
// opened key.
func (ca *BuiltInCA) authority(ctx context.Context, tx pgx.Tx, id uuid.UUID) (serviceca.Authority, error) {
	var sealed brewcrypto.SealedMDMServiceCAKey
	var generation int64
	var version int32
	var public, issuerDER, rootDER []byte
	var db interface {
		QueryRow(context.Context, string, ...any) pgx.Row
	} = ca.pool
	if tx != nil {
		db = tx
	}
	err := db.QueryRow(ctx, `SELECT key_dek_generation,key_aad_version,key_nonce,key_ciphertext,key_tag,public_key_der,issuer_der,root_der FROM mdm_service_ca_issuers WHERE id=$1 AND state IN ('active','retired')`, id).
		Scan(&generation, &version, &sealed.Nonce, &sealed.Ciphertext, &sealed.Tag, &public, &issuerDER, &rootDER)
	if errors.Is(err, pgx.ErrNoRows) {
		return serviceca.Authority{}, ErrNotFound
	}
	if err != nil || generation < 0 || generation > int64(^uint32(0)) || version < 0 || version > int32(^uint16(0)) {
		return serviceca.Authority{}, ErrUnavailable
	}
	sealed.DEKGeneration, sealed.AADVersion = uint32(generation), uint16(version) // #nosec G115 -- range checked above.
	issuer, issuerErr := x509.ParseCertificate(issuerDER)
	root, rootErr := x509.ParseCertificate(rootDER)
	if issuerErr != nil || rootErr != nil {
		return serviceca.Authority{}, ErrUnavailable
	}
	signer, err := ca.openKey(ctx, tx, id, sealed, public)
	if err != nil {
		return serviceca.Authority{}, err
	}
	return serviceca.Authority{Issuer: issuer, Root: root, Signer: signer}, nil
}

// ParseIssuerID reads the issuing CA id of a public path segment: a canonical
// lower-case UUID, nothing else.
func ParseIssuerID(value string) (uuid.UUID, bool) {
	id, err := canonicalid.Read(value)
	if err != nil {
		return uuid.Nil, false
	}
	return id, true
}

// IssuerCertificate returns the DER certificate of an active or retired
// issuing CA: the target of its certificates' caIssuers URL. Public material.
func (ca *BuiltInCA) IssuerCertificate(ctx context.Context, issuerID string) ([]byte, error) {
	id, ok := ParseIssuerID(issuerID)
	if ca == nil || !ok {
		return nil, ErrNotFound
	}
	var der []byte
	err := ca.pool.QueryRow(ctx, `SELECT issuer_der FROM mdm_service_ca_issuers WHERE id=$1 AND state IN ('active','retired')`, id).Scan(&der)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil || len(der) == 0 {
		return nil, ErrUnavailable
	}
	return der, nil
}

// CRL returns the current DER CRL of an active or retired issuing CA. A stored
// list is served until its refresh time or until a newer revocation; then a
// fresh list with the next number is signed and stored. Concurrent refreshes
// keep the highest number.
func (ca *BuiltInCA) CRL(ctx context.Context, issuerID string) ([]byte, error) {
	id, ok := ParseIssuerID(issuerID)
	if ca == nil || !ok {
		return nil, ErrNotFound
	}
	var now time.Time
	var stored []byte
	var number *int64
	var thisUpdate, latestRevocation *time.Time
	var found bool
	err := store.WithTx(ctx, ca.pool, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		var err error
		// A revocation timestamp must not predate an overlapping CRL read
		// whose snapshot cannot see that revocation yet.
		if _, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock_shared(hashtext('mdm_service_ca_revocations'))`); err != nil {
			return ErrUnavailable
		}
		if now, err = store.DatabaseNow(ctx, tx); err != nil {
			return ErrUnavailable
		}
		err = tx.QueryRow(ctx, `SELECT c.number,c.this_update,c.der,(SELECT MAX(revoked_at) FROM mdm_service_ca_issued_certificates WHERE issuer_id=i.id)
FROM mdm_service_ca_issuers i LEFT JOIN mdm_service_ca_crls c ON c.issuer_id=i.id WHERE i.id=$1 AND i.state IN ('active','retired')`, id).Scan(&number, &thisUpdate, &stored, &latestRevocation)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return ErrUnavailable
		}
		found = true
		return nil
	})
	if err != nil {
		return nil, err
	}
	refresh := time.Duration(ca.limits.ServiceCACRLRefreshSeconds) * time.Second // #nosec G115 -- the limits parser bounds every value below MaxInt32.
	if found && stored != nil && thisUpdate != nil && now.Before(thisUpdate.Add(refresh)) && (latestRevocation == nil || latestRevocation.Before(*thisUpdate)) {
		return stored, nil
	}
	authority, err := ca.authority(ctx, nil, id)
	if err != nil {
		return nil, err
	}
	revoked, err := ca.revocations(ctx, id, now)
	if err != nil {
		return nil, err
	}
	next := int64(1)
	if number != nil {
		next = *number + 1
	}
	validity := time.Duration(ca.limits.ServiceCACRLValiditySeconds) * time.Second // #nosec G115 -- the limits parser bounds every value below MaxInt32.
	der, err := authority.CRL(ca.random, big.NewInt(next), now, now.Add(validity), revoked)
	if err != nil {
		return nil, ErrUnavailable
	}
	var current []byte
	err = store.WithTx(ctx, ca.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO mdm_service_ca_crls(issuer_id,number,this_update,next_update,der) VALUES($1,$2,$3,$4,$5)
ON CONFLICT (issuer_id) DO UPDATE SET number=EXCLUDED.number,this_update=EXCLUDED.this_update,next_update=EXCLUDED.next_update,der=EXCLUDED.der
WHERE mdm_service_ca_crls.number<EXCLUDED.number`, id, next, now, now.Add(validity), der); err != nil {
			return ErrUnavailable
		}
		if tx.QueryRow(ctx, `SELECT der FROM mdm_service_ca_crls WHERE issuer_id=$1`, id).Scan(&current) != nil {
			return ErrUnavailable
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return current, nil
}

// revocations lists the revoked, unexpired certificates of one issuing CA.
// An expired certificate leaves the list (RFC 5280 allows it): no relying
// party accepts it anyway.
func (ca *BuiltInCA) revocations(ctx context.Context, id uuid.UUID, now time.Time) ([]serviceca.Revocation, error) {
	rows, err := ca.pool.Query(ctx, `SELECT serial,revoked_at,revocation_reason FROM mdm_service_ca_issued_certificates
WHERE issuer_id=$1 AND revoked_at IS NOT NULL AND not_after>$2 ORDER BY revoked_at,serial`, id, now)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	var revoked []serviceca.Revocation
	for rows.Next() {
		var serial []byte
		var revokedAt time.Time
		var reason int32
		if rows.Scan(&serial, &revokedAt, &reason) != nil {
			return nil, ErrUnavailable
		}
		revoked = append(revoked, serviceca.Revocation{Serial: new(big.Int).SetBytes(serial), RevokedAt: revokedAt, Reason: int(reason)})
	}
	if rows.Err() != nil {
		return nil, ErrUnavailable
	}
	return revoked, nil
}
