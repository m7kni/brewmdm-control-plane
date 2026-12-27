package onboarding

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	mdmpush "github.com/m7kni/brewmdm-control-plane/internal/mdm/push"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

const (
	postgresCustodyPrefix = "postgres:mdm-push-custody:"
	keyCustodyVersion     = 1
	fullCustodyVersion    = 2
)

// PushCredentialEnvelope is the existing instance DEK custody boundary with
// a dedicated push credential purpose.
type PushCredentialEnvelope interface {
	SealMDMPushCredential(context.Context, string, []byte) (brewcrypto.SealedMDMPushCredential, error)
	OpenMDMPushCredential(context.Context, string, brewcrypto.SealedMDMPushCredential) ([]byte, error)
}

// InstancePushCertificateProvider supplies the topic and short lived TLS
// credential required by runtime push composition.
type InstancePushCertificateProvider interface {
	Topic(context.Context) (string, error)
	Load(context.Context) (mdmpush.Credential, error)
}

// PostgresCustody keeps only authenticated ciphertext in PostgreSQL. The
// instance DEK and its deployment wrapping key remain behind envelope.
type PostgresCustody struct {
	pool     *pgxpool.Pool
	tx       pgx.Tx
	envelope PushCredentialEnvelope
	random   io.Reader
	now      func() time.Time
}

func NewPostgresCustody(pool *pgxpool.Pool, envelope PushCredentialEnvelope) (*PostgresCustody, error) {
	if pool == nil || envelope == nil {
		return nil, ErrUnavailable
	}
	return &PostgresCustody{pool: pool, envelope: envelope, random: rand.Reader, now: time.Now}, nil
}

// WithTransaction binds custody to a caller-owned onboarding transaction.
func (custody *PostgresCustody) WithTransaction(tx pgx.Tx) (*PostgresCustody, error) {
	if custody == nil || custody.pool == nil || tx == nil {
		return nil, ErrUnavailable
	}
	bound := *custody
	bound.tx = tx
	return &bound, nil
}

func (custody *PostgresCustody) queries() *mdmdb.Queries {
	if custody.tx != nil {
		return mdmdb.New(custody.tx)
	}
	return mdmdb.New(custody.pool)
}

func (custody *PostgresCustody) withTransaction(ctx context.Context, apply func(pgx.Tx) error) error {
	if custody == nil || custody.pool == nil {
		return ErrUnavailable
	}
	locked := func(tx pgx.Tx) error {
		if err := lockOnboarding(ctx, tx); err != nil {
			return err
		}
		return apply(tx)
	}
	if custody.tx != nil {
		return locked(custody.tx)
	}
	return store.WithTx(ctx, custody.pool, pgx.TxOptions{}, locked)
}

func (custody *PostgresCustody) GenerateAndStore(ctx context.Context, id uuid.UUID) (Coordinate, error) {
	var result Coordinate
	err := custody.withTransaction(ctx, func(tx pgx.Tx) error {
		bound, err := custody.WithTransaction(tx)
		if err != nil {
			return err
		}
		result, err = bound.generateAndStore(ctx, id)
		return err
	})
	return result, err
}

func (custody *PostgresCustody) generateAndStore(ctx context.Context, id uuid.UUID) (Coordinate, error) {
	if custody == nil || custody.pool == nil || custody.envelope == nil || custody.random == nil || id == uuid.Nil {
		return Coordinate{}, ErrUnavailable
	}
	if row, err := custody.read(ctx, id); err == nil {
		return coordinate(id, row.CustodyVersion), nil
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return Coordinate{}, ErrUnavailable
	}

	privateKey, err := rsa.GenerateKey(custody.random, 2048)
	if err != nil {
		return Coordinate{}, ErrUnavailable
	}
	privateDER, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		return Coordinate{}, ErrUnavailable
	}
	defer clear(privateDER)
	publicDER, err := x509.MarshalPKIXPublicKey(&privateKey.PublicKey)
	if err != nil {
		return Coordinate{}, ErrUnavailable
	}
	sealed, err := custody.envelope.SealMDMPushCredential(ctx, id.String(), privateDER)
	if err != nil || sealed.DEKGeneration != 1 || sealed.AADVersion != 1 {
		return Coordinate{}, ErrUnavailable
	}
	createdAt := custody.now().UTC()
	rows, err := custody.queries().CreateMDMPushCustody(ctx, mdmdb.CreateMDMPushCustodyParams{
		CustodyID:       pgconv.ZeroToNullUUID(id),
		DekGeneration:   1,
		AadVersion:      1,
		KeyNonce:        sealed.Nonce,
		KeyCiphertext:   sealed.Ciphertext,
		KeyTag:          sealed.Tag,
		PublicKeyDer:    publicDER,
		PublicKeyDigest: digestBytes(publicDER),
		CreatedAt:       pgtype.Timestamptz{Time: createdAt, Valid: true},
	})
	if err != nil || rows < 0 || rows > 1 {
		return Coordinate{}, ErrUnavailable
	}
	row, err := custody.read(ctx, id)
	if err != nil {
		return Coordinate{}, ErrUnavailable
	}
	return coordinate(id, row.CustodyVersion), nil
}

func (custody *PostgresCustody) PublicKey(ctx context.Context, value Coordinate) (crypto.PublicKey, error) {
	privateKey, _, err := custody.openKey(ctx, value)
	if err != nil {
		return nil, ErrUnavailable
	}
	return &privateKey.PublicKey, nil
}

func (custody *PostgresCustody) CreateCSR(ctx context.Context, value Coordinate) ([]byte, error) {
	privateKey, _, err := custody.openKey(ctx, value)
	if err != nil {
		return nil, err
	}
	csr, err := x509.CreateCertificateRequest(custody.random, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "BrewMDM MDM push certificate"},
	}, privateKey)
	if err != nil || len(csr) == 0 || len(csr) > MaxCSRBytes {
		return nil, ErrUnavailable
	}
	return csr, nil
}

func (custody *PostgresCustody) StoreCertificate(ctx context.Context, id uuid.UUID, value Coordinate, certificate []byte) (Coordinate, error) {
	coordinateID, version, err := parseCoordinate(value)
	if err != nil || coordinateID != id || len(certificate) == 0 || version > fullCustodyVersion {
		return Coordinate{}, ErrUnavailable
	}
	digest := sha256.Sum256(certificate)
	err = custody.withTransaction(ctx, func(tx pgx.Tx) error {
		queries := mdmdb.New(tx)
		row, err := queries.LockMDMPushCustody(ctx, pgconv.ZeroToNullUUID(id))
		if err != nil || validateCustodyRow(row) != nil {
			return ErrUnavailable
		}
		if row.CustodyVersion == fullCustodyVersion {
			if subtle.ConstantTimeCompare(row.CertificateDigest, digest[:]) != 1 {
				return ErrConflict
			}
			return nil
		}
		certificateID := certificateRecordID(id)
		sealed, err := custody.envelope.SealMDMPushCredential(ctx, certificateID.String(), certificate)
		if err != nil {
			return ErrUnavailable
		}
		rows, err := queries.AttachMDMPushCertificate(ctx, mdmdb.AttachMDMPushCertificateParams{
			CertificateRecordID:   pgconv.ZeroToNullUUID(certificateID),
			CertificateNonce:      sealed.Nonce,
			CertificateCiphertext: sealed.Ciphertext,
			CertificateTag:        sealed.Tag,
			CertificateDigest:     digest[:],
			UpdatedAt:             pgtype.Timestamptz{Time: custody.now().UTC(), Valid: true},
			CustodyID:             pgconv.ZeroToNullUUID(id),
		})
		if err != nil || rows != 1 {
			return ErrUnavailable
		}
		return nil
	})
	if err != nil {
		return Coordinate{}, err
	}
	return coordinate(id, fullCustodyVersion), nil
}

func (custody *PostgresCustody) Topic(ctx context.Context) (string, error) {
	row, err := custody.queries().GetMDMPushCredentialCoordinate(ctx)
	if err != nil || !row.PushTopic.Valid || row.PushTopic.String == "" {
		return "", ErrUnavailable
	}
	if _, version, err := parseCoordinate(Coordinate{Reference: row.SecretReference, VersionLocator: row.SecretVersionLocator}); err != nil || version != fullCustodyVersion {
		return "", ErrUnavailable
	}
	return row.PushTopic.String, nil
}

func (custody *PostgresCustody) Load(ctx context.Context) (mdmpush.Credential, error) {
	credential, err := custody.queries().GetMDMPushCredentialCoordinate(ctx)
	if err != nil || !credential.PushTopic.Valid || !credential.ExpiresAt.Valid {
		return mdmpush.Credential{}, ErrUnavailable
	}
	value := Coordinate{Reference: credential.SecretReference, VersionLocator: credential.SecretVersionLocator}
	privateKey, row, err := custody.openKey(ctx, value)
	if err != nil || row.CustodyVersion != fullCustodyVersion || !row.CertificateRecordID.Valid {
		return mdmpush.Credential{}, ErrUnavailable
	}
	certificateID := uuid.UUID(row.CertificateRecordID.Bytes)
	certificateDER, err := custody.envelope.OpenMDMPushCredential(ctx, certificateID.String(), sealedCertificate(row))
	if err != nil {
		return mdmpush.Credential{}, ErrUnavailable
	}
	defer clear(certificateDER)
	if subtle.ConstantTimeCompare(digestBytes(certificateDER), row.CertificateDigest) != 1 {
		return mdmpush.Credential{}, ErrUnavailable
	}
	facts, err := ParsePushCertificate(certificateDER, &privateKey.PublicKey, custody.now().UTC())
	if err != nil || facts.Topic != credential.PushTopic.String || !facts.ExpiresAt.Equal(credential.ExpiresAt.Time.UTC()) {
		return mdmpush.Credential{}, ErrUnavailable
	}
	// Parsed certificate fields retain slices of the DER input. Keep their
	// backing bytes alive after the temporary custody plaintext is cleared.
	certificateBytes := append([]byte(nil), facts.DER...)
	leaf, err := x509.ParseCertificate(certificateBytes)
	if err != nil {
		return mdmpush.Credential{}, ErrUnavailable
	}
	return mdmpush.Credential{Certificate: &tls.Certificate{Certificate: [][]byte{certificateBytes}, PrivateKey: privateKey, Leaf: leaf}}, nil
}

func (custody *PostgresCustody) openKey(ctx context.Context, value Coordinate) (*rsa.PrivateKey, mdmdb.MdmPushCustody, error) {
	id, version, err := parseCoordinate(value)
	if err != nil {
		return nil, mdmdb.MdmPushCustody{}, ErrUnavailable
	}
	row, err := custody.read(ctx, id)
	if err != nil || row.CustodyVersion < version {
		return nil, mdmdb.MdmPushCustody{}, ErrUnavailable
	}
	plain, err := custody.envelope.OpenMDMPushCredential(ctx, id.String(), sealedKey(row))
	if err != nil {
		return nil, mdmdb.MdmPushCustody{}, ErrUnavailable
	}
	defer clear(plain)
	parsed, err := x509.ParsePKCS8PrivateKey(plain)
	if err != nil {
		return nil, mdmdb.MdmPushCustody{}, ErrUnavailable
	}
	privateKey, ok := parsed.(*rsa.PrivateKey)
	if !ok || privateKey.N.BitLen() < 2048 {
		return nil, mdmdb.MdmPushCustody{}, ErrUnavailable
	}
	publicDER, err := x509.MarshalPKIXPublicKey(&privateKey.PublicKey)
	if err != nil || subtle.ConstantTimeCompare(publicDER, row.PublicKeyDer) != 1 {
		return nil, mdmdb.MdmPushCustody{}, ErrUnavailable
	}
	return privateKey, row, nil
}

func (custody *PostgresCustody) read(ctx context.Context, id uuid.UUID) (mdmdb.MdmPushCustody, error) {
	if custody == nil || custody.pool == nil || id == uuid.Nil {
		return mdmdb.MdmPushCustody{}, ErrUnavailable
	}
	row, err := custody.queries().GetMDMPushCustody(ctx, pgconv.ZeroToNullUUID(id))
	if err != nil {
		return mdmdb.MdmPushCustody{}, err
	}
	if err := validateCustodyRow(row); err != nil {
		return mdmdb.MdmPushCustody{}, err
	}
	return row, nil
}

func validateCustodyRow(row mdmdb.MdmPushCustody) error {
	if !row.CustodyID.Valid || (row.CustodyVersion != keyCustodyVersion && row.CustodyVersion != fullCustodyVersion) || row.DekGeneration != 1 || row.AadVersion != 1 || len(row.KeyNonce) != 12 || len(row.KeyCiphertext) == 0 || len(row.KeyTag) != 16 || len(row.PublicKeyDer) == 0 || len(row.PublicKeyDigest) != sha256.Size || subtle.ConstantTimeCompare(digestBytes(row.PublicKeyDer), row.PublicKeyDigest) != 1 {
		return ErrUnavailable
	}
	if row.CustodyVersion == keyCustodyVersion {
		if row.CertificateRecordID.Valid || len(row.CertificateNonce) != 0 || len(row.CertificateCiphertext) != 0 || len(row.CertificateTag) != 0 || len(row.CertificateDigest) != 0 {
			return ErrUnavailable
		}
		return nil
	}
	if !row.CertificateRecordID.Valid || len(row.CertificateNonce) != 12 || len(row.CertificateCiphertext) == 0 || len(row.CertificateTag) != 16 || len(row.CertificateDigest) != sha256.Size {
		return ErrUnavailable
	}
	return nil
}

func coordinate(id uuid.UUID, version int16) Coordinate {
	return Coordinate{Reference: postgresCustodyPrefix + id.String(), VersionLocator: strconv.Itoa(int(version))}
}

func parseCoordinate(value Coordinate) (uuid.UUID, int16, error) {
	reference, ok := strings.CutPrefix(value.Reference, postgresCustodyPrefix)
	if !ok {
		return uuid.Nil, 0, ErrUnavailable
	}
	id, err := canonicalid.Read(reference)
	if err != nil {
		return uuid.Nil, 0, ErrUnavailable
	}
	version, err := strconv.ParseInt(value.VersionLocator, 10, 16)
	if err != nil || (version != keyCustodyVersion && version != fullCustodyVersion) {
		return uuid.Nil, 0, ErrUnavailable
	}
	return id, int16(version), nil
}

func certificateRecordID(id uuid.UUID) uuid.UUID {
	digest := sha256.Sum256(append([]byte("brewmdm.mdm-push-certificate-record/v1\x00"), id[:]...))
	result, _ := uuid.FromBytes(digest[:16])
	result[6] = (result[6] & 0x0f) | 0x50
	result[8] = (result[8] & 0x3f) | 0x80
	return result
}

func sealedKey(row mdmdb.MdmPushCustody) brewcrypto.SealedMDMPushCredential {
	if row.DekGeneration != 1 || row.AadVersion != 1 {
		return brewcrypto.SealedMDMPushCredential{}
	}
	return brewcrypto.SealedMDMPushCredential{DEKGeneration: 1, AADVersion: 1, Nonce: row.KeyNonce, Ciphertext: row.KeyCiphertext, Tag: row.KeyTag}
}

func sealedCertificate(row mdmdb.MdmPushCustody) brewcrypto.SealedMDMPushCredential {
	if row.DekGeneration != 1 || row.AadVersion != 1 {
		return brewcrypto.SealedMDMPushCredential{}
	}
	return brewcrypto.SealedMDMPushCredential{DEKGeneration: 1, AADVersion: 1, Nonce: row.CertificateNonce, Ciphertext: row.CertificateCiphertext, Tag: row.CertificateTag}
}

func digestBytes(value []byte) []byte {
	digest := sha256.Sum256(value)
	return append([]byte(nil), digest[:]...)
}

var _ Custody = (*PostgresCustody)(nil)
var _ InstancePushCertificateProvider = (*PostgresCustody)(nil)
