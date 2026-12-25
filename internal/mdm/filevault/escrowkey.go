package filevault

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/store/filevaultdb"
)

const escrowKeyLock = "brewmdm.mdm.filevault-escrow-key"

// EscrowCertificate carries public material only. There is deliberately no
// private-key field or export method on the service's public result.
type EscrowCertificate struct {
	ID     uuid.UUID
	Epoch  int64
	DER    []byte
	Digest [32]byte
}

type EscrowKeyService struct {
	manager *brewcrypto.InstanceDEKManager
}

func NewEscrowKeyService(manager *brewcrypto.InstanceDEKManager) (*EscrowKeyService, error) {
	if manager == nil {
		return nil, errors.New("escrow key custody is unavailable")
	}
	return &EscrowKeyService{manager: manager}, nil
}

// PreparedEscrowKey is a generated first-epoch key pair whose private key is
// already sealed under the instance DEK. It holds no plaintext private key and
// is stored only by InstallFirst, inside the save transaction it was built for.
type PreparedEscrowKey struct {
	certificate EscrowCertificate
	sealed      brewcrypto.SealedFileVaultSecret
}

// Certificate returns the public material a FileVault document binds to.
func (prepared *PreparedEscrowKey) Certificate() EscrowCertificate {
	if prepared == nil {
		return EscrowCertificate{}
	}
	result := prepared.certificate
	result.DER = append([]byte(nil), prepared.certificate.DER...)
	return result
}

// PrepareFirst generates and seals the epoch-1 key outside any transaction,
// because the FileVault editor must render the certificate into the profile
// before its save transaction opens. Nothing is stored here; InstallFirst
// commits the row atomically with the first document, or not at all.
func (service *EscrowKeyService) PrepareFirst(ctx context.Context) (*PreparedEscrowKey, error) {
	if service == nil {
		return nil, errors.New("escrow key custody is unavailable")
	}
	return service.prepare(ctx, 1)
}

// InstallFirst stores a prepared epoch-1 key in the caller's editor-save
// transaction, under the escrow-key advisory lock, and audits the creation as
// the saving Owner's action. When an active epoch already exists (a concurrent
// first save committed first) it stores nothing and reports false; the
// caller's active-epoch revalidation then refuses the stale certificate.
// The caller must roll back on error, including an authority refusal after a
// write waited: no epoch or creation audit may commit from that transaction.
func (service *EscrowKeyService) InstallFirst(ctx context.Context, tx pgx.Tx, prepared *PreparedEscrowKey, actor, session uuid.UUID) (bool, error) {
	return service.installFirst(ctx, tx, prepared, actor, func() error {
		return auth.RequireFreshNativeOwnerSession(ctx, tx, actor, session, time.Now().UTC())
	})
}

// RequireEditorOwner checks the FileVault editor's two distinct proofs. A
// browser retains native Owner step-up; a delegated write needs the exact
// OperationsCreate use of a live credential issued by a still-authorised Owner.
func RequireEditorOwner(ctx context.Context, tx pgx.Tx, session auth.Session) error {
	actor, sid, err := auth.OperationIdentity(session)
	if err != nil {
		return auth.ErrSessionUnavailable
	}
	if session.AgentGrant != nil {
		return auth.RequireAgentOwnerGrant(ctx, tx, session, authz.OperationsCreate, true)
	}
	return auth.RequireFreshNativeOwnerSession(ctx, tx, actor, sid, time.Now().UTC())
}

// InstallFirstForEditor accepts the editor's own authority; it does not expose
// existing key material or grant the ability to replace or rotate an epoch.
func (service *EscrowKeyService) InstallFirstForEditor(ctx context.Context, tx pgx.Tx, prepared *PreparedEscrowKey, session auth.Session) (bool, error) {
	actor, sid, err := auth.OperationIdentity(session)
	if err != nil {
		return false, err
	}
	if session.AgentGrant == nil {
		return service.InstallFirst(ctx, tx, prepared, actor, sid)
	}
	ctx = audit.WithAgentUse(ctx, session.AgentGrant.UseID)
	return service.installFirst(ctx, tx, prepared, actor, func() error {
		return auth.RequireAgentOwnerGrant(ctx, tx, session, authz.OperationsCreate, true)
	})
}

func (service *EscrowKeyService) installFirst(ctx context.Context, tx pgx.Tx, prepared *PreparedEscrowKey, actor uuid.UUID, recheckEscrowOwner func() error) (bool, error) {
	if service == nil || tx == nil || prepared == nil || prepared.certificate.Epoch != 1 || actor == uuid.Nil {
		return false, errors.New("escrow key installation is invalid")
	}
	if err := recheckEscrowOwner(); err != nil {
		return false, err
	}
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, escrowKeyLock); err != nil {
		return false, err
	}
	if _, err := readActiveCertificate(ctx, tx); err == nil {
		return false, nil
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return false, err
	}
	next, err := filevaultdb.New(tx).NextMDMFileVaultEscrowEpoch(ctx)
	if err != nil {
		return false, err
	}
	if next != 1 {
		return false, errors.New("escrow key active epoch invariant failed")
	}
	// Authority locks precede the resource lock, but cannot stop time. Sample
	// authority again after the advisory/read waits, before installing the key.
	if err = recheckEscrowOwner(); err != nil {
		return false, err
	}
	if err = insertPrepared(ctx, tx, prepared); err != nil {
		return false, err
	}
	// Inserts can wait too (relation, uniqueness or FK locks). Refuse the
	// transaction if authority expired during the write, before its audit.
	if err = recheckEscrowOwner(); err != nil {
		return false, err
	}
	var event uuid.UUID
	if err = tx.QueryRow(ctx, `INSERT INTO audit_events(event_type,actor_user_id,occurred_at,data) VALUES('mdm.filevault.escrow-key-created',$1,clock_timestamp(),jsonb_build_object('schemaVersion',1,'epoch',$2::bigint)) RETURNING id`, actor, prepared.certificate.Epoch).Scan(&event); err != nil {
		return false, err
	}
	if err = audit.LinkAgentEvent(ctx, tx, event); err != nil {
		return false, err
	}
	if err = recheckEscrowOwner(); err != nil {
		return false, err
	}
	return true, nil
}

func (service *EscrowKeyService) prepare(ctx context.Context, epoch int64) (*PreparedEscrowKey, error) {
	der, privateDER, err := generateCertificate(rand.Reader, epoch, time.Now())
	if err != nil {
		return nil, err
	}
	defer clear(privateDER)
	id := uuid.New()
	sealed, err := service.manager.SealMDMFileVaultEscrowKey(ctx, id.String(), privateDER)
	if err != nil {
		return nil, err
	}
	if sealed.DEKGeneration != 1 || sealed.AADVersion != 1 {
		clear(sealed.Ciphertext)
		return nil, errors.New("escrow key envelope version is invalid")
	}
	return &PreparedEscrowKey{
		certificate: EscrowCertificate{ID: id, Epoch: epoch, DER: der, Digest: certificateDigest(der)},
		sealed:      sealed,
	}, nil
}

func insertPrepared(ctx context.Context, tx pgx.Tx, prepared *PreparedEscrowKey) error {
	certificate := prepared.certificate
	return filevaultdb.New(tx).InsertMDMFileVaultEscrowKey(ctx, filevaultdb.InsertMDMFileVaultEscrowKeyParams{
		ID: pgtype.UUID{Bytes: certificate.ID, Valid: true}, Epoch: certificate.Epoch,
		CertificateDer: certificate.DER, CertificateDigest: certificate.Digest[:],
		DekGeneration: 1, AadVersion: 1,
		KeyNonce: prepared.sealed.Nonce, KeyCiphertext: prepared.sealed.Ciphertext, KeyTag: prepared.sealed.Tag,
	})
}

func readActiveCertificate(ctx context.Context, tx pgx.Tx) (EscrowCertificate, error) {
	row, err := filevaultdb.New(tx).GetActiveMDMFileVaultEscrowKey(ctx)
	if err != nil {
		return EscrowCertificate{}, err
	}
	if !row.ID.Valid || len(row.CertificateDigest) != 32 || certificateDigest(row.CertificateDer) != digestToArray(row.CertificateDigest) {
		return EscrowCertificate{}, errors.New("escrow certificate digest mismatch")
	}
	result := EscrowCertificate{ID: uuid.UUID(row.ID.Bytes), Epoch: row.Epoch, DER: row.CertificateDer}
	copy(result.Digest[:], row.CertificateDigest)
	return result, nil
}
func digestToArray(value []byte) (out [32]byte) { copy(out[:], value); return }

// withPrivateKey limits private-key use to this package's ingestion and rotation code.
func (service *EscrowKeyService) withPrivateKey(ctx context.Context, tx pgx.Tx, id uuid.UUID, use func(*rsa.PrivateKey) error) error {
	if service == nil || tx == nil || id == uuid.Nil || use == nil {
		return errors.New("escrow key access is invalid")
	}
	row, err := filevaultdb.New(tx).GetMDMFileVaultEscrowKeyPrivateMaterial(ctx, pgtype.UUID{Bytes: id, Valid: true})
	if err != nil {
		return err
	}
	if row.DekGeneration != 1 || row.AadVersion != 1 {
		return errors.New("escrow key envelope version is invalid")
	}
	sealed := brewcrypto.SealedFileVaultSecret{
		DEKGeneration: 1, AADVersion: 1,
		Nonce: row.KeyNonce, Ciphertext: row.KeyCiphertext, Tag: row.KeyTag,
	}
	defer clear(sealed.Ciphertext)
	der, err := service.manager.OpenMDMFileVaultEscrowKey(ctx, id.String(), sealed)
	if err != nil {
		return err
	}
	defer clear(der)
	parsed, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return errors.New("escrow key parse failed")
	}
	key, ok := parsed.(*rsa.PrivateKey)
	if !ok || key.N.BitLen() != 2048 {
		return errors.New("escrow key type is invalid")
	}
	return use(key)
}
