package command

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/customattribute"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
	"github.com/micromdm/nanomdm/mdm"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
)

// Earlier Connect authorization is not a mutation lease. Complete the common
// target prefix before queue/result locks, then re-prove lifecycle authority.
func lockActiveLifecycleEnrolment(ctx context.Context, tx pgx.Tx, id uuid.UUID) (*mdmboundary.TargetMutationScope, error) {
	scope, err := mdmboundary.LockTargetMutationScope(ctx, tx, mdmboundary.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{id}})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrUnauthenticated
	}
	if err != nil {
		return nil, err
	}
	var channel string
	err = tx.QueryRow(ctx, `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1 AND enabled AND NOT checked_out`, id).Scan(&channel)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrUnauthenticated
	}
	if err != nil {
		return nil, err
	}
	if err = mdmboundary.RequireActiveDeviceChannel(ctx, tx, channel); err != nil {
		if errors.Is(err, mdmboundary.ErrEnrolmentRetired) {
			return nil, ErrUnauthenticated
		}
		return nil, err
	}
	return scope, nil
}

// connectSigner owns the exact verified DER and resolved channel through retries.
// Existing conflicting identity rows are refused even in fixture mode.
type connectSigner struct {
	certificate *x509.Certificate
	channel     mdmboundary.EnrolmentChannel
	digest      [32]byte
}

func newConnectSigner(certificate *x509.Certificate, enrollment *mdm.Enrollment) (*connectSigner, error) {
	if certificate == nil || enrollment == nil {
		return nil, ErrUnauthenticated
	}
	der := append([]byte(nil), certificate.Raw...)
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, ErrUnauthenticated
	}
	channel, err := mdmboundary.ResolveEnrolmentChannel(enrollment)
	if err != nil {
		return nil, ErrUnauthenticated
	}
	return &connectSigner{certificate: parsed, channel: channel, digest: sha256.Sum256(der)}, nil
}

func (queue *PostgresQueue) proveConnectSigner(ctx context.Context, tx pgx.Tx, id uuid.UUID, signer *connectSigner) error {
	if signer == nil {
		return nil
	}
	now := queue.now()
	if now.Before(signer.certificate.NotBefore) || !now.Before(signer.certificate.NotAfter) {
		return ErrUnauthenticated
	}
	user := pgtype.Text{String: signer.channel.UserChannelID, Valid: signer.channel.UserChannelID != ""}
	_, err := mdmdb.New(tx).GetMDMCheckOutSigner(ctx, mdmdb.GetMDMCheckOutSignerParams{
		EnrolmentID: pgconv.UUID(id), NormalisedID: signer.channel.NormalisedID,
		DeviceChannelID: signer.channel.DeviceChannelID, UserChannelID: user,
		EnrolmentType: signer.channel.Type, CertificateSha256: signer.digest[:],
		CertificateDer: signer.certificate.Raw, RequireIssuedIdentity: queue.requireIssuedIdentity,
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrUnauthenticated
	}
	return err
}

func (queue *PostgresQueue) confirmConnect(ctx context.Context, tx pgx.Tx, id uuid.UUID, signer *connectSigner, publication *customattribute.PublicationRead) error {
	if err := queue.proveConnectSigner(ctx, tx, id, signer); err != nil {
		return err
	}
	return publication.Confirm(ctx, tx)
}
