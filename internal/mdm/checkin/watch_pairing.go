package checkin

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
	"github.com/micromdm/nanomdm/mdm"
	"github.com/micromdm/plist"
)

const watchPairingTokenService = "com.apple.watch.pairing"

type watchPairingTokenServiceHandler interface {
	GetWatchPairingTokenWithCertificate(context.Context, *x509.Certificate, *mdm.GetToken) ([]byte, error)
}

// WithWatchEnrollmentURL binds Watch pairing to the instance's enrollment URL.
func (service *PostgresService) WithWatchEnrollmentURL(enrollmentURL string) {
	service.watchEnrollmentURL = enrollmentURL
}

// GetWatchPairingTokenWithCertificate claims a pending Watch challenge for the
// signed iPhone. The iPhone's authority and generation are checked inside the
// transaction before the pairing token leaves the server.
func (service *PostgresService) GetWatchPairingTokenWithCertificate(ctx context.Context, certificate *x509.Certificate, message *mdm.GetToken) ([]byte, error) {
	if service.pool == nil || service.watchEnrollmentURL == "" || certificate == nil || message == nil || message.TokenServiceType != watchPairingTokenService {
		return nil, ErrUnauthenticated
	}
	channel, err := mdmboundary.ResolveEnrolmentChannel(&message.Enrollment)
	if err != nil || channel.Type != "device" || channel.UserChannelID != "" || message.UserShortName != "" {
		return nil, ErrUnauthenticated
	}
	params := message.TokenParameters
	if params == nil || params.PhoneUDID != channel.DeviceChannelID || params.WatchUDID == "" || params.WatchUDID == params.PhoneUDID {
		return nil, ErrUnauthenticated
	}
	securityToken, err := uuid.Parse(params.SecurityToken)
	if err != nil || securityToken == uuid.Nil || !strings.EqualFold(params.SecurityToken, securityToken.String()) {
		return nil, ErrUnauthenticated
	}
	securityDigest := sha256.Sum256([]byte(securityToken.String()))
	certDigest := sha256.Sum256(certificate.Raw)
	var response []byte
	err = pgx.BeginTxFunc(ctx, service.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		plan := mdmboundary.TargetMutationPlan{DeviceChannelIDs: []string{channel.DeviceChannelID}, CertificateSHA256: [][]byte{certDigest[:]}, RequireIssuedIdentity: true}
		if _, err := mdmboundary.LockTargetMutationScope(ctx, tx, plan); err != nil {
			if errors.Is(err, mdmboundary.ErrEnrolmentRetired) {
				return ErrUnauthenticated
			}
			return err
		}
		q := mdmdb.New(tx)
		phone, err := q.GetMDMEnrolmentForCertificate(ctx, mdmdb.GetMDMEnrolmentForCertificateParams{
			NormalisedID: channel.NormalisedID, CertificateSha256: certDigest[:],
		})
		if err != nil {
			return err
		}
		signer := mdmdb.GetMDMDeclarationStatusSignerParams{
			EnrolmentID: phone, NormalisedID: channel.NormalisedID, DeviceChannelID: channel.DeviceChannelID,
			EnrolmentType: channel.Type, CertificateSha256: certDigest[:], CertificateDer: certificate.Raw, RequireIssuedIdentity: true,
		}
		if _, err := q.GetMDMDeclarationStatusSigner(ctx, signer); err != nil {
			return err
		}
		phoneID := uuid.UUID(phone.Bytes)
		eligible, err := declarative.WatchPhoneEligible(ctx, tx, phoneID, service.watchEnrollmentURL)
		if err != nil {
			return err
		}
		if !eligible {
			return ErrUnauthenticated
		}
		generation, err := mdmboundary.ReadAuthenticationGeneration(ctx, tx, channel.DeviceChannelID)
		if err != nil {
			return err
		}
		if !generation.Valid || uuid.UUID(generation.Bytes) == uuid.Nil {
			return ErrUnauthenticated
		}
		token, err := uuid.NewRandom()
		if err != nil {
			return err
		}
		wireToken, err := token.MarshalText()
		if err != nil {
			return err
		}
		defer clear(wireToken)
		digest := sha256.Sum256(wireToken)
		updated, err := tx.Exec(ctx, `UPDATE mdm_watch_pairings
			SET phone_id=$1, phone_generation=$2, pairing_sha256=$3
			WHERE security_sha256=$4 AND watch_udid=$5 AND expires_at>clock_timestamp() AND pairing_sha256 IS NULL`,
			phoneID, generation, digest[:], securityDigest[:], params.WatchUDID)
		if err != nil {
			return err
		}
		if updated.RowsAffected() != 1 {
			return ErrUnauthenticated
		}
		response, err = plist.Marshal(&mdm.GetTokenResponse{TokenData: wireToken})
		if err != nil {
			return err
		}
		_, err = q.GetMDMDeclarationStatusSigner(ctx, signer)
		return err
	})
	if err != nil {
		clear(response)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrUnauthenticated
		}
		return nil, err
	}
	return response, nil
}
