package credentialalarm

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/notification"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// The two certificate authorities an enrolment identity can come from.
const (
	chainBuiltIn  = "built-in"
	chainExternal = "external"
)

type chainCertificate struct {
	authority   string
	certificate *x509.Certificate
}

// ReportEnrolmentChainExpiry warns about the certificates above every device
// identity: each one in the built-in CA's hierarchy, root included, and each
// one in the chain an Owner uploaded for their own CA while it is active. When
// one of them ends, new identities and renewals stop. It uses the threshold
// and the event of device certificates, and gives one alert per certificate.
// builtIn is empty when this server loaded no built-in CA.
func ReportEnrolmentChainExpiry(ctx context.Context, pool *pgxpool.Pool, settings *runtimesettings.Store, threshold runtimesettings.FleetCertificateExpiryThreshold, builtIn []*x509.Certificate, publisher Publisher) (int, error) {
	if pool == nil || settings == nil || publisher == nil {
		return 0, ErrInvalid
	}
	count := 0
	err := store.WithTx(ctx, pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		count = 0
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		_, window, err := threshold.Read(ctx, settings, tx)
		if err != nil {
			return err
		}
		chain := make([]chainCertificate, 0, len(builtIn))
		for _, certificate := range builtIn {
			if certificate == nil {
				return ErrInvalid
			}
			chain = append(chain, chainCertificate{chainBuiltIn, certificate})
		}
		external, err := activeExternalChain(ctx, tx)
		if err != nil {
			return err
		}
		for _, link := range append(chain, external...) {
			if link.certificate.NotAfter.After(now.Add(window)) {
				continue
			}
			transition := "expiring"
			if !link.certificate.NotAfter.After(now) {
				transition = "expired"
			}
			digest := sha256.Sum256(link.certificate.Raw)
			var id uuid.UUID
			err := tx.QueryRow(ctx, `INSERT INTO mdm_enrolment_chain_expiry_alarms(certificate_sha256,authority,subject,expires_at,transition,recorded_at)
VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT (certificate_sha256) DO NOTHING RETURNING id`, digest[:], link.authority, link.certificate.Subject.String(), link.certificate.NotAfter, transition, now).Scan(&id)
			if errors.Is(err, pgx.ErrNoRows) {
				continue
			}
			if err != nil {
				return err
			}
			if err := publisher.PublishInTx(ctx, tx, notification.MDMDeviceCertificateExpiry, id.String()); err != nil {
				return err
			}
			count++
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return count, nil
}

// activeExternalChain is the chain an Owner uploaded for the active external
// issuer, or nothing while the built-in CA issues every identity.
func activeExternalChain(ctx context.Context, tx pgx.Tx) ([]chainCertificate, error) {
	var anchor []byte
	var intermediates [][]byte
	err := tx.QueryRow(ctx, `SELECT trust_anchor_der,intermediates_der FROM mdm_enrolment_issuers WHERE state='active'`).Scan(&anchor, &intermediates)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	chain := make([]chainCertificate, 0, len(intermediates)+1)
	for _, der := range append([][]byte{anchor}, intermediates...) {
		certificate, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, ErrInvalid
		}
		chain = append(chain, chainCertificate{chainExternal, certificate})
	}
	return chain, nil
}
