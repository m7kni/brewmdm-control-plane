package onboarding

import (
	"context"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

// Status is recorded public metadata, not custody, APNs or account verification.
// Pending is orthogonal to a current certificate (including during renewal).
type Status struct {
	ReadAt      time.Time          `json:"readAt"`
	Certificate *CertificateStatus `json:"certificate"`
	Pending     bool               `json:"pending"`
	Readiness   *Readiness         `json:"readiness,omitempty"`
}

// Readiness describes local prerequisites, not Apple account or network verification.
// Signing is needed to obtain or renew the certificate, not to use it.
type Readiness struct {
	AssetOriginConfigured      bool `json:"assetOriginConfigured"`
	HostedAssetKeyLoaded       bool `json:"hostedAssetKeyLoaded"`
	SCEPAuthorityReady         bool `json:"scepAuthorityReady"`
	SigningCredentialAvailable bool `json:"signingCredentialAvailable"`
	PushCredentialReady        bool `json:"pushCredentialReady"`
}

type CertificateStatus struct {
	Status      string    `json:"status"`
	Topic       string    `json:"topic"`
	ExpiresAt   time.Time `json:"expiresAt"`
	AccountHint *string   `json:"accountHint"`
}

// Status reads one public snapshot without acquiring ceremony locks or opening
// material. The caller retains fresh Owner authority for the entire transaction.
func (repository *PostgresRepository) Status(ctx context.Context) (Status, error) {
	rows, err := mdmdb.New(repository.tx).ReadMDMPushOnboardingStatus(ctx)
	if err != nil {
		return Status{}, ErrUnavailable
	}
	return projectStatus(rows)
}

func projectStatus(rows []mdmdb.ReadMDMPushOnboardingStatusRow) (Status, error) {
	if len(rows) != 1 {
		return Status{}, ErrUnavailable
	}
	row := rows[0]
	if !finiteStatusTime(row.ReadAt) || row.CurrentCount < 0 || row.CurrentCount > 1 || row.PendingCount < 0 || row.PendingCount > 1 {
		return Status{}, ErrUnavailable
	}
	result := Status{ReadAt: row.ReadAt.Time.UTC(), Pending: row.PendingCount == 1}
	if row.CurrentCount == 0 {
		if row.PushTopic.Valid || row.ExpiresAt.Valid || row.AccountHint.Valid {
			return Status{}, ErrUnavailable
		}
		return result, nil
	}
	if !row.PushTopic.Valid || !strings.HasPrefix(row.PushTopic.String, "com.apple.mgmt.") || !finiteStatusTime(row.ExpiresAt) {
		return Status{}, ErrUnavailable
	}
	certificate := &CertificateStatus{Status: "expired", Topic: row.PushTopic.String, ExpiresAt: row.ExpiresAt.Time.UTC()}
	if certificate.ExpiresAt.After(result.ReadAt) {
		certificate.Status = "active"
	}
	if row.AccountHint.Valid {
		if !validAccountHint(row.AccountHint.String) {
			return Status{}, ErrUnavailable
		}
		hint := row.AccountHint.String
		certificate.AccountHint = &hint
	}
	result.Certificate = certificate
	return result, nil
}

func finiteStatusTime(value pgtype.Timestamptz) bool {
	return value.Valid && value.InfinityModifier == pgtype.Finite && !value.Time.IsZero() && value.Time.Year() >= 1 && value.Time.Year() <= 9999
}
