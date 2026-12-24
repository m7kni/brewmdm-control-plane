package servicecert

import (
	"context"
	"crypto/x509"
	"net/http"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrol"
)

func (settings Settings) builtInPath() string {
	if settings.IssuerProtocol() == IssuerACME {
		return enrol.ServiceACMEPath + "directory"
	}
	return ServiceSCEPPath
}

// ServeACME handles service orders on the device origin with the service CA.
func (ca *BuiltInCA) ServeACME(w http.ResponseWriter, r *http.Request) {
	if ca == nil || ca.acme == nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	ca.acme.ServeHTTP(w, r)
}

// The order transaction also consumes the delivery token and records the
// exact signed leaf. The ACME server has already matched the CSR to the
// attested key. Match the serial to the current device under its scope lock.
func (ca *BuiltInCA) issueACME(ctx context.Context, tx pgx.Tx, digest []byte, serial string, csr *x509.CertificateRequest) (*x509.Certificate, *x509.Certificate, error) {
	var id uuid.UUID
	if err := tx.QueryRow(ctx, `SELECT id FROM mdm_service_ca_issuers WHERE state='active'`).Scan(&id); err != nil {
		return nil, nil, ErrUnavailable
	}
	authority, err := ca.authority(ctx, tx, id)
	if err != nil {
		return nil, nil, err
	}
	leaf, err := ca.issueServiceLeaf(ctx, tx, id, authority, csr, digest, IssuerACME, serial)
	if err != nil {
		return nil, nil, err
	}
	return leaf, authority.Issuer, nil
}
