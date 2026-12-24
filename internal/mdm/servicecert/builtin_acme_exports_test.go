package servicecert

import (
	"crypto/x509"

	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrol"
)

// UseFixtureACMEAttestationRoot replaces the pinned root for package tests.
func (ca *BuiltInCA) UseFixtureACMEAttestationRoot(custody *brewcrypto.InstanceDEKManager, root *x509.Certificate) error {
	issuer, err := enrol.NewServiceACMEIssuerWithAttestationRoot(ca.deviceOrigin, ca.pool, custody, ca.issueACME, root)
	if err == nil {
		ca.acme = issuer
	}
	return err
}
