package main

import (
	"crypto/x509"
	"errors"

	"github.com/jackc/pgx/v5/pgxpool"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrol"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrolissuer"
	"github.com/m7kni/brewmdm-control-plane/internal/notification"
)

// The instance DEK manager seals an external issuer's connection, its URL and
// CA challenge, under a purpose of its own (#4355).
var _ enrolissuer.Custody = (*brewcrypto.InstanceDEKManager)(nil)

var _ httpapi.OwnerEnrolmentIssuerService = (*enrolissuer.Service)(nil)

// newMDMEnrolmentIssuerService makes no outbound call and no database read.
func newMDMEnrolmentIssuerService(process config.Config, pool *pgxpool.Pool, custody *brewcrypto.InstanceDEKManager) (*enrolissuer.Service, error) {
	if process.MDM == nil || pool == nil || custody == nil {
		return nil, errors.New("MDM enrolment issuer storage unavailable")
	}
	limits, err := adminapi.EnrolmentIssuerLimitsV1()
	if err != nil {
		return nil, err
	}
	publisher, err := notification.NewPublisher(pool)
	if err != nil {
		return nil, err
	}
	store, err := enrolissuer.NewPostgresStore(pool, publisher, limits)
	if err != nil {
		return nil, err
	}
	origins := []string{process.PublicOrigin, process.MDMDeviceOrigin()}
	if process.MDM.AssetOrigin != "" {
		origins = append(origins, process.MDM.AssetOrigin)
	}
	return enrolissuer.New(enrolissuer.Config{Store: store, Custody: custody, Limits: limits, OwnOrigins: origins})
}

// The external enrolment issuer exists whenever MDM is configured. Nothing
// changes until an Owner activates one in the console.
func newMDMEnrolmentIssuerRuntime(process config.Config, pool *pgxpool.Pool, custody *brewcrypto.InstanceDEKManager, sessions httpapi.OwnerEnrollmentSessions) (*httpapi.OwnerEnrolmentIssuerRoutesConfig, error) {
	if process.MDM == nil {
		return nil, nil
	}
	if sessions == nil {
		return nil, errors.New("MDM enrolment issuer sessions unavailable")
	}
	service, err := newMDMEnrolmentIssuerService(process, pool, custody)
	if err != nil {
		return nil, err
	}
	limits, err := adminapi.EnrolmentIssuerLimitsV1()
	if err != nil {
		return nil, err
	}
	return &httpapi.OwnerEnrolmentIssuerRoutesConfig{Sessions: sessions, Service: service, ExpectedOrigin: process.PublicOrigin, Limits: limits}, nil
}

// describeBuiltInCA lets the issuer status describe the CA this server loaded.
// Without device handlers there is none, and the status leaves it out.
func describeBuiltInCA(routes *httpapi.OwnerEnrolmentIssuerRoutesConfig, protocol *httpapi.MDMRoutesConfig) {
	if routes != nil {
		routes.BuiltInChain = builtInCAChain(protocol)
	}
}

// builtInCAChain is the public hierarchy of the CA this server loaded, issuing
// certificate first and root last, or nothing when it loaded none.
func builtInCAChain(protocol *httpapi.MDMRoutesConfig) []*x509.Certificate {
	if protocol == nil {
		return nil
	}
	handler, ok := protocol.SCEP.(*mdmSCEPHandler)
	if !ok || handler == nil || handler.authority == nil {
		return nil
	}
	return handler.authority.SigningChain()
}

// bindExternalEnrolmentIssuer makes every later profile reservation in this
// process ask for the active external issuer, and answers the relay that the
// SCEP endpoint sends those requests through.
func bindExternalEnrolmentIssuer(process config.Config, pool *pgxpool.Pool, custody *brewcrypto.InstanceDEKManager, identities *enrol.PostgresIdentityStore) (*enrolissuer.Relay, error) {
	service, err := newMDMEnrolmentIssuerService(process, pool, custody)
	if err != nil {
		return nil, err
	}
	relay, err := service.Relay(identities)
	if err != nil {
		return nil, err
	}
	enrol.BindExternalReserver(relay)
	return relay, nil
}
