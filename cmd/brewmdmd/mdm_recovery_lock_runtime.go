package main

import (
	"errors"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/recoverylock"
)

// Recovery Lock custody exists whenever MDM is configured: the Owner routes,
// and the delivery-time SetRecoveryLock and VerifyRecoveryLock materialiser
// and result observer. Passwords seal and open through the same instance DEK
// custody as device escrow.
func newMDMRecoveryLockRuntime(process config.Config, pool *pgxpool.Pool, custody *brewcrypto.InstanceDEKManager, sessions httpapi.OwnerEnrollmentSessions) (*httpapi.MDMRecoveryLockRoutesConfig, *recoverylock.Service, error) {
	if process.MDM == nil {
		return nil, nil, nil
	}
	if pool == nil || custody == nil || sessions == nil {
		return nil, nil, errors.New("MDM Recovery Lock storage unavailable")
	}
	service := recoverylock.NewService(pool, custody, audit.NewPostgresAppender())
	return &httpapi.MDMRecoveryLockRoutesConfig{Sessions: sessions, Service: service, ExpectedOrigin: process.PublicOrigin}, service, nil
}
