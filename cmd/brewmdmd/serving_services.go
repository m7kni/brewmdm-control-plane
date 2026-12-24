package main

import (
	"context"
	"crypto/rand"
	"errors"
	"net/http"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/email"
	"github.com/m7kni/brewmdm-control-plane/internal/endpointsecret"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/packagebucket"
	"github.com/m7kni/brewmdm-control-plane/internal/quota"
	"github.com/m7kni/brewmdm-control-plane/internal/retention"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
)

type servingServices struct {
	oidcOnlyServices
	retention            *retention.RuntimePolicyHTTPConfig
	endpointSecrets      *httpapi.EndpointSecretRoutesConfig
	secretService        *endpointsecret.Service
	endpointSecretCipher endpointsecret.Cipher
	emailIdentityCustody *brewcrypto.InstanceDEKManager
	mdmCustody           *brewcrypto.InstanceDEKManager
	mdmCipherFactory     *brewcrypto.TxCipherFactory
	intuneRuntime        intuneRuntime
	emailSender          email.Sender
	emailConfig          email.Config
	outboundMail         *runtimesettings.OutboundMail
	packageStorage       *runtimesettings.PackageStorage
	packageBucket        *packagebucket.Connection // nil where the packages stay in the directories
	gitCredential        *runtimesettings.GitCredential
}

func newServingServices(ctx context.Context, pool *pgxpool.Pool, processConfig config.Config, startup servingAuthentication, sessions *auth.Store, appender audit.Appender, quotaMaintenance *quota.Controller, providerHTTP *http.Client, newMailSender func(email.Config) (email.Sender, error)) (servingServices, error) {
	if pool == nil || sessions == nil || appender == nil || quotaMaintenance == nil || providerHTTP == nil || newMailSender == nil {
		return servingServices{}, errors.New("serving dependencies are unavailable")
	}
	var instanceID uuid.UUID
	if err := pool.QueryRow(ctx, `SELECT instance_id FROM brewmdm_instance_identity WHERE singleton`).Scan(&instanceID); err != nil || instanceID == uuid.Nil {
		return servingServices{}, errors.New("instance identity is unavailable")
	}
	dekWrappingKey := processConfig.DEKWrappingKey()
	defer clear(dekWrappingKey)
	previousVersion, previousMaterial, hasPrevious := processConfig.PreviousDEKWrappingKey()
	defer clear(previousMaterial)
	historicalKeys := make([]brewcrypto.WrappingKey, 0, 1)
	if hasPrevious {
		historicalKeys = append(historicalKeys, brewcrypto.WrappingKey{Version: previousVersion, Material: previousMaterial})
	}
	dekCustody, err := brewcrypto.NewStaticKeyCustody(brewcrypto.WrappingKey{
		Version: processConfig.DEKWrappingKeyVersion, Material: dekWrappingKey,
	}, historicalKeys...)
	if err != nil {
		return servingServices{}, err
	}
	mdmCipherFactory, err := brewcrypto.NewTxCipherFactory(instanceID.String(), dekCustody)
	if err != nil {
		return servingServices{}, err
	}
	dekManager, err := brewcrypto.NewInstanceDEKManager(instanceID.String(), brewcrypto.NewEnvelopeStore(pool), dekCustody, rand.Reader)
	if err != nil {
		return servingServices{}, err
	}
	currentKey, err := prepareInstanceEnvelope(ctx, dekManager)
	if err != nil {
		return servingServices{}, err
	}
	if !currentKey {
		obs.Logger(ctx).InfoContext(ctx, "the instance key envelope keeps its stored wrapping key until every live control plane node holds the new one")
	}
	endpointSecretCipher, err := endpointsecret.NewCustodyCipher(dekManager)
	if err != nil {
		return servingServices{}, err
	}
	mail, mailConfig, emailSender, err := runtimesettings.LoadOutboundMail(ctx, pool, endpointSecretCipher, newMailSender)
	if err != nil {
		return servingServices{}, err
	}
	packageStorage, packageBucket, err := runtimesettings.LoadPackageStorage(ctx, pool, endpointSecretCipher)
	if err != nil {
		return servingServices{}, err
	}
	endpointSecretService, err := endpointsecret.NewService(pool, endpointSecretCipher, endpointsecret.PostgresSessionAuthorizer{})
	if err != nil {
		return servingServices{}, err
	}
	endpointSecretRoutes := &httpapi.EndpointSecretRoutesConfig{
		Sessions: sessions, Owner: endpointSecretService, Agent: endpointSecretService,
		AgentAuthority: httpapi.NewAgentSessionAuthorizer(pool), ExpectedOrigin: processConfig.PublicOrigin,
	}
	runtimePolicy := retention.NewRuntimePolicyService(pool, retentionAuditAppender{appender: appender})
	if err := runtimePolicy.Ensure(ctx); err != nil {
		return servingServices{}, err
	}
	retentionHTTP := &retention.RuntimePolicyHTTPConfig{
		Sessions: retentionHTTPSessions{store: sessions}, Policy: runtimePolicy, ExpectedOrigin: processConfig.PublicOrigin,
	}
	intune, err := composeIntuneRuntime(ctx, pool, endpointSecretCipher, appender, providerHTTP)
	if err != nil {
		return servingServices{}, err
	}

	human, err := newOIDCOnlyServices(ctx, oidcOnlyDependencies{
		pool: pool, process: processConfig, trust: startup.trust, mailQuotaKey: startup.mailQuota,
		instanceID: instanceID, identities: dekManager, contactCipher: mdmCipherFactory, sessions: sessions,
		appender: appender, emailSender: emailSender, emailConfig: mailConfig, providerHTTP: providerHTTP,
		quotaMaintenance: quotaMaintenance, retentionPolicy: runtimePolicy,
		externalMetadataTask: intune.task, externalMetadataSchedule: intune.schedule,
	})
	if err != nil {
		return servingServices{}, err
	}
	return servingServices{
		oidcOnlyServices: human, retention: retentionHTTP, endpointSecrets: endpointSecretRoutes,
		secretService: endpointSecretService, endpointSecretCipher: endpointSecretCipher,
		emailIdentityCustody: dekManager, mdmCustody: dekManager, mdmCipherFactory: mdmCipherFactory,
		intuneRuntime: intune, emailSender: emailSender, emailConfig: mailConfig, outboundMail: mail,
		packageStorage: packageStorage, packageBucket: packageBucket,
		gitCredential: runtimesettings.NewGitCredential(pool, endpointSecretCipher),
	}, nil
}
