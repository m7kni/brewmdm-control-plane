package enrol

import (
	"bytes"
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
)

// PrepareAccountDrivenPush resolves the current public push certificate before
// the profile issuer holds a connection for its transaction.
func PrepareAccountDrivenPush(ctx context.Context, pool *pgxpool.Pool, manager *brewcrypto.InstanceDEKManager) (*PreparedADEPushInputs, error) {
	return prepareCurrentADEPushInputs(ctx, pool, manager, "")
}

// AccountDrivenIssuer signs a profile for a verified, matched account. Push
// holds the request's prepared push inputs. A caller with a separately held
// push identity supplies its public certificate in Profile.
type AccountDrivenIssuer struct {
	Profile Config
	Signer  ProfileSigner
	Push    *PreparedADEPushInputs
	// Organization may derive display text without accessing the pool while
	// the transaction is held. Otherwise set the text in Profile before Issue.
	Organization func(context.Context) string
	// RequiredAppID names the App Store ID of the management app the device
	// must install as part of enrolment (RequiredAppIDForMDM). It applies to an
	// iPhone or iPad only; a Mac profile never carries the key. Zero names no
	// app. Like Organization, it must not access the pool while the transaction
	// is held; otherwise set Profile.RequiredAppIDForMDM before Issue.
	RequiredAppID func(context.Context) int
}

// Issue creates the SCEP challenge and rights in the caller's transaction.
// The caller must record the account and spend its grant in that transaction,
// then commit successfully before delivering the profile. Errors require rollback.
func (issuer AccountDrivenIssuer) Issue(ctx context.Context, tx pgx.Tx, family, mode, account string) ([]byte, [32]byte, int64, error) {
	if tx == nil || issuer.Signer == nil || account == "" {
		return nil, [32]byte{}, 0, ErrIdentityRefused
	}
	variant, ok := accountDrivenVariant(family, mode)
	if !ok {
		return nil, [32]byte{}, 0, ErrIdentityRefused
	}
	config := issuer.Profile
	config.Variant = variant
	config.Identifier = ProfileIdentifier
	config.AssignedManagedAppleID = account
	config.ProfileUUID, config.MDMUUID, config.SCEPUUID = uuid.NewString(), uuid.NewString(), uuid.NewString()
	if issuer.Organization != nil {
		config.Organization = issuer.Organization(ctx)
	}
	if issuer.RequiredAppID != nil {
		config.RequiredAppIDForMDM = issuer.RequiredAppID(ctx)
	}
	// Apple's schema has no such key on macOS, and a negative ID is no ID.
	if variant.Platform != PlatformIOS || config.RequiredAppIDForMDM < 0 {
		config.RequiredAppIDForMDM = 0
	}
	if issuer.Push != nil {
		if err := issuer.Push.compare(ctx, tx, true); err != nil {
			return nil, [32]byte{}, 0, ErrIdentityServiceUnavailable
		}
		config.PushCertificate = issuer.Push.leaf
	}
	var now time.Time
	if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil || !issuerPushCurrent(config.PushCertificate, now) {
		return nil, [32]byte{}, 0, ErrIdentityServiceUnavailable
	}
	rights := AccessRights
	fixed := variant.Mode == ModeBYOD
	if fixed {
		rights = 0
	}
	issuance, challenge, err := reserveProfileIssuance(ctx, tx, rights, now, "scep", fixed)
	if err != nil {
		return nil, [32]byte{}, 0, ErrIdentityServiceUnavailable
	}
	config.Issuance = issuance
	profile, err := signedAccountDrivenProfile(ctx, config, issuer.Signer, now)
	if err != nil {
		return nil, [32]byte{}, 0, err
	}
	if !fixed {
		// Proactive InstallProfile renewal needs Device Enrolment rights.
		// SCEP certificate renewal can preserve either kind's existing lineage.
		if err := RetainRenewalProfile(ctx, tx, challenge, config); err != nil {
			clear(profile)
			return nil, [32]byte{}, 0, ErrIdentityServiceUnavailable
		}
	}
	return profile, challenge, int64(rights), nil
}

func signedAccountDrivenProfile(ctx context.Context, config Config, signer ProfileSigner, now time.Time) ([]byte, error) {
	topic, err := config.validate()
	if err != nil {
		return nil, ErrIdentityServiceUnavailable
	}
	expected, err := marshalPlist(profileDictionary(config, mdmPayloadEntries(config, topic)))
	if err != nil {
		return nil, ErrIdentityServiceUnavailable
	}
	defer clear(expected)
	profile, err := Generate(ctx, config, signer)
	defer clear(profile.Payload)
	defer clear(profile.Signed)
	if err != nil || !bytes.Equal(profile.Payload, expected) || !VerifyProfile(profile, config.SigningChain, now) {
		return nil, ErrIdentityServiceUnavailable
	}
	return bytes.Clone(profile.Signed), nil
}

func accountDrivenVariant(family, mode string) (Variant, bool) {
	var variant Variant
	switch family {
	case "Mac":
		variant.Platform = PlatformMacOS
	case "iPhone", "iPad":
		variant.Platform = PlatformIOS
	default:
		return Variant{}, false
	}
	switch mode {
	case "ADDE":
		variant.Mode = ModeADDE
	case "BYOD":
		variant.Mode = ModeBYOD
	default:
		return Variant{}, false
	}
	return variant, true
}
