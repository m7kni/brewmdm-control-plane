package enrol

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
)

// ReserveProfileIssuance keeps the challenge opaque and joins the caller's
// transaction. issuedAt must be a fresh database clock reading obtained after
// authority and custody locks. The caller owns commit and secret delivery.
func ReserveProfileIssuance(ctx context.Context, tx pgx.Tx, rights int, issuedAt time.Time) (ProfileIssuance, [32]byte, error) {
	return ReserveProfileIssuanceForProtocol(ctx, tx, rights, issuedAt, "scep")
}

func ReserveDeviceProfile(ctx context.Context, tx pgx.Tx, rights int, issuedAt time.Time) (ProfileIssuance, [32]byte, error) {
	source := runtimesettings.NewStore(nil, runtimesettings.Shipped).InTx(tx)
	protocol, err := runtimesettings.MDMEnrolmentIdentityProtocol.Get(ctx, source)
	if err != nil {
		return ProfileIssuance{}, [32]byte{}, err
	}
	return ReserveProfileIssuanceForProtocol(ctx, tx, rights, issuedAt, protocol)
}

func ReserveProfileIssuanceForProtocol(ctx context.Context, tx pgx.Tx, rights int, issuedAt time.Time, protocol string) (ProfileIssuance, [32]byte, error) {
	return reserveProfileIssuance(ctx, tx, rights, issuedAt, protocol, false)
}

func reserveProfileIssuance(ctx context.Context, tx pgx.Tx, rights int, issuedAt time.Time, protocol string, fixedUserEnrollment bool) (ProfileIssuance, [32]byte, error) {
	return reserveProfileIssuanceWith(ctx, tx, rights, issuedAt, protocol, fixedUserEnrollment, externalReserver())
}

// reserveProfileIssuanceWith decides, in this one place, which issuer serves a
// new profile. ACME stays on the built-in CA. A SCEP profile is reserved for
// the active external issuer when there is one, and for the built-in CA
// otherwise. The token's protocol value fences the paths: every built-in
// predicate names 'scep' or 'acme', so it refuses a 'scep-external' token.
func reserveProfileIssuanceWith(ctx context.Context, tx pgx.Tx, rights int, issuedAt time.Time, protocol string, fixedUserEnrollment bool, reserver ExternalReserver) (ProfileIssuance, [32]byte, error) {
	kind := "declared-mask"
	validRights := rights >= 1 && rights <= AccessRights
	if fixedUserEnrollment {
		kind = "fixed-user-enrollment"
		validRights = rights == 0 && protocol == "scep"
	}
	if (protocol != "scep" && protocol != "acme") || tx == nil || !validRights || issuedAt.IsZero() {
		return ProfileIssuance{}, [32]byte{}, errors.New("invalid MDM profile reservation")
	}
	material := make([]byte, 32)
	defer clear(material)
	if _, err := rand.Read(material); err != nil {
		return ProfileIssuance{}, [32]byte{}, err
	}
	challenge := base64.RawURLEncoding.EncodeToString(material)
	var external *ExternalReservation
	if protocol == "scep" && reserver != nil {
		reservation, active, err := reserver.ActiveExternalIssuer(ctx, tx)
		if err != nil {
			return ProfileIssuance{}, [32]byte{}, err
		}
		if active {
			if reservation.CAChallenge == "" {
				return ProfileIssuance{}, [32]byte{}, errors.New("invalid MDM profile reservation")
			}
			external = &reservation
			challenge = hex.EncodeToString(material[:externalTokenLength/2])
		}
	}
	digest := sha256.Sum256([]byte(challenge))
	if external != nil {
		if _, err := tx.Exec(ctx, `INSERT INTO mdm_scep_challenges (digest,expires_at,protocol,issuer_id) VALUES ($1,$2,'scep-external',$3)`, digest[:], issuedAt.Add(15*time.Minute), external.IssuerID); err != nil {
			return ProfileIssuance{}, [32]byte{}, err
		}
	} else if _, err := tx.Exec(ctx, `INSERT INTO mdm_scep_challenges (digest,expires_at,protocol) VALUES ($1,$2,$3)`, digest[:], issuedAt.Add(15*time.Minute), protocol); err != nil {
		return ProfileIssuance{}, [32]byte{}, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO mdm_issued_profile_rights (challenge_sha256,rights_mask,issued_at,rights_kind) VALUES ($1,$2,$3,$4)`, digest[:], rights, issuedAt, kind); err != nil {
		return ProfileIssuance{}, [32]byte{}, err
	}
	issuance := ProfileIssuance{acme: protocol == "acme", challenge: challenge, accessRights: rights, fixedUserEnrollment: fixedUserEnrollment}
	if external != nil {
		issuance.caChallenge = external.CAChallenge
	}
	return issuance, digest, nil
}
