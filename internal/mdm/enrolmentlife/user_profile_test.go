package enrolmentlife

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrol"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/micromdm/plist"
	"github.com/smallstep/pkcs7"
)

// A person's profile is the signed Mac profile an Owner issues: the challenge
// whose digest binds it to them is the one it carries, with full rights. A
// signature that does not verify issues nothing.
func TestUserProfileCarriesTheChallengeItIsBoundBy(t *testing.T) {
	t.Parallel()
	h := lifecycleDatabase(t)
	service, signer := issuanceService(t, h)
	issue := func() (UserProfile, error) {
		var profile UserProfile
		err := store.WithTx(t.Context(), h.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
			if err := service.LockUserProfileIssuance(t.Context(), tx); err != nil {
				return err
			}
			now, err := store.DatabaseNow(t.Context(), tx)
			if err != nil {
				return err
			}
			profile, err = service.IssueUserProfileTx(t.Context(), tx, now.UTC())
			return err
		})
		return profile, err
	}
	profile, err := issue()
	if err != nil {
		t.Fatal(err)
	}
	signed, err := pkcs7.Parse(profile.Signed)
	if err != nil {
		t.Fatal(err)
	}
	var document struct {
		PayloadContent []struct {
			PayloadType    string
			AccessRights   int
			PayloadContent struct{ Challenge string }
		}
	}
	if err := plist.Unmarshal(signed.Content, &document); err != nil {
		t.Fatal(err)
	}
	challenge, rights := "", 0
	for _, payload := range document.PayloadContent {
		switch payload.PayloadType {
		case "com.apple.security.scep":
			challenge = payload.PayloadContent.Challenge
		case "com.apple.mdm":
			rights = payload.AccessRights
		}
	}
	if sha256.Sum256([]byte(challenge)) != profile.ChallengeSHA256 || rights != enrol.AccessRights {
		t.Fatalf("challenge %t rights %d", challenge != "", rights)
	}
	var reserved int
	if err := h.MigrationPool().QueryRow(t.Context(), "SELECT count(*) FROM mdm_scep_challenges c JOIN mdm_issued_profile_rights r ON r.challenge_sha256=c.digest WHERE c.digest=$1 AND c.consumed_at IS NULL AND c.expires_at > clock_timestamp() AND c.expires_at <= clock_timestamp()+interval '15 minutes'", profile.ChallengeSHA256[:]).Scan(&reserved); err != nil || reserved != 1 {
		t.Fatalf("reserved challenges = %d, %v", reserved, err)
	}
	signer.corruptSignature = true
	if refused, err := issue(); !errors.Is(err, ErrUnavailable) || refused.Signed != nil {
		t.Fatalf("corrupt signature = %v", err)
	}
	if err := h.MigrationPool().QueryRow(t.Context(), "SELECT count(*) FROM mdm_scep_challenges").Scan(&reserved); err != nil || reserved != 1 {
		t.Fatalf("challenges after a refusal = %d, %v; want 1", reserved, err)
	}
}

// Signed-in enrolment page profiles and enrolment-link profiles retain their
// exact challenge-free renewal template in the issuance transaction, so
// automatic identity renewal works for them too (#2876).
func TestUserAndLinkProfilesRetainRenewalTemplate(t *testing.T) {
	t.Parallel()
	h := lifecycleDatabase(t)
	ctx := t.Context()
	service, signer := issuanceService(t, h)

	checkTemplate := func(name string, signedBytes []byte) [32]byte {
		t.Helper()
		signed, err := pkcs7.Parse(signedBytes)
		if err != nil {
			t.Fatalf("%s: parse signed profile: %v", name, err)
		}
		var document struct {
			PayloadContent []struct {
				PayloadType    string
				PayloadUUID    string
				PayloadContent struct{ Challenge string }
			}
		}
		if err := plist.Unmarshal(signed.Content, &document); err != nil {
			t.Fatalf("%s: decode profile plist: %v", name, err)
		}
		var challenge, scepUUID string
		for _, payload := range document.PayloadContent {
			if payload.PayloadType == "com.apple.security.scep" {
				challenge = payload.PayloadContent.Challenge
				scepUUID = payload.PayloadUUID
			}
		}
		if challenge == "" || scepUUID == "" {
			t.Fatalf("%s: profile missing SCEP challenge or UUID", name)
		}
		lineage := sha256.Sum256([]byte(challenge))
		var template []byte
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT template FROM mdm_identity_renewal_profiles WHERE lineage_sha256=$1`, lineage[:]).Scan(&template); err != nil {
			t.Fatalf("%s: no renewal template retained: %v", name, err)
		}
		if err := enrol.CheckReplacement(signed.Content, template); err != nil {
			t.Fatalf("%s: retained template refused by CheckReplacement: %v", name, err)
		}
		if bytes.Contains(template, []byte(challenge)) || bytes.Contains(template, []byte(scepUUID)) {
			t.Fatalf("%s: retained template leaked the issued SCEP challenge or identity UUID", name)
		}
		return lineage
	}

	var userProfile UserProfile
	var now time.Time
	err := store.WithTx(ctx, h.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := service.LockUserProfileIssuance(ctx, tx); err != nil {
			return err
		}
		var txErr error
		now, txErr = store.DatabaseNow(ctx, tx)
		if txErr != nil {
			return txErr
		}
		userProfile, txErr = service.IssueUserProfileTx(ctx, tx, now.UTC())
		return txErr
	})
	if err != nil {
		t.Fatalf("issue user profile: %v", err)
	}
	if lineage := checkTemplate("user profile", userProfile.Signed); lineage != userProfile.ChallengeSHA256 {
		t.Fatal("user profile lineage did not match its returned challenge digest")
	}

	owner := lifecycleOwner(t, h)
	actor := auth.Session{ID: owner.SessionID.String(), UserID: owner.OwnerUserID.String(), Scope: authz.GeneralSession}
	_, token, err := service.CreateLink(ctx, actor, "synthetic-renewal-link-key-0001", LinkSpec{
		Platform:  enrol.PlatformIOS,
		ExpiresAt: now.UTC().Add(time.Hour),
	})
	if err != nil {
		t.Fatalf("create enrolment link: %v", err)
	}
	linkProfile, err := service.RedeemLink(ctx, token, nil)
	if err != nil {
		t.Fatalf("redeem enrolment link: %v", err)
	}
	checkTemplate("enrolment link profile", linkProfile)

	signer.corruptSignature = true
	err = store.WithTx(ctx, h.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := service.LockUserProfileIssuance(ctx, tx); err != nil {
			return err
		}
		_, txErr := service.IssueUserProfileTx(ctx, tx, now.UTC())
		return txErr
	})
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("corrupt signature err = %v, want ErrUnavailable", err)
	}
	var count int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_identity_renewal_profiles`).Scan(&count); err != nil || count != 2 {
		t.Fatalf("retained templates after refusal = %d (err=%v), want 2", count, err)
	}
}
