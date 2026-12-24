package enrol

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/smallstep/pkcs7"
)

var errRequiredAppFixtureRollback = errors.New("required app fixture rollback")

const requiredAppFixtureAccount = "employee@managed.example.test"

type requiredAppOutcome struct {
	mdm map[string]any
	// template is the renewal template retained for the issued profile, which
	// a Device Enrolment later replays. User Enrolment retains none.
	template []byte
}

func newRequiredAppIssuer(t *testing.T, f *identityFixture) AccountDrivenIssuer {
	t.Helper()
	config := fixtureConfig(t)
	storeIssuerPush(f.ctx, t, f.h.ApplicationPool(), f.manager, &config)
	prepared, err := PrepareAccountDrivenPush(f.ctx, f.pool, f.manager)
	if err != nil {
		t.Fatal(err)
	}
	config.PushCertificate = nil
	config.SigningChain = f.authority.chain()
	return AccountDrivenIssuer{Profile: config, Signer: &issuerTestSigner{f.authority}, Push: prepared}
}

// issueRequiredAppFixture issues one account-driven profile and rolls the
// transaction back after reading what it wrote, so a case leaves no state.
func issueRequiredAppFixture(t *testing.T, f *identityFixture, issuer AccountDrivenIssuer, family, mode string) requiredAppOutcome {
	t.Helper()
	var outcome requiredAppOutcome
	err := pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error {
		cms, digest, _, err := issuer.Issue(f.ctx, tx, family, mode, requiredAppFixtureAccount)
		if err != nil {
			return err
		}
		signed, err := pkcs7.Parse(cms)
		if err != nil || signed.Verify() != nil {
			return errors.New("issued profile is missing its CMS signature")
		}
		root := dictionary(t, parsePlist(t, signed.Content))
		outcome.mdm = payload(t, root["PayloadContent"].([]any), "com.apple.mdm")
		if mode == "ADDE" {
			if err := tx.QueryRow(f.ctx, `SELECT template FROM mdm_identity_renewal_profiles WHERE lineage_sha256=$1`, digest[:]).Scan(&outcome.template); err != nil {
				return err
			}
		}
		return errRequiredAppFixtureRollback
	})
	if !errors.Is(err, errRequiredAppFixtureRollback) {
		t.Fatalf("issue %s/%s: %v", family, mode, err)
	}
	return outcome
}

func requiredApp(t *testing.T, mdm map[string]any) (int, bool) {
	t.Helper()
	value, ok := mdm["RequiredAppIDForMDM"]
	if !ok {
		return 0, false
	}
	id, isInt := value.(int)
	if !isInt {
		t.Fatalf("RequiredAppIDForMDM = %#v, want an integer", value)
	}
	return id, true
}

func templateRequiredApp(t *testing.T, template []byte) (int, bool) {
	t.Helper()
	root := dictionary(t, parsePlist(t, template))
	return requiredApp(t, payload(t, root["PayloadContent"].([]any), "com.apple.mdm"))
}

// An iPhone or iPad profile names the management app, for Device Enrolment and
// for User Enrolment. A Mac profile never does, whatever the setting holds, and
// an empty setting leaves the key out.
func TestAccountDrivenProfileNamesTheManagementAppOnIPhoneAndIPadOnly(t *testing.T) {
	t.Parallel()
	f := newIdentityFixture(t)
	base := newRequiredAppIssuer(t, f)
	const appStoreID = 1234567890
	for _, family := range []string{"iPhone", "iPad", "Mac"} {
		for _, mode := range []string{"ADDE", "BYOD"} {
			for _, test := range []struct {
				name    string
				prepare func(*AccountDrivenIssuer)
				want    bool
			}{
				{"setting filled in", func(i *AccountDrivenIssuer) {
					i.RequiredAppID = func(context.Context) int { return appStoreID }
				}, family != "Mac"},
				{"profile preset by the handler", func(i *AccountDrivenIssuer) { i.Profile.RequiredAppIDForMDM = appStoreID }, family != "Mac"},
				{"setting empty", func(i *AccountDrivenIssuer) {
					i.RequiredAppID = func(context.Context) int { return 0 }
				}, false},
				{"no setting source", func(*AccountDrivenIssuer) {}, false},
			} {
				t.Run(family+"/"+mode+"/"+test.name, func(t *testing.T) {
					issuer := base
					test.prepare(&issuer)
					outcome := issueRequiredAppFixture(t, f, issuer, family, mode)
					id, present := requiredApp(t, outcome.mdm)
					if present != test.want || (present && id != appStoreID) {
						t.Fatalf("RequiredAppIDForMDM = %d (present %t), want present %t with %d", id, present, test.want, appStoreID)
					}
					if outcome.template != nil {
						if retained, has := templateRequiredApp(t, outcome.template); has != present || retained != id {
							t.Fatalf("renewal template names %d (present %t), the issued profile %d (present %t)", retained, has, id, present)
						}
					}
				})
			}
		}
	}
}

// Changing or clearing the setting reaches only a new enrolment. The renewal
// template kept for an enrolled device is the profile it enrolled with, so its
// replacement stays acceptable, while a profile built from the changed setting
// would be refused by the device and by BrewMDM's own replacement check.
func TestChangingTheManagementAppReachesOnlyNewEnrolments(t *testing.T) {
	t.Parallel()
	f := newIdentityFixture(t)
	base := newRequiredAppIssuer(t, f)
	issueWith := func(id int) requiredAppOutcome {
		issuer := base
		issuer.RequiredAppID = func(context.Context) int { return id }
		return issueRequiredAppFixture(t, f, issuer, "iPhone", "ADDE")
	}
	enrolled := issueWith(1111111111)
	changed := issueWith(2222222222)
	cleared := issueWith(0)
	for name, want := range map[string]struct {
		outcome requiredAppOutcome
		id      int
		present bool
	}{
		"enrolled before the change": {enrolled, 1111111111, true},
		"enrolled after a change":    {changed, 2222222222, true},
		"enrolled after clearing":    {cleared, 0, false},
	} {
		if id, present := requiredApp(t, want.outcome.mdm); id != want.id || present != want.present {
			t.Errorf("%s: profile names %d (present %t), want %d (present %t)", name, id, present, want.id, want.present)
		}
		if id, present := templateRequiredApp(t, want.outcome.template); id != want.id || present != want.present {
			t.Errorf("%s: renewal template names %d (present %t), want %d (present %t)", name, id, present, want.id, want.present)
		}
	}
	if err := CheckReplacement(enrolled.template, enrolled.template); err != nil {
		t.Fatalf("replacement from the enrolled device's own template was refused: %v", err)
	}
	for name, successor := range map[string]requiredAppOutcome{"changed": changed, "cleared": cleared} {
		err := CheckReplacement(enrolled.template, successor.template)
		if !errors.Is(err, ErrReplacementRefused) || !strings.Contains(err.Error(), "RequiredAppIDForMDM must not change") {
			t.Errorf("replacement from a profile built after the setting was %s: %v, want a refusal", name, err)
		}
	}
}
