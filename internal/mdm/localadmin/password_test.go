package localadmin

import (
	"bytes"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha512"
	"testing"

	"github.com/micromdm/plist"
)

// The hash is Apple's documented shape: an outer SALTED-SHA512-PBKDF2
// dictionary holding entropy, a 32-byte salt and the iteration count, encoded
// as property-list data, and the entropy is PBKDF2-SHA512 of the password.
func TestPasswordHashIsAppleSaltedSHA512PBKDF2(t *testing.T) {
	password, err := generatePassword(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if !validPassword(password) {
		t.Fatalf("generated password has the wrong shape")
	}
	raw, err := passwordHash(rand.Reader, password)
	if err != nil {
		t.Fatal(err)
	}
	var outer map[string]map[string]any
	if err = plist.Unmarshal(raw, &outer); err != nil || len(outer) != 1 {
		t.Fatalf("hash is not one outer dictionary: %v", err)
	}
	inner, ok := outer["SALTED-SHA512-PBKDF2"]
	if !ok || len(inner) != 3 {
		t.Fatalf("hash dictionary keys: %v", outer)
	}
	salt, _ := inner["salt"].([]byte)
	entropy, _ := inner["entropy"].([]byte)
	iterations, _ := inner["iterations"].(uint64)
	if len(salt) != 32 || len(entropy) != 128 || iterations < 20000 || iterations > 40000 {
		t.Fatalf("salt %d entropy %d iterations %d", len(salt), len(entropy), iterations)
	}
	want, err := pbkdf2.Key(sha512.New, string(password), salt, int(min(iterations, 1<<20)), 128) //nolint:gosec // Bounded above.
	if err != nil || !bytes.Equal(want, entropy) {
		t.Fatal("entropy is not PBKDF2-SHA512 of the password")
	}
	again, err := passwordHash(rand.Reader, password)
	if err != nil || bytes.Equal(again, raw) {
		t.Fatal("each hash must use a fresh salt")
	}
	if _, err = passwordHash(rand.Reader, []byte("not-generated")); err == nil {
		t.Fatal("a password outside the generator's shape was hashed")
	}
}

func TestValidPolicyHasNoDefaultsAndBoundsEveryField(t *testing.T) {
	name := "IT Admin"
	good := Policy{Account: Account{ShortName: "itadmin", FullName: &name, Hidden: true, PrimaryAccount: PrimaryStandard}, RotationIntervalDays: 30}
	if !ValidPolicy(good) {
		t.Fatal("valid policy refused")
	}
	blank, spaced, control := "", " IT", "IT\nAdmin"
	for label, p := range map[string]Policy{
		"zero value":       {},
		"no short name":    {Account: Account{PrimaryAccount: PrimaryStandard}, RotationIntervalDays: 30},
		"upper short name": {Account: Account{ShortName: "Admin", PrimaryAccount: PrimaryStandard}, RotationIntervalDays: 30},
		"long short name":  {Account: Account{ShortName: "a234567890123456789012345678901x", PrimaryAccount: PrimaryStandard}, RotationIntervalDays: 30},
		"no primary role":  {Account: Account{ShortName: "itadmin"}, RotationIntervalDays: 30},
		"other role":       {Account: Account{ShortName: "itadmin", PrimaryAccount: "root"}, RotationIntervalDays: 30},
		"no interval":      {Account: Account{ShortName: "itadmin", PrimaryAccount: PrimaryStandard}},
		"long interval":    {Account: Account{ShortName: "itadmin", PrimaryAccount: PrimaryStandard}, RotationIntervalDays: 366},
		"blank full name":  {Account: Account{ShortName: "itadmin", FullName: &blank, PrimaryAccount: PrimaryStandard}, RotationIntervalDays: 30},
		"padded full name": {Account: Account{ShortName: "itadmin", FullName: &spaced, PrimaryAccount: PrimaryStandard}, RotationIntervalDays: 30},
		"control in name":  {Account: Account{ShortName: "itadmin", FullName: &control, PrimaryAccount: PrimaryStandard}, RotationIntervalDays: 30},
	} {
		if ValidPolicy(p) {
			t.Errorf("%s admitted", label)
		}
	}
}
