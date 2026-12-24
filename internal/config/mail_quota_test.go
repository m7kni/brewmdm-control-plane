package config_test

import (
	"bytes"
	"encoding/base64"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/config"
)

func mailQuotaValues() map[string]string {
	return map[string]string{ // #nosec G101 -- synthetic fixture environment.
		"BREWMDM_MAIL_QUOTA_KEY":         base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x41}, 32)),
		"BREWMDM_MAIL_QUOTA_KEY_VERSION": "7",
	}
}

func TestLoadMailQuotaKeyOwnsItsMaterial(t *testing.T) {
	t.Parallel()
	key, err := config.LoadMailQuotaKey(mapLookup(mailQuotaValues()))
	if err != nil || key.Version != 7 {
		t.Fatalf("LoadMailQuotaKey() = version %d, %v", key.Version, err)
	}
	want := bytes.Repeat([]byte{0x41}, 32)
	material := key.Material()
	if !bytes.Equal(material, want) {
		t.Fatal("the accessor did not return the configured material")
	}
	clear(material)
	if !bytes.Equal(key.Material(), want) {
		t.Fatal("clearing a returned copy changed the retained material")
	}
	if (config.MailQuotaKey{}).Material() != nil {
		t.Fatal("an unloaded key has material")
	}
}

// The existing delivery key is carried over: while it is still configured, any
// other material or version is refused by name.
func TestLoadMailQuotaKeyRequiresTheConfiguredDeliveryKey(t *testing.T) {
	t.Parallel()
	same := mailQuotaValues()
	same["BREWMDM_MAGIC_LINK_DELIVERY_KEY"] = same["BREWMDM_MAIL_QUOTA_KEY"]
	same["BREWMDM_MAGIC_LINK_DELIVERY_KEY_VERSION"] = same["BREWMDM_MAIL_QUOTA_KEY_VERSION"]
	if _, err := config.LoadMailQuotaKey(mapLookup(same)); err != nil {
		t.Fatalf("the same key and version = %v", err)
	}
	other := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x42}, 32))
	for name, test := range map[string]struct {
		change map[string]string
		remove string
		key    string
	}{
		"no key":                    {remove: "BREWMDM_MAIL_QUOTA_KEY", key: "BREWMDM_MAIL_QUOTA_KEY"},
		"no version":                {remove: "BREWMDM_MAIL_QUOTA_KEY_VERSION", key: "BREWMDM_MAIL_QUOTA_KEY_VERSION"},
		"a short key":               {change: map[string]string{"BREWMDM_MAIL_QUOTA_KEY": "QQ"}, key: "BREWMDM_MAIL_QUOTA_KEY"},
		"a padded key":              {change: map[string]string{"BREWMDM_MAIL_QUOTA_KEY": mailQuotaValues()["BREWMDM_MAIL_QUOTA_KEY"] + "="}, key: "BREWMDM_MAIL_QUOTA_KEY"},
		"a zero version":            {change: map[string]string{"BREWMDM_MAIL_QUOTA_KEY_VERSION": "0"}, key: "BREWMDM_MAIL_QUOTA_KEY_VERSION"},
		"another delivery key":      {change: map[string]string{"BREWMDM_MAGIC_LINK_DELIVERY_KEY": other}, key: "BREWMDM_MAIL_QUOTA_KEY"},
		"a malformed delivery key":  {change: map[string]string{"BREWMDM_MAGIC_LINK_DELIVERY_KEY": "QQ"}, key: "BREWMDM_MAGIC_LINK_DELIVERY_KEY"},
		"another delivery version":  {change: map[string]string{"BREWMDM_MAGIC_LINK_DELIVERY_KEY_VERSION": "8"}, key: "BREWMDM_MAIL_QUOTA_KEY_VERSION"},
		"an empty delivery version": {change: map[string]string{"BREWMDM_MAGIC_LINK_DELIVERY_KEY_VERSION": ""}, key: "BREWMDM_MAGIC_LINK_DELIVERY_KEY_VERSION"},
	} {
		values := mailQuotaValues()
		for key, value := range test.change {
			values[key] = value
		}
		delete(values, test.remove)
		key, err := config.LoadMailQuotaKey(mapLookup(values))
		named, _, typed := config.FailureDetails(err)
		if err == nil || !typed || string(named) != test.key || key.Material() != nil {
			t.Errorf("%s: refusal names %q (typed=%t), want %q", name, named, typed, test.key)
		}
	}
	if _, err := config.LoadMailQuotaKey(nil); err == nil {
		t.Error("a nil lookup was accepted")
	}
}
