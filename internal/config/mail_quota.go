package config

import (
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"math"

	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

// Shared mail quota custody (#1669, slice 4 of the external identity provider
// design #1656). Report mail keys each recipient's send quota from this
// material, so a deployment that retires emailed sign-in carries its existing
// delivery key and version over here unchanged and every recipient keeps its
// window. Only the OIDC-only composition reads them; the serving binary keeps
// its prior source until the cutover.
const (
	MailQuotaKeyKey        = "BREWMDM_MAIL_QUOTA_KEY"
	MailQuotaKeyVersionKey = "BREWMDM_MAIL_QUOTA_KEY_VERSION"
)

// MailQuotaKey is the dedicated mail quota custody. It is not a fmt.Stringer;
// the material is reachable only as an owned copy.
type MailQuotaKey struct {
	Version  uint32
	material func() []byte
}

// Material returns an owned copy, or nil when nothing was loaded.
func (key MailQuotaKey) Material() []byte { return ownedSecret(key.material) }

// LoadMailQuotaKey requires both keys. While the retired delivery key is still
// configured beside them they must carry the same material and version, because
// any other key would start every recipient's quota again.
func LoadMailQuotaKey(lookup LookupEnv) (MailQuotaKey, error) {
	if lookup == nil {
		return MailQuotaKey{}, invalid("lookup", obs.CauseConfigRequired, errors.New("configuration lookup is required"))
	}
	material, err := requiredCanonicalSecret(lookup, MailQuotaKeyKey, sha256.Size)
	if err != nil {
		return MailQuotaKey{}, err
	}
	defer clear(material)
	version, err := requiredUint32(lookup, MailQuotaKeyVersionKey, math.MaxInt32)
	if err != nil {
		return MailQuotaKey{}, err
	}
	if _, present := lookup("BREWMDM_MAGIC_LINK_DELIVERY_KEY"); present {
		retired, err := requiredCanonicalSecret(lookup, "BREWMDM_MAGIC_LINK_DELIVERY_KEY", sha256.Size)
		if err != nil {
			return MailQuotaKey{}, err
		}
		defer clear(retired)
		if subtle.ConstantTimeCompare(material, retired) != 1 {
			return MailQuotaKey{}, invalid(MailQuotaKeyKey, obs.CauseConfigExact, errors.New(MailQuotaKeyKey+" must carry the configured delivery key"))
		}
	}
	if _, present := lookup("BREWMDM_MAGIC_LINK_DELIVERY_KEY_VERSION"); present {
		retired, err := requiredUint32(lookup, "BREWMDM_MAGIC_LINK_DELIVERY_KEY_VERSION", math.MaxInt32)
		if err != nil {
			return MailQuotaKey{}, err
		}
		if version != retired {
			return MailQuotaKey{}, invalid(MailQuotaKeyVersionKey, obs.CauseConfigExact, errors.New(MailQuotaKeyVersionKey+" must carry the configured delivery key version"))
		}
	}
	return MailQuotaKey{Version: version, material: secretAccessor(material)}, nil
}
