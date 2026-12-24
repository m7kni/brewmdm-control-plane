package config

// LoadOptionalMailQuotaKey leaves omission to the database check. Offline
// writers against an instance with a recorded mail quota key must provide it.
func LoadOptionalMailQuotaKey(lookup LookupEnv) (MailQuotaKey, error) {
	if lookup == nil {
		return LoadMailQuotaKey(lookup)
	}
	if _, ok := lookup(MailQuotaKeyKey); !ok {
		return MailQuotaKey{}, nil
	}
	return LoadMailQuotaKey(lookup)
}
