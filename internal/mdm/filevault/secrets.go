package filevault

// SecretResult is transient input from a single authenticated MDM result.
// Its CMS is never permitted in result history, audit, logs, or inventory.
type SecretResult struct {
	CMS                    []byte
	CMSPresent             bool
	DeviceKey              string
	DeviceKeyPresent       bool
	FDEEnabled             bool
	HasPersonalRecoveryKey bool
	Rotate                 bool
	UnexpectedSecretKey    bool
	// EmptyRawCMS marks an allowed-path CMS data field that was present but decoded to no bytes.
	// It is transient extractor evidence, not a persisted or API rejection reason.
	EmptyRawCMS bool
}

func (result *SecretResult) Clear() {
	if result == nil {
		return
	}
	clear(result.CMS)
	*result = SecretResult{}
}
