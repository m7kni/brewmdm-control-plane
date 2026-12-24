package crypto

import "context"

// SealMDMADEToken encrypts one immutable ADE custody record without
// exposing the instance DEK outside this custody boundary.
func (manager *InstanceDEKManager) SealMDMADEToken(ctx context.Context, recordID string, plaintext []byte) (SealedMDMADEToken, error) {
	record, err := ParseRecordIdentity(recordID)
	if err != nil {
		return SealedMDMADEToken{}, err
	}
	_, dek, err := manager.openCurrent(ctx)
	if err != nil {
		return SealedMDMADEToken{}, err
	}
	defer clear(dek)
	return sealMDMADEToken(manager.random, dek, manager.instance, record, plaintext)
}

// OpenMDMADEToken authenticates the instance, immutable record and
// ADE custody purpose before returning a short lived plaintext copy.
func (manager *InstanceDEKManager) OpenMDMADEToken(ctx context.Context, recordID string, sealed SealedMDMADEToken) ([]byte, error) {
	record, err := ParseRecordIdentity(recordID)
	if err != nil {
		return nil, err
	}
	_, dek, err := manager.openCurrent(ctx)
	if err != nil {
		return nil, err
	}
	defer clear(dek)
	return openMDMADEToken(dek, manager.instance, record, sealed)
}
