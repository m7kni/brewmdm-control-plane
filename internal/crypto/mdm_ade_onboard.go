package crypto

import (
	"context"
	"errors"
	"io"
)

// SealedADEOnboarding carries no plaintext and is bound to a closed custody
// purpose. The three public manager methods never accept caller-defined AAD.
type SealedADEOnboarding = SealedMDMADEToken

func onboardingPurpose(p AADPurpose) bool {
	return p == MDMADEOnboardingKeyCiphertextV1 || p == MDMADEOnboardingStateCiphertextV1 || p == MDMADEOnboardingCandidateCiphertextV1
}

func sealADEOnboarding(random io.Reader, dek []byte, instance InstanceIdentity, record RecordIdentity, p AADPurpose, plain []byte) (SealedADEOnboarding, error) {
	if !onboardingPurpose(p) {
		return SealedADEOnboarding{}, errors.New("invalid ADE onboarding purpose")
	}
	if random == nil || len(dek) != KeyBytes || len(plain) == 0 || len(plain) > 65536 {
		return SealedADEOnboarding{}, errors.New("invalid ADE onboarding payload")
	}
	aad, err := BuildAAD(instance, record, InitialDEKGeneration, p)
	if err != nil {
		return SealedADEOnboarding{}, err
	}
	gcm, err := mdmADECredentialGCM(dek)
	if err != nil {
		return SealedADEOnboarding{}, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err = io.ReadFull(random, nonce); err != nil {
		return SealedADEOnboarding{}, err
	}
	combined := gcm.Seal(nil, nonce, plain, aad)
	defer clear(combined)
	n := len(combined) - gcm.Overhead()
	return SealedADEOnboarding{uint32(InitialDEKGeneration), 1, nonce, append([]byte(nil), combined[:n]...), append([]byte(nil), combined[n:]...)}, nil
}
func openADEOnboarding(dek []byte, instance InstanceIdentity, record RecordIdentity, p AADPurpose, sealed SealedADEOnboarding) ([]byte, error) {
	if !onboardingPurpose(p) {
		return nil, errors.New("invalid ADE onboarding purpose")
	}
	if len(dek) != KeyBytes || sealed.DEKGeneration != 1 || sealed.AADVersion != 1 || len(sealed.Nonce) != nonceBytes || len(sealed.Ciphertext) == 0 || len(sealed.Ciphertext) > 65536 || len(sealed.Tag) != tagBytes {
		return nil, errors.New("invalid ADE onboarding ciphertext")
	}
	aad, err := BuildAAD(instance, record, InitialDEKGeneration, p)
	if err != nil {
		return nil, err
	}
	gcm, err := mdmADECredentialGCM(dek)
	if err != nil {
		return nil, err
	}
	combined := append(append(make([]byte, 0, len(sealed.Ciphertext)+len(sealed.Tag)), sealed.Ciphertext...), sealed.Tag...)
	defer clear(combined)
	plain, err := gcm.Open(nil, sealed.Nonce, combined, aad)
	if err != nil {
		clear(plain)
		return nil, errors.New("ADE onboarding authentication failed")
	}
	return plain, nil
}
func (m *InstanceDEKManager) sealADEOnboarding(ctx context.Context, id string, p AADPurpose, raw []byte) (SealedADEOnboarding, error) {
	record, err := ParseRecordIdentity(id)
	if err != nil {
		return SealedADEOnboarding{}, err
	}
	_, dek, err := m.openCurrent(ctx)
	if err != nil {
		return SealedADEOnboarding{}, err
	}
	defer clear(dek)
	return sealADEOnboarding(m.random, dek, m.instance, record, p, raw)
}
func (m *InstanceDEKManager) openADEOnboarding(ctx context.Context, id string, p AADPurpose, sealed SealedADEOnboarding) ([]byte, error) {
	record, err := ParseRecordIdentity(id)
	if err != nil {
		return nil, err
	}
	_, dek, err := m.openCurrent(ctx)
	if err != nil {
		return nil, err
	}
	defer clear(dek)
	return openADEOnboarding(dek, m.instance, record, p, sealed)
}
func (m *InstanceDEKManager) SealADEOnboardingKey(ctx context.Context, id string, raw []byte) (SealedADEOnboarding, error) {
	return m.sealADEOnboarding(ctx, id, MDMADEOnboardingKeyCiphertextV1, raw)
}
func (m *InstanceDEKManager) OpenADEOnboardingKey(ctx context.Context, id string, s SealedADEOnboarding) ([]byte, error) {
	return m.openADEOnboarding(ctx, id, MDMADEOnboardingKeyCiphertextV1, s)
}
func (m *InstanceDEKManager) SealADEOnboardingState(ctx context.Context, id string, raw []byte) (SealedADEOnboarding, error) {
	return m.sealADEOnboarding(ctx, id, MDMADEOnboardingStateCiphertextV1, raw)
}
func (m *InstanceDEKManager) OpenADEOnboardingState(ctx context.Context, id string, s SealedADEOnboarding) ([]byte, error) {
	return m.openADEOnboarding(ctx, id, MDMADEOnboardingStateCiphertextV1, s)
}
func (m *InstanceDEKManager) SealADEOnboardingCandidate(ctx context.Context, id string, raw []byte) (SealedADEOnboarding, error) {
	return m.sealADEOnboarding(ctx, id, MDMADEOnboardingCandidateCiphertextV1, raw)
}
func (m *InstanceDEKManager) OpenADEOnboardingCandidate(ctx context.Context, id string, s SealedADEOnboarding) ([]byte, error) {
	return m.openADEOnboarding(ctx, id, MDMADEOnboardingCandidateCiphertextV1, s)
}
