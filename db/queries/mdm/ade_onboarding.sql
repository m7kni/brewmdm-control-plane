-- name: GetADEOnboardingHead :one
SELECT intent_id,terminal_id,updated_at FROM mdm_ade_onboarding_head WHERE singleton;

-- name: LockADEOnboardingHead :one
SELECT intent_id,terminal_id,updated_at FROM mdm_ade_onboarding_head WHERE singleton FOR UPDATE;

-- name: GetADEOnboardingTerminal :one
SELECT record_id,record_kind,intent_id,operation_digest,dek_generation,aad_version,nonce,ciphertext,tag
FROM mdm_ade_onboarding_records WHERE record_kind='terminal' AND intent_id=$1;

-- name: GetADEOnboardingRecord :one
SELECT record_id,record_kind,intent_id,operation_digest,dek_generation,aad_version,nonce,ciphertext,tag
FROM mdm_ade_onboarding_records WHERE record_id=$1;

-- name: GetADEOnboardingKey :one
SELECT key_id,dek_generation,aad_version,nonce,ciphertext,tag,created_at
FROM mdm_ade_onboarding_key_custody WHERE key_id=$1;

-- name: GetADEOnboardingCandidate :one
SELECT candidate_id,intent_id,operation_digest,dek_generation,aad_version,nonce,ciphertext,tag,created_at
FROM mdm_ade_onboarding_candidates WHERE candidate_id=$1;
