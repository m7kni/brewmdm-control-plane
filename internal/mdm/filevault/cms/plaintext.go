package cms

import "bytes"

// parseRecoveryKey accepts the one plaintext shape Apple documents. Apple
// describes the content of both CMS values, FDE_PersonalRecoveryKeyCMS in a
// SecurityInfo response and EncryptedNewRecoveryKey in a RotateFileVaultKey
// result, as the personal recovery key itself, so the decrypted content is the
// key and nothing else: six groups of four characters. One trailing line feed
// is the only other byte allowed, and it is never part of the key. A wrapped or
// decorated key is not guessed at. The caller maps every shape failure to
// decrypt_failed.
func parseRecoveryKey(input []byte) ([]byte, bool) {
	key := bytes.TrimSuffix(input, []byte{'\n'})
	if !recoveryKeySyntax(key) {
		return nil, false
	}
	return bytes.Clone(key), true
}

func recoveryKeySyntax(value []byte) bool {
	if len(value) != 29 {
		return false
	}
	for i, b := range value {
		if i == 4 || i == 9 || i == 14 || i == 19 || i == 24 {
			if b != '-' {
				return false
			}
		} else if b < '0' || b > 'Z' || (b > '9' && b < 'A') {
			return false
		}
	}
	return true
}
