package crypto

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"os"
	"syscall"
)

// MDMAssetKeyPath is the read-only secret mount shared by the daemon and the asset listener.
const MDMAssetKeyPath = "/run/brewmdm/mdm-asset-key"

// LoadMDMAssetKeys loads the asset-only current key and an optional older key.
// Refusals never include path, JSON or key material.
func LoadMDMAssetKeys(path string) (*StaticKeyCustody, error) {
	const maxFileBytes = 4096
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) // #nosec G304 G703 -- caller supplies the fixed deployment mount; refuse a symlink leaf and validate the opened file.
	if err != nil {
		return nil, ErrEnvelopeUnavailable
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil || info.Size() > maxFileBytes {
		return nil, ErrEnvelopeUnavailable
	}
	// Use the full mode: only a regular file with owner read, optional owner
	// write and optional group read has no bits outside this mask.
	if mode := info.Mode(); mode&^0o640 != 0 || mode&0o400 == 0 {
		return nil, ErrEnvelopeUnavailable
	}
	raw, err := io.ReadAll(io.LimitReader(file, maxFileBytes+1))
	defer clear(raw)
	if err != nil || len(raw) > maxFileBytes {
		return nil, ErrEnvelopeUnavailable
	}
	reader := json.NewDecoder(bytes.NewReader(raw))
	keys := make(map[string]WrappingKey, 2)
	defer func() {
		for _, key := range keys {
			clear(key.Material)
		}
	}()
	if !readAssetKeyObject(reader, func(name string) bool {
		if (name != "current" && name != "previous") || keys[name].Material != nil {
			return false
		}
		key, ok := readAssetKeyEntry(reader)
		if ok {
			keys[name] = key
		}
		return ok
	}) || !errors.Is(reader.Decode(new(json.RawMessage)), io.EOF) {
		return nil, ErrEnvelopeUnavailable
	}
	var historical []WrappingKey
	if old, exists := keys["previous"]; exists {
		historical = append(historical, old)
	}
	custody, err := NewStaticKeyCustody(keys["current"], historical...)
	if err != nil {
		return nil, ErrEnvelopeUnavailable
	}
	return custody, nil
}

func readAssetKeyEntry(reader *json.Decoder) (WrappingKey, bool) {
	var version int32
	var encoded []byte
	defer func() { clear(encoded) }()
	if !readAssetKeyObject(reader, func(name string) bool {
		switch name {
		case "version":
			return version == 0 && reader.Decode(&version) == nil && version > 0
		case "key":
			var value string
			if encoded != nil || reader.Decode(&value) != nil || value == "" {
				return false
			}
			encoded = []byte(value)
			return true
		}
		return false
	}) || version <= 0 || encoded == nil {
		return WrappingKey{}, false
	}
	codec := base64.RawURLEncoding.Strict()
	material, err := codec.AppendDecode(nil, encoded)
	if err != nil || len(material) != KeyBytes || !bytes.Equal(codec.AppendEncode(nil, material), encoded) {
		clear(material)
		return WrappingKey{}, false
	}
	return WrappingKey{Version: uint32(version), Material: material}, true
}

func readAssetKeyObject(reader *json.Decoder, field func(string) bool) bool {
	if token, err := reader.Token(); err != nil || token != json.Delim('{') {
		return false
	}
	for reader.More() {
		token, err := reader.Token()
		name, ok := token.(string)
		if err != nil || !ok || !field(name) {
			return false
		}
	}
	token, err := reader.Token()
	return err == nil && token == json.Delim('}')
}
