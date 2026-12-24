package main

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
)

func TestServingDaemonLoadsAssetCustodyWithoutMDMInfrastructure(t *testing.T) {
	const referenceKey = "BREWMDM_MDM_ASSET_KEY_REFERENCE"
	values := servingEnvironment("https://identity.example.test")
	values[referenceKey] = brewcrypto.MDMAssetKeyPath
	process, _, err := loadServingConfiguration(environmentLookup(values))
	if err != nil {
		t.Fatalf("daemon configuration with only the asset key reference: %v", err)
	}
	if process.MDM != nil || process.MDMDeviceOrigin() != process.PublicOrigin {
		t.Fatal("asset custody configured MDM host infrastructure or changed the device origin")
	}
	if process.MDMAssetKeyReference != brewcrypto.MDMAssetKeyPath {
		t.Fatal("daemon configuration dropped the asset key reference")
	}

	// The environment still requires the exact deployment reference. Give the
	// file-loading step a private synthetic mount instead of opening that path.
	path := filepath.Join(t.TempDir(), "mdm-asset-key")
	material := bytes.Repeat([]byte{0x35}, brewcrypto.KeyBytes)
	document := fmt.Sprintf(`{"current":{"version":3,"key":%q}}`, base64.RawURLEncoding.EncodeToString(material))
	if err := os.WriteFile(path, []byte(document), 0600); err != nil {
		t.Fatal(err)
	}
	process.MDMAssetKeyReference = path
	keys, err := loadMDMAssetKeys(process)
	if err != nil || keys == nil {
		t.Fatal("daemon could not load custody without MDM infrastructure")
	}
	current, err := keys.CurrentWrappingKey()
	if err != nil || current.Version != 3 || !bytes.Equal(current.Material, material) {
		t.Fatal("daemon did not load the dedicated synthetic key")
	}

	values[referenceKey] = path
	if _, _, err := loadServingConfiguration(environmentLookup(values)); err == nil {
		t.Fatal("serving configuration accepted a noncanonical asset key reference")
	}
}
