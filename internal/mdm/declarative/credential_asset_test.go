package declarative

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/assetstorage"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/updateenforcement"
)

func TestHostedCredentialAssetTypesAreExact(t *testing.T) {
	t.Parallel()
	for _, declarationType := range []string{userPasswordAssetType, scepAssetType, identityAssetType, "com.apple.asset.credential.acme", "com.apple.asset.credential.certificate"} {
		if !assetstorage.IsCredential(declarationType) {
			t.Errorf("%s must use credential custody and metadata rules", declarationType)
		}
	}
	for _, declarationType := range []string{"com.apple.asset.data", "com.apple.asset.useridentity", "com.apple.asset.credential.acme.future", "com.apple.asset.credential.ACME"} {
		if assetstorage.IsCredential(declarationType) {
			t.Errorf("%s is outside the exact hosted credential types", declarationType)
		}
	}
}

func TestDerivedReferenceOmitsHashAndSizeForSCEPAndIdentity(t *testing.T) {
	t.Parallel()
	for _, declarationType := range []string{scepAssetType, identityAssetType} {
		derived, err := DeriveAssetReferencePayload([]byte(`{}`), "https://assets.example.test:8443", uuid.New(), declarationType, "application/json", []byte(`{"x":1}`))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(derived), "Hash-SHA-256") || strings.Contains(string(derived), "Size") {
			t.Errorf("%s reference leaks a digest or size: %s", declarationType, derived)
		}
	}
	derived, err := DeriveAssetReferencePayload([]byte(`{}`), "https://assets.example.test:8443", uuid.New(), "com.apple.asset.data", "application/json", []byte(`{"x":1}`))
	if err != nil || !strings.Contains(string(derived), "Hash-SHA-256") || !strings.Contains(string(derived), "Size") {
		t.Fatalf("an ordinary data asset keeps its integrity metadata: %s %v", derived, err)
	}
}

func TestValidateAssetContentSCEPAndIdentity(t *testing.T) {
	t.Parallel()
	blob := base64.StdEncoding.EncodeToString([]byte("pkcs12-fixture"))
	valid := []struct{ name, kind, body string }{
		{"minimal scep", scepAssetType, `{"URL":"https://scep.example.test/pkiclient.exe"}`},
		{"full scep", scepAssetType, `{"URL":"https://scep.example.test","Name":"ca","Challenge":"fixture-challenge","Keysize":2048,"Key Type":"RSA","Key Usage":5,"CAFingerprint":"` + blob + `","Retries":3,"RetryDelay":10,"Subject":[[["CN","host"]],[["O","Example"]]],"SubjectAltName":{"dNSName":"host.example.test"}}`},
		{"identity", identityAssetType, `{"Identity":"` + blob + `","Password":"fixture-password"}`},
		{"identity empty password", identityAssetType, `{"Identity":"` + blob + `","Password":""}`},
	}
	for _, test := range valid {
		if err := validateAssetContent(test.kind, "application/json", []byte(test.body)); err != nil {
			t.Errorf("%s: %v", test.name, err)
		}
	}
	invalid := []struct{ name, kind, contentType, body string }{
		{"scep without URL", scepAssetType, "application/json", `{"Challenge":"c"}`},
		{"scep unknown member", scepAssetType, "application/json", `{"URL":"u","Extra":"x"}`},
		{"scep wrong case", scepAssetType, "application/json", `{"url":"u"}`},
		{"scep repeated member", scepAssetType, "application/json", `{"URL":"u","URL":"v"}`},
		{"scep challenge not a string", scepAssetType, "application/json", `{"URL":"u","Challenge":7}`},
		{"scep keysize string", scepAssetType, "application/json", `{"URL":"u","Keysize":"2048"}`},
		{"scep bad subject", scepAssetType, "application/json", `{"URL":"u","Subject":[[["CN"]]]}`},
		{"scep bad altname member", scepAssetType, "application/json", `{"URL":"u","SubjectAltName":{"other":"x"}}`},
		{"scep fingerprint not base64", scepAssetType, "application/json", `{"URL":"u","CAFingerprint":"!!"}`},
		{"scep Keysize null", scepAssetType, "application/json", `{"URL":"u","Keysize":null}`},
		{"scep Retries null", scepAssetType, "application/json", `{"URL":"u","Retries":null}`},
		{"scep RetryDelay null", scepAssetType, "application/json", `{"URL":"u","RetryDelay":null}`},
		{"scep Key Usage null", scepAssetType, "application/json", `{"URL":"u","Key Usage":null}`},
		{"scep Subject null", scepAssetType, "application/json", `{"URL":"u","Subject":null}`},
		{"scep Subject with a null name part", scepAssetType, "application/json", `{"URL":"u","Subject":[null]}`},
		{"scep Subject with a null pair", scepAssetType, "application/json", `{"URL":"u","Subject":[[null]]}`},
		{"scep Subject with a null string", scepAssetType, "application/json", `{"URL":"u","Subject":[[["CN",null]]]}`},
		{"scep SubjectAltName null", scepAssetType, "application/json", `{"URL":"u","SubjectAltName":null}`},
		{"scep SubjectAltName member null", scepAssetType, "application/json", `{"URL":"u","SubjectAltName":{"dNSName":null}}`},
		{"scep Name null", scepAssetType, "application/json", `{"URL":"u","Name":null}`},
		{"scep Challenge null", scepAssetType, "application/json", `{"URL":"u","Challenge":null}`},
		{"scep CAFingerprint null", scepAssetType, "application/json", `{"URL":"u","CAFingerprint":null}`},
		{"scep URL null", scepAssetType, "application/json", `{"URL":null}`},
		{"identity Password null", identityAssetType, "application/json", `{"Identity":"UDEyLWZpeHR1cmU=","Password":null}`},
		{"identity Identity null", identityAssetType, "application/json", `{"Identity":null,"Password":"p"}`},
		{"scep Keysize fractional", scepAssetType, "application/json", `{"URL":"u","Keysize":2048.5}`},
		{"scep trailing data", scepAssetType, "application/json", `{"URL":"u"} {}`},
		{"scep not an object", scepAssetType, "application/json", `["URL"]`},
		{"scep media type parameter", scepAssetType, "application/json; charset=utf-8", `{"URL":"u"}`},
		{"identity without password", identityAssetType, "application/json", `{"Identity":"` + blob + `"}`},
		{"identity without identity", identityAssetType, "application/json", `{"Password":"p"}`},
		{"identity not base64", identityAssetType, "application/json", `{"Identity":"***","Password":"p"}`},
		{"identity raw file upload", identityAssetType, "application/x-pkcs12", "\x30\x82binary"},
	}
	for _, test := range invalid {
		err := validateAssetContent(test.kind, test.contentType, []byte(test.body))
		if !errors.Is(err, errDeclarationValidation) {
			t.Errorf("%s: want validation error, got %v", test.name, err)
			continue
		}
		if strings.Contains(err.Error(), "fixture") || strings.Contains(err.Error(), test.body) {
			t.Errorf("%s: refusal carries the data: %v", test.name, err)
		}
	}
}

func TestHostedAssetReceiptDigestUsesExactCredentialClassification(t *testing.T) {
	t.Parallel()
	asset := &OperatorAssetInput{ContentType: "application/json", Content: []byte(`{"fixture":"synthetic bytes"}`)}
	plain := sha256.Sum256(asset.Content)
	ordinaryDigest := base64.RawStdEncoding.EncodeToString(plain[:])
	for _, declarationType := range []string{userPasswordAssetType, scepAssetType, identityAssetType, "com.apple.asset.credential.acme", "com.apple.asset.credential.certificate"} {
		first := operatorAssetDigest(declarationType, asset, "key-one")
		if first == ordinaryDigest || first == operatorAssetDigest(declarationType, asset, "key-two") {
			t.Errorf("%s receipt must use the existing keyed binding", declarationType)
		}
	}
	if got := operatorAssetDigest("com.apple.asset.data", asset, "key-one"); got != ordinaryDigest {
		t.Error("ordinary data receipt format changed")
	}
}

func TestHostedCredentialDeadlineFingerprintBindsKeyedUpload(t *testing.T) {
	t.Parallel()
	const key = "fixture-deadline-key"
	for _, kind := range []string{"com.apple.asset.credential.acme", "com.apple.asset.credential.certificate"} {
		request := SaveRequest{DeclarationClass: "asset", DeclarationType: kind, Payload: []byte(`{}`),
			Asset: &AssetInput{ContentType: "application/octet-stream", Content: []byte("synthetic upload")}}
		got := DeadlineSaveFingerprint(request, key)
		asset := &OperatorAssetInput{ContentType: request.Asset.ContentType, Content: request.Asset.Content}
		request.Asset = &AssetInput{ContentType: request.Asset.ContentType}
		want := updateenforcement.Fingerprint(struct {
			Operation, Key string
			Request        SaveRequest
			AssetDigest    string
		}{"save", key, request, operatorAssetDigest(kind, asset, key)})
		if got != want {
			t.Errorf("%s deadline fingerprint does not use the receipt's keyed upload binding", kind)
		}
	}
}
