package declarative

import (
	"bytes"
	"crypto/sha256"
	"strings"
	"testing"
)

const completeEmptyDeclarations = `{"activations":[],"configurations":[],"assets":[],"management":[]}`

func TestC2StatusWireEligibilityPrecedesLossyCanonicalization(t *testing.T) {
	t.Parallel()
	empty := completeEmptyDeclarations
	items := `{"management.declarations":` + empty + `}`
	good := `{"StatusItems":` + items + `,"Errors":[],"FullReport":true}`
	for _, test := range []struct {
		name, raw string
	}{
		{"populated then empty", `{"StatusItems":{"management.declarations":{"configurations":[{"identifier":"old"}]}},"StatusItems":` + items + `,"Errors":[],"FullReport":true}`},
		{"error then empty", `{"StatusItems":` + items + `,"Errors":[{"StatusItem":"management.declarations"}],"Errors":[],"FullReport":true}`},
		{"false then full", `{"StatusItems":` + items + `,"Errors":[],"FullReport":false,"FullReport":true}`},
		{"escaped duplicate", `{"StatusItems":` + items + `,"Errors":[{"StatusItem":"management.declarations"}],"\u0045rrors":[],"FullReport":true}`},
		{"nested duplicate", `{"StatusItems":{"management":{"declarations":{"configurations":[{"identifier":"old"}]},"declarations":` + empty + `}},"Errors":[],"FullReport":true}`},
		{"category duplicate", strings.Replace(good, `"activations":[]`, `"activations":[{"identifier":"old"}],"activations":[]`, 1)},
	} {
		t.Run(test.name, func(t *testing.T) {
			input, err := newStatusIngestion(Request{Data: []byte(test.raw)})
			if err != nil {
				t.Fatalf("existing globally accepted input changed: %v", err)
			}
			if input.wire.disposition == "complete" || len(input.wire.declarations) != 0 {
				t.Fatal("ambiguous original Data acquired a positive C2 certificate")
			}
			if !input.projection.FullReport {
				t.Fatal("global last-key projection behavior changed")
			}
			// The canonical form cannot reconstruct what the inspector saw.
			if canonical := inspectC2StatusWire(input.canonical); canonical.disposition != "complete" && test.name != "nested duplicate" && test.name != "category duplicate" {
				t.Fatalf("control did not cross the lossy map: %s", canonical.disposition)
			}
		})
	}
	input, err := newStatusIngestion(Request{Data: []byte(good)})
	if err != nil || input.wire.disposition != "complete" || len(input.wire.declarations) == 0 {
		t.Fatalf("reachable complete empty positive: %s, %v", input.wire.disposition, err)
	}
}

func TestC2StatusWireRequiresOneCompleteErrorFreeDeclarationItem(t *testing.T) {
	t.Parallel()
	empty := completeEmptyDeclarations
	item := `{"identifier":"config","server-token":"one","active":false,"valid":"valid","reasons":[{"code":"Info.NotReferencedByActivation","details":{"text":"\ud83d\ude00"}}]}`
	populated := strings.Replace(empty, `"configurations":[]`, `"configurations":[`+item+`]`, 1)
	report := func(value, errors string) string {
		return `{"StatusItems":` + value + `,"Errors":` + errors + `,"FullReport":true}`
	}
	for _, test := range []struct {
		name, raw string
		complete  bool
	}{
		{"flat empty", report(`{"management.declarations":`+empty+`}`, `[]`), true},
		{"nested with presence and reasons", report(`{"management":{"declarations":`+populated+`}}`, `[]`), true},
		{"unrelated known error", report(`{"management.declarations":`+empty+`}`, `[{"StatusItem":"device.operating-system.version"}]`), true},
		{"two semantic items", report(`{"management.declarations":`+empty+`,"management":{"declarations":`+empty+`}}`, `[]`), false},
		{"contradictory error", report(`{"management.declarations":`+empty+`}`, `[{"StatusItem":"management.declarations"}]`), false},
		{"parent error", report(`{"management.declarations":`+empty+`}`, `[{"StatusItem":"management"}]`), false},
		{"descendant error", report(`{"management.declarations":`+empty+`}`, `[{"StatusItem":"management.declarations.configurations"}]`), false},
		{"ambiguous error relevance", report(`{"management.declarations":`+empty+`}`, `[{"StatusItem":"management.declarations","StatusItem":"device.operating-system.version"}]`), false},
		{"duplicate reason detail", report(`{"management.declarations":`+strings.Replace(populated, `"text":`, `"text":null,"text":`, 1)+`}`, `[]`), false},
		{"duplicate identifier", report(`{"management.declarations":`+strings.Replace(populated, `"configurations":[`+item+`]`, `"configurations":[`+item+`,`+item+`]`, 1)+`}`, `[]`), false},
		{"missing category", report(`{"management.declarations":{"activations":[],"configurations":[],"assets":[]}}`, `[]`), false},
		{"null category", report(`{"management.declarations":`+strings.Replace(empty, `"assets":[]`, `"assets":null`, 1)+`}`, `[]`), false},
		{"missing boolean", report(`{"management.declarations":`+strings.Replace(populated, `"active":false,`, ``, 1)+`}`, `[]`), false},
		{"wrong enum", report(`{"management.declarations":`+strings.Replace(populated, `"valid":"valid"`, `"valid":"VALID"`, 1)+`}`, `[]`), false},
		{"case alias", `{"StatusItems":{"management.declarations":` + empty + `},"statusitems":{},"Errors":[],"FullReport":true}`, false},
		{"invalid unicode", report(`{"management.declarations":`+strings.Replace(populated, `\ud83d\ude00`, `\ud800`, 1)+`}`, `[]`), false},
		{"no item", report(`{}`, `[]`), false},
	} {
		t.Run(test.name, func(t *testing.T) {
			got := inspectC2StatusWire([]byte(test.raw))
			if (got.disposition == "complete") != test.complete {
				t.Fatalf("disposition=%s want complete=%t", got.disposition, test.complete)
			}
		})
	}
}

func TestC2StatusIngestionOwnsWireAndCanonicalDigests(t *testing.T) {
	t.Parallel()
	raw := []byte(`{"StatusItems":{"management.declarations":` + completeEmptyDeclarations + `},"Errors":[],"FullReport":true}`)
	der := []byte("request-owned DER")
	input, err := newStatusIngestion(Request{Data: raw, SignerCertificateDER: der})
	if err != nil {
		t.Fatal(err)
	}
	wantWire := sha256.Sum256(raw)
	wantCanonical := sha256.Sum256(input.canonical)
	raw[0], der[0] = '!', '!'
	if input.wireDigest != wantWire || input.canonicalHash != wantCanonical || bytes.Equal(input.request.Data, raw) || bytes.Equal(input.request.SignerCertificateDER, der) {
		t.Fatal("ingestion did not retain its own exact Data/DER snapshot")
	}
}
