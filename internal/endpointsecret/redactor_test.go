package endpointsecret

import (
	"bytes"
	"testing"
)

func TestStreamingRedactorProvesRawMarkerExistedAndPersistedChunksRemoveIt(t *testing.T) {
	t.Parallel()

	marker := []byte("BREWMDM_SYNTHETIC_SECRET_MARKER_79")
	raw := [][]byte{
		[]byte("environment follows\nBREWMDM_TEST="),
		append([]byte(nil), marker[:17]...),
		append(append([]byte(nil), marker[17:]...), []byte("\nfinished\n")...),
	}
	if !bytes.Contains(bytes.Join(raw, nil), marker) {
		t.Fatal("test fixture did not put the marker in the raw capture")
	}

	redactor, err := NewStreamingRedactor([][]byte{marker})
	if err != nil {
		t.Fatalf("NewStreamingRedactor() error = %v", err)
	}
	var persisted bytes.Buffer
	for _, chunk := range raw {
		persisted.Write(redactor.Push(chunk))
	}
	persisted.Write(redactor.Close())

	if bytes.Contains(persisted.Bytes(), marker) {
		t.Fatalf("persisted capture retained the synthetic marker: %q", persisted.Bytes())
	}
	if !bytes.Contains(persisted.Bytes(), RedactionMarker) {
		t.Fatalf("persisted capture omitted the redaction marker: %q", persisted.Bytes())
	}
	if got := redactor.RedactedBytes(); got != uint64(len(marker)) {
		t.Fatalf("RedactedBytes() = %d, want %d", got, len(marker))
	}
}

func TestStreamingRedactorRejectsEmptySecretsAndRedactsOverlappingPrefixes(t *testing.T) {
	t.Parallel()

	if _, err := NewStreamingRedactor([][]byte{nil}); err == nil {
		t.Fatal("NewStreamingRedactor() accepted an empty value")
	}
	redactor, err := NewStreamingRedactor([][]byte{[]byte("SYNTHETIC"), []byte("SYNTHETIC-LONG")})
	if err != nil {
		t.Fatalf("NewStreamingRedactor() error = %v", err)
	}
	got := append(redactor.Push([]byte("xSYNTHETIC-")), redactor.Push([]byte("LONGy"))...)
	got = append(got, redactor.Close()...)
	if want := []byte("x[REDACTED]y"); !bytes.Equal(got, want) {
		t.Fatalf("redacted = %q, want %q", got, want)
	}
}
