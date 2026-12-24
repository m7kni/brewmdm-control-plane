package export

import (
	"bytes"
	"testing"
)

// content reads a whole artifact and checks that it has the size it names.
func content(t *testing.T, artifact Artifact) []byte {
	t.Helper()
	if artifact.WriteTo == nil {
		return nil
	}
	var file bytes.Buffer
	if err := artifact.WriteTo(t.Context(), &file); err != nil {
		t.Fatalf("write artifact: %v", err)
	}
	if int64(file.Len()) != artifact.Size {
		t.Fatalf("artifact wrote %d bytes and names %d", file.Len(), artifact.Size)
	}
	return file.Bytes()
}
