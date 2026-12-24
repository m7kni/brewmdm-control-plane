package declarative

import (
	"bytes"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/micromdm/plist"
)

func TestDeclarativeManagementCommandPayloadUsesFrozenBytes(t *testing.T) {
	t.Parallel()
	got := declarativeManagementCommandPayload(
		uuid.MustParse("11111111-1111-4111-8111-111111111111"),
		"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		time.Date(2026, 9, 14, 12, 34, 56, 0, time.FixedZone("UTC", 0)),
	)
	const want = `<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>CommandUUID</key><string>11111111-1111-4111-8111-111111111111</string><key>Command</key><dict><key>RequestType</key><string>DeclarativeManagement</string><key>Data</key><data>eyJTeW5jVG9rZW5zIjp7IkRlY2xhcmF0aW9uc1Rva2VuIjoiMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZiIsIlRpbWVzdGFtcCI6IjIwMjYtMDktMTRUMTI6MzQ6NTZaIn19</data></dict></dict></plist>`
	if string(got) != want {
		t.Fatalf("command payload = %s, want %s", got, want)
	}
	var decoded struct {
		CommandUUID string
		Command     struct {
			RequestType string
			Data        []byte
		}
	}
	if err := plist.Unmarshal(got, &decoded); err != nil {
		t.Fatal(err)
	}
	const inner = `{"SyncTokens":{"DeclarationsToken":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","Timestamp":"2026-09-14T12:34:56Z"}}`
	if decoded.CommandUUID != "11111111-1111-4111-8111-111111111111" || decoded.Command.RequestType != "DeclarativeManagement" || !bytes.Equal(decoded.Command.Data, []byte(inner)) {
		t.Fatalf("decoded plist=%+v, want UUID and raw SyncTokens Data", decoded)
	}
}
