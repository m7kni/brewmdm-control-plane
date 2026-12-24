package ade

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
)

// AccountIdentity retains only the metadata needed for custody and renewal.
// No organization contact details, URLs or raw upstream document escape this boundary.
type AccountIdentity struct {
	ServerUUID  string `json:"server_uuid"`
	ServerName  string `json:"server_name"`
	AccountHint string `json:"-"`
	// OrgID is AccountDetail org_id, the organisation's customer ID. It is
	// optional on the wire; empty means the response did not carry one.
	OrgID string `json:"-"`
}

func (AccountIdentity) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "[ADE account redacted]")
}

// ValidServerIdentifier is the same bounded opaque identifier contract consumed
// from GET /account. It intentionally imposes no UUID syntax or normalization.
func ValidServerIdentifier(s string) bool { return printable(s, 255) }

func metadataText(s string) bool {
	if len(s) == 0 || len(s) > 1024 || strings.TrimSpace(s) != s || !utf8.ValidString(s) {
		return false
	}
	for _, c := range s {
		if c < 32 || c == 127 {
			return false
		}
	}
	return true
}

// Account calls Apple's read-only GET /account using the client's session machinery.
// AccountDetail fields are optional on the wire, but custody requires identity and a
// renewal hint. admin_id is authoritative; facilitator_id is its documented legacy alias.
func (c *Client) Account(ctx context.Context) (AccountIdentity, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	raw, err := c.request(ctx, "account", http.MethodGet, "/account", nil)
	defer clear(raw)
	if err != nil {
		return AccountIdentity{}, err
	}
	fields, err := object(raw)
	if err != nil {
		return AccountIdentity{}, failure("account", "invalid-response", 0)
	}
	var result AccountIdentity
	if json.Unmarshal(fields["server_uuid"], &result.ServerUUID) != nil || !ValidServerIdentifier(result.ServerUUID) || json.Unmarshal(fields["server_name"], &result.ServerName) != nil || !metadataText(result.ServerName) {
		return AccountIdentity{}, failure("account", "invalid-response", 0)
	}
	hint, present := fields["admin_id"]
	if !present {
		hint = fields["facilitator_id"]
	}
	if json.Unmarshal(hint, &result.AccountHint) != nil || !metadataText(result.AccountHint) {
		return AccountIdentity{}, failure("account", "invalid-response", 0)
	}
	if result.OrgID, err = accountOrgID(fields["org_id"]); err != nil {
		return AccountIdentity{}, failure("account", "invalid-response", 0)
	}
	return result, nil
}

// accountHintNeedsAcknowledgment reports whether an import replacing a token
// from (server, hint, org) with account needs the owner's account-hint
// acknowledgment. A new admin_id under the same server_uuid and the same
// non-empty org_id is another admin of the same organisation and needs none;
// any other hint change (another organisation, another server, or org_id
// missing on either side) still does.
func accountHintNeedsAcknowledgment(server, hint, org string, account AccountIdentity) bool {
	return hint != account.AccountHint && (org == "" || org != account.OrgID || server != account.ServerUUID)
}

// tokenRowOrg reads the org_id the ade-token row holds for version, "" when
// it is NULL. A catalogue before fragment 1035 (an older schema under a
// migration or custody harness) has no column and reads "".
func tokenRowOrg(ctx context.Context, reader tokenBindingReader, version string) (string, error) {
	var column bool
	if reader.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_attribute WHERE attrelid='public.mdm_instance_credentials'::regclass AND attname='org_id' AND NOT attisdropped)`).Scan(&column) != nil {
		return "", ErrCustodyUnavailable
	}
	if !column {
		return "", nil
	}
	var org *string
	if err := reader.QueryRow(ctx, `SELECT org_id FROM mdm_instance_credentials WHERE credential_kind='ade-token' AND secret_version_locator=$1`, version).Scan(&org); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return "", ErrStaleImport
		}
		return "", ErrCustodyUnavailable
	}
	if org == nil {
		return "", nil
	}
	return *org, nil
}

// accountOrgID reads the optional AccountDetail org_id. Absent, null or an
// empty string is empty, which no later import treats as the same
// organisation. The documented type is a string; a bare JSON integer is kept as its
// literal digits. Anything else, or a value that is not a bounded opaque
// identifier, refuses the response rather than dropping the field.
func accountOrgID(raw json.RawMessage) (string, error) {
	if len(raw) == 0 || string(raw) == "null" || string(raw) == `""` {
		return "", nil
	}
	var id string
	if json.Unmarshal(raw, &id) != nil {
		var number json.Number
		decoder := json.NewDecoder(strings.NewReader(string(raw)))
		decoder.UseNumber()
		if decoder.Decode(&number) != nil {
			return "", errors.New("org_id is neither a string nor a number")
		}
		if _, err := number.Int64(); err != nil {
			return "", errors.New("org_id is not an integer")
		}
		id = number.String()
	}
	if !ValidServerIdentifier(id) {
		return "", errors.New("org_id is not a bounded identifier")
	}
	return id, nil
}
