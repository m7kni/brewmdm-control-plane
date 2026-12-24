package scriptwork

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/managedscript"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/configvariable"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/devicesubject"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
)

// emailTimeout bounds the key custody call, because the signer holds the policy
// state lock while it waits.
const emailTimeout = 2 * time.Second

// WithEmailOpener binds the custody that opens an assigned user's address. Bind it
// before use. Without it a script that needs an address is left out.
func (s *Service) WithEmailOpener(opener configvariable.EmailOpener) *Service {
	s.emails.opener = opener
	return s
}

// errUnread is a value that may exist and cannot be read now.
var errUnread = errors.New("script value cannot be read")

type boundedOpener struct{ opener configvariable.EmailOpener }

func (b boundedOpener) OpenEmailIdentity(ctx context.Context, id string, sealed brewcrypto.SealedEmailIdentity) ([]byte, error) {
	if b.opener == nil {
		return nil, brewcrypto.ErrEnvelopeUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, emailTimeout)
	defer cancel()
	return b.opener.OpenEmailIdentity(ctx, id, sealed)
}

// fillValues puts this Mac's own facts into the parameters that name a source. The
// value goes into the document and nowhere else: never log it or put it in an error.
func (s *Service) fillValues(ctx context.Context, tx pgx.Tx, mac uuid.UUID, found []candidate) error {
	type fact struct {
		value  string
		unread bool
	}
	known := map[string]fact{}
	for i := range found {
		item := &found[i]
		for position, source := range item.sources {
			if source == "" {
				continue
			}
			value, seen := known[source]
			if !seen {
				text, err := s.macValue(ctx, tx, mac, source)
				if errors.Is(err, errUnread) {
					value.unread = true
				} else if err != nil {
					return ErrUnavailable
				}
				// A script gets the exact value or an empty one, never a cut or changed one.
				if managedscript.ValidParameterValue(text) {
					value.value = text
				}
				known[source] = value
			}
			item.entry.Parameters[position].Value = value.value
			item.unread = item.unread || value.unread
		}
	}
	return nil
}

// macValue reads one fact. It is empty when the Mac does not have it.
func (s *Service) macValue(ctx context.Context, tx pgx.Tx, mac uuid.UUID, source string) (string, error) {
	var value string
	var err error
	switch source {
	case managedscript.SourceDeviceName:
		// The name the Mac reports, or the one it enrolled with.
		err = tx.QueryRow(ctx, `SELECT identity_names.device_name FROM managed_endpoints endpoint `+inventory.AgentNames+` WHERE endpoint.id=$1`, mac).Scan(&value)
	case managedscript.SourceSerialNumber:
		// Two serial numbers mean that a link is wrong, so neither is used.
		err = tx.QueryRow(ctx, `SELECT CASE WHEN count(DISTINCT upper(btrim(known.serial)))=1 THEN max(upper(btrim(known.serial))) ELSE '' END
			FROM managed_endpoints endpoint CROSS JOIN LATERAL (`+devicesubject.EndpointSerials+`) known WHERE endpoint.id=$1 AND btrim(known.serial)<>''`, mac).Scan(&value)
	case managedscript.SourceUserEmail:
		value, err = configvariable.AssignedEmail(ctx, tx, s.emails, mac, nil)
		if errors.Is(err, configvariable.ErrContactUnavailable) {
			err = errUnread
		}
	default:
		err = errUnread
	}
	return value, err
}
