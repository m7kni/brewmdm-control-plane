package auditexport

import (
	"context"
	strictjson "encoding/json/v2"
	"strings"

	"github.com/jackc/pgx/v5"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
)

// SetSSOProfileCustody attaches the existing instance custody at startup.
func (service *Service) SetSSOProfileCustody(cipher *brewcrypto.TxCipherFactory) error {
	if service == nil || cipher == nil || service.ssoProfiles != nil {
		return ErrUnavailable
	}
	service.ssoProfiles = cipher
	return nil
}

func (service *Service) labelTimelineActors(ctx context.Context, tx pgx.Tx, events []TimelineEvent) {
	var ids []string
	seen := make(map[string]bool)
	for _, event := range events {
		if event.ActorUserID == nil || event.ActorUserName != "" || seen[*event.ActorUserID] {
			continue
		}
		seen[*event.ActorUserID] = true
		ids = append(ids, *event.ActorUserID)
	}
	names, err := service.ssoNamesByID(ctx, tx, ids)
	if err != nil {
		return
	}
	for i := range events {
		event := &events[i]
		if event.ActorUserID != nil && event.ActorUserName == "" {
			event.ActorUserName = names[*event.ActorUserID]
		}
	}
}

func (service *Service) labelPeople(ctx context.Context, tx pgx.Tx, people []PersonOption) error {
	var ids []string
	for _, person := range people {
		if person.Name == person.ID {
			ids = append(ids, person.ID)
		}
	}
	names, err := service.ssoNamesByID(ctx, tx, ids)
	if err != nil {
		return err
	}
	for i := range people {
		if name := names[people[i].ID]; name != "" && people[i].Name == people[i].ID {
			people[i].Name = name
		}
	}
	return nil
}

func (service *Service) ssoNamesByID(ctx context.Context, tx pgx.Tx, ids []string) (map[string]string, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	resolved, err := service.readSSONames(ctx, tx, ids, nil)
	if err != nil {
		return nil, err
	}
	names := make(map[string]string, len(resolved))
	for _, person := range resolved {
		names[person.ID] = person.Name
	}
	return names, nil
}

// Search encrypted display names in pages under the existing read deadline.
// A successful search reaches the row limit or the end of the candidates.
func (service *Service) appendSSONameMatches(ctx context.Context, tx pgx.Tx, people []PersonOption, search string) ([]PersonOption, error) {
	search = strings.ToLower(search)
	seen := make(map[string]bool, len(people))
	for _, person := range people {
		seen[person.ID] = true
	}
	var after *string
	for len(people) < TimelinePageSize {
		page, err := service.readSSONames(ctx, tx, nil, after)
		if err != nil {
			return nil, err
		}
		for _, person := range page {
			if !seen[person.ID] && strings.Contains(strings.ToLower(person.Name), search) {
				people = append(people, person)
				if len(people) == TimelinePageSize {
					return people, nil
				}
			}
		}
		if len(page) < TimelinePageSize {
			break
		}
		after = &page[len(page)-1].ID
	}
	return people, nil
}

// A nil ids argument scans one page of candidates for the people picker.
// Timeline enrichment always passes the nonempty actor IDs already selected by
// the authorised event read. We never read snapshots for stored display names.
func (service *Service) readSSONames(ctx context.Context, tx pgx.Tx, ids []string, after *string) ([]PersonOption, error) {
	rows, err := tx.Query(ctx, `
		SELECT u.id::text, i.id::text, i.connection_id::text, i.issuer, i.subject, s.nonce, s.ciphertext, s.tag
		FROM oidc_display_snapshots s
		JOIN oidc_identities i ON i.id=s.oidc_identity_id AND i.user_id=s.user_id AND i.state='active'
		JOIN oidc_connections c ON c.id=i.connection_id AND c.issuer=i.issuer AND c.state='active' AND c.trust_digest IS NOT NULL
		JOIN users u ON u.id=s.user_id AND u.display_name IS NULL AND u.removed_at IS NULL
		WHERE ($1::uuid[] IS NULL OR u.id=ANY($1))
		  AND ($2::uuid IS NULL OR u.id>$2)
		ORDER BY u.id LIMIT $3`, ids, after, TimelinePageSize)
	if err != nil {
		return nil, err
	}
	snapshots, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (brewcrypto.BoundOIDCDisplay, error) {
		var snapshot brewcrypto.BoundOIDCDisplay
		binding, sealed := &snapshot.Binding, &snapshot.Sealed
		err := row.Scan(&binding.UserID, &binding.IdentityID, &binding.ConnectionID, &binding.Issuer, &binding.Subject, &sealed.Nonce, &sealed.Ciphertext, &sealed.Tag)
		return snapshot, err
	})
	if err != nil || len(snapshots) == 0 {
		return nil, err
	}
	opened, err := service.ssoProfiles.OpenOIDCDisplaysInTx(ctx, tx, snapshots)
	if err != nil {
		return nil, err
	}
	result := make([]PersonOption, len(snapshots))
	for i, plain := range opened {
		result[i] = PersonOption{ID: snapshots[i].Binding.UserID, Name: displaySnapshotName(plain)}
		clear(plain)
	}
	return result, nil
}

func displaySnapshotName(plain []byte) string {
	var profile struct {
		Name string `json:"name"`
	}
	if strictjson.Unmarshal(plain, &profile) != nil {
		return ""
	}
	return profile.Name
}
