package profiles

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/micromdm/plist"
)

const (
	declarativeProfileSource = "Declarative Device Management"
	maximumProfileListItems  = 4096
)

var ErrInvalidProfileListWitness = errors.New("invalid ProfileList ownership witness")

// ProfileListOwnership is the only parsed fact accepted from a command-bound
// ProfileList response. No bounded inventory projection is accepted here.
type ProfileListOwnership string

const (
	ProfileListAbsent    ProfileListOwnership = "absent"
	ProfileListNoSource  ProfileListOwnership = "present_without_source"
	ProfileListDDMSource ProfileListOwnership = "declarative_managed"
)

// ParseProfileListOwnership parses the complete authenticated command result.
// It rejects ambiguity rather than interpreting a partial or duplicate list as
// evidence that DDM ownership has ended.
func ParseProfileListOwnership(raw []byte, identifier, payloadUUID string) (ProfileListOwnership, error) {
	if len(raw) == 0 || identifier == "" || payloadUUID == "" {
		return "", ErrInvalidProfileListWitness
	}
	expectedUUID, err := uuid.Parse(payloadUUID)
	if err != nil || len(payloadUUID) != 36 {
		return "", ErrInvalidProfileListWitness
	}
	var response map[string]any
	if err := plist.Unmarshal(raw, &response); err != nil {
		return "", ErrInvalidProfileListWitness
	}
	profiles, ok := response["ProfileList"].([]any)
	if !ok || len(profiles) > maximumProfileListItems {
		return "", ErrInvalidProfileListWitness
	}
	identifiers := make(map[string]uuid.UUID, len(profiles))
	uuidIdentifiers := make(map[uuid.UUID]string, len(profiles))
	matching := 0
	var source *string
	for _, value := range profiles {
		item, ok := value.(map[string]any)
		if !ok {
			return "", ErrInvalidProfileListWitness
		}
		itemIdentifier, idOK := item["PayloadIdentifier"].(string)
		itemUUID, uuidOK := item["PayloadUUID"].(string)
		if !idOK || !uuidOK || itemIdentifier == "" || itemUUID == "" {
			return "", ErrInvalidProfileListWitness
		}
		// PostgreSQL emits lowercase UUIDs while devices may use uppercase.
		// Compare UUID values, but refuse Parse's alternate URN/compact forms.
		parsedUUID, err := uuid.Parse(itemUUID)
		if err != nil || len(itemUUID) != 36 {
			return "", ErrInvalidProfileListWitness
		}
		if previous, exists := identifiers[itemIdentifier]; exists && previous != parsedUUID {
			return "", ErrInvalidProfileListWitness
		}
		if previous, exists := uuidIdentifiers[parsedUUID]; exists && previous != itemIdentifier {
			return "", ErrInvalidProfileListWitness
		}
		identifiers[itemIdentifier], uuidIdentifiers[parsedUUID] = parsedUUID, itemIdentifier
		if itemIdentifier != identifier || parsedUUID != expectedUUID {
			continue
		}
		matching++
		if matching > 1 {
			return "", ErrInvalidProfileListWitness
		}
		if rawSource, exists := item["Source"]; exists {
			value, ok := rawSource.(string)
			if !ok || value == "" || (value != declarativeProfileSource) {
				return "", ErrInvalidProfileListWitness
			}
			source = &value
		}
	}
	if matching == 0 {
		return ProfileListAbsent, nil
	}
	if source == nil {
		return ProfileListNoSource, nil
	}
	if strings.TrimSpace(*source) != *source {
		return "", fmt.Errorf("%w: noncanonical Source", ErrInvalidProfileListWitness)
	}
	return ProfileListDDMSource, nil
}

// ObserveProfileListResult is installed as the command queue's transaction
// observer. A result is considered only when its exact in-flight CommandUUID
// has a route-action ownership row for the authenticated enrolment.
func (store *PostgresStore) ObserveProfileListResult(ctx context.Context, tx pgx.Tx, scope *mdm.TargetMutationScope, enrolmentID uuid.UUID, result mdmcommand.Result) error {
	return store.ObserveCommandResult(ctx, tx, scope, enrolmentID, result)
}
