package commandorigin

import (
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

func TestMissingAuthorityIsRejectedBeforeWriting(t *testing.T) {
	t.Parallel()
	for name, origin := range map[string]Origin{
		"unset":              {},
		"unnamed duty":       Automatic(""),
		"missing account":    Personal(uuid.Nil, uuid.NullUUID{}, authz.OperationsCreate),
		"missing right":      Personal(uuid.New(), uuid.NullUUID{}, ""),
		"missing credential": Personal(uuid.New(), uuid.NullUUID{Valid: true}, authz.OperationsCreate),
	} {
		if err := Insert(t.Context(), nil, origin, uuid.New(), uuid.NewString(), "InstallProfile", nil, time.Now()); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}
