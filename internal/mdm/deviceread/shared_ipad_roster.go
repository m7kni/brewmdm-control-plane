package deviceread

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	mdminventory "github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
)

// EnrolmentSharedIPadRoster is the last valid roster, not live login state.
// Before a valid observation both fields are null; an observed empty list is [].
type EnrolmentSharedIPadRoster struct {
	ObservedAt *time.Time                `json:"observedAt"`
	Users      []EnrolmentSharedIPadUser `json:"users"`
}

// EnrolmentSharedIPadUser holds only the Shared iPad UserList fields shown on
// the enrolment. Storage is in decimal byte strings to keep it exact in JSON.
type EnrolmentSharedIPadUser struct {
	UserName       string  `json:"userName"`
	IsLoggedIn     *bool   `json:"isLoggedIn,omitempty"`
	HasDataToSync  *bool   `json:"hasDataToSync,omitempty"`
	DataQuotaBytes *string `json:"dataQuotaBytes,omitempty"`
	DataUsedBytes  *string `json:"dataUsedBytes,omitempty"`
}

func readSharedIPadRoster(ctx context.Context, tx pgx.Tx, id uuid.UUID) (EnrolmentSharedIPadRoster, error) {
	var observed time.Time
	var countJSON, fieldsJSON []byte
	// Bind the marker to its own acknowledged queue/result on this device
	// enrolment, and take rows only from that exact projection. The result
	// timestamp can change on replay; the fact timestamp cannot.
	err := tx.QueryRow(ctx, `SELECT f.observed_at, f.value,
 COALESCE((SELECT jsonb_object_agg(u.path,u.value) FROM mdm_inventory_facts u
           WHERE u.enrolment_id=f.enrolment_id AND u.command_id=f.command_id
             AND u.request_type=f.request_type AND u.observed_at=f.observed_at
             AND u.path LIKE 'UserList/Users/%'), '{}'::jsonb)
 FROM mdm_inventory_facts f`+mdminventory.AcknowledgedInformationJoins+`
 WHERE f.enrolment_id=$1 AND f.request_type='UserList' AND f.path=$2`, id, mdminventory.SharedIPadUserListObservationPath).Scan(&observed, &countJSON, &fieldsJSON)
	if errors.Is(err, pgx.ErrNoRows) {
		return EnrolmentSharedIPadRoster{}, nil
	}
	if err != nil {
		return EnrolmentSharedIPadRoster{}, err
	}
	var count *int
	var fields map[string]json.RawMessage
	if json.Unmarshal(countJSON, &count) != nil || count == nil || *count < 0 ||
		json.Unmarshal(fieldsJSON, &fields) != nil || *count > len(fields) {
		return EnrolmentSharedIPadRoster{}, nil
	}
	users := make([]EnrolmentSharedIPadUser, *count)
	for i := range users {
		prefix := "UserList/Users/" + strconv.Itoa(i) + "/"
		read := func(key string, dst any) bool {
			value, present := fields[prefix+key]
			return !present || json.Unmarshal(value, dst) == nil
		}
		user := &users[i]
		var quota, used *uint64
		if !read("UserName", &user.UserName) || user.UserName == "" ||
			!read("IsLoggedIn", &user.IsLoggedIn) || !read("HasDataToSync", &user.HasDataToSync) ||
			!read("DataQuota", &quota) || !read("DataUsed", &used) {
			return EnrolmentSharedIPadRoster{}, nil
		}
		if quota != nil {
			value := strconv.FormatUint(*quota, 10)
			user.DataQuotaBytes = &value
		}
		if used != nil {
			value := strconv.FormatUint(*used, 10)
			user.DataUsedBytes = &value
		}
	}
	return EnrolmentSharedIPadRoster{ObservedAt: utcTime(&observed), Users: users}, nil
}
