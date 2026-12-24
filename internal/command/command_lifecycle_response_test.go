package command

import (
	"encoding/json"
	"testing"
)

func TestOwnerCommandListResponseEncodesEmptyItemsAsArray(t *testing.T) {
	t.Parallel()
	raw, err := json.Marshal(OwnerCommandListResponse(nil, ""))
	if err != nil {
		t.Fatalf("marshal empty Owner command list: %v", err)
	}
	if got, want := string(raw), `{"items":[]}`; got != want {
		t.Fatalf("empty Owner command list = %s, want %s", got, want)
	}
}
