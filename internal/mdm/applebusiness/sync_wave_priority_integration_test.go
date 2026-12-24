package applebusiness

import (
	"fmt"
	"slices"
	"testing"

	"github.com/google/uuid"
)

// A device in an open migration wave has its detail read ahead of devices
// that have waited longer, and the others still get a share of every pass.
func TestSyncReadsDetailForOpenMigrationWavesFirst(t *testing.T) {
	withLimits(t, 10, 5)
	ctx := t.Context()
	d := startOrgDatabase(t)
	owner := d.session(t, "owner")
	// IDs sort in listing order, so without a wave DEV-00 to DEV-04 go first.
	var page []string
	for index := range 12 {
		page = append(page, fmt.Sprintf("DEV-%02d", index))
	}
	p := &pagedFixture{org: [][]string{page}, linked: [][]string{{}}}
	s, err := NewSync(newPagedFixture(t, p), d.pool, fixtureServerID)
	if err != nil {
		t.Fatal(err)
	}
	wave := func(name string, open bool, devices ...string) {
		t.Helper()
		id := uuid.New()
		d.exec(t, `INSERT INTO mdm_migration_waves(id,name,created_by_user_id,created_at,updated_at,closed_at,closed_by_user_id)
VALUES($1,$2,$3,now(),now(),CASE WHEN $4 THEN NULL ELSE now() END,CASE WHEN $4 THEN NULL ELSE $3::uuid END)`, id, name, owner.UserID, open)
		for _, device := range devices {
			d.exec(t, `INSERT INTO mdm_migration_wave_devices(wave_id,serial_number,in_open_wave,added_by_user_id,added_at) VALUES($1,$2,$3,$4,now())`, id, "SER-"+device, open, owner.UserID)
		}
	}
	wave("Open", true, "DEV-06", "DEV-07", "DEV-08", "DEV-09", "DEV-10", "DEV-11")
	wave("Closed", false, "DEV-05")

	read := func() []string {
		t.Helper()
		rows, err := d.h.MigrationPool().Query(ctx, `SELECT org_device_id FROM apple_business_org_devices WHERE detail_observed_at IS NOT NULL ORDER BY 1`)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var ids []string
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				t.Fatal(err)
			}
			ids = append(ids, id)
		}
		return ids
	}
	if _, err := s.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if got, want := read(), []string{"DEV-00", "DEV-06", "DEV-07", "DEV-08", "DEV-09"}; !slices.Equal(got, want) {
		t.Fatalf("first pass read %v, want %v", got, want)
	}
}

func TestDetailQueueSharesAPassBetweenWavesAndTheRest(t *testing.T) {
	t.Parallel()
	queue := detailQueue{}
	for _, id := range []OrgDeviceID{"a", "b", "c", "d", "e", "f"} {
		queue.order = append(queue.order, detailKey{id: id})
	}
	waved := map[OrgDeviceID]bool{"d": true, "e": true, "f": true, "gone": true}
	for _, test := range []struct {
		reads int
		first map[OrgDeviceID]bool
		want  []OrgDeviceID
	}{
		{0, waved, nil},
		{1, waved, []OrgDeviceID{"d"}},
		{2, waved, []OrgDeviceID{"d", "a"}},
		{3, waved, []OrgDeviceID{"d", "e", "a"}},
		{5, waved, []OrgDeviceID{"d", "e", "f", "a", "b"}},
		{50, waved, []OrgDeviceID{"d", "e", "f", "a", "b", "c"}},
		{3, nil, []OrgDeviceID{"a", "b", "c"}},
	} {
		if got := queue.head(test.reads, test.first); !slices.Equal(got, test.want) {
			t.Errorf("head(%d) = %v, want %v", test.reads, got, test.want)
		}
	}
}
