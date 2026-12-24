package ownerread

import (
	"context"
	"crypto/sha256"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestDeviceSearchUsesOnlyReadableCurrentMetadata(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startAuthoritativeOwnerReadSchema(t)
	owner := seedOwnerReadSession(ctx, t, harness, "owner", "general", "active", false)
	fleetReader := seedOwnerReadCustomRole(ctx, t, harness, owner, authz.FleetRead)
	metadataReader := seedOwnerReadCustomRole(ctx, t, harness, owner, authz.FleetRead, authz.FleetMetadataRead)
	service := newOwnerReadTestService(t, harness, 1)
	now := time.Now().UTC()
	seedOwnerReadDevice(ctx, t, harness, owner.UserID, "Earlier device", "lab", now)
	device := seedOwnerReadDevice(ctx, t, harness, owner.UserID, "Target device", "lab", now)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := harness.ApplicationPool().Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO device_details(device_id,asset_tag,department,location,updated_by_user_id,updated_at)
		VALUES ($1,'fixture_%tag','Quality desk','South wing',$2,$3)`, device, owner.UserID, now)
	exec(`INSERT INTO device_custodian_assignments(id,device_id,label,effective_from,effective_until,assigned_by_user_id,recorded_at)
		VALUES (gen_random_uuid(),$1,'Former holder',$3::timestamptz - interval '2 hours',$3::timestamptz - interval '1 hour',$2,$3),
		       (gen_random_uuid(),$1,'Stockroom holder',$3,NULL,$2,$3)`, device, owner.UserID, now)
	identity := testdb.EnsureIdentity(ctx, t, harness.ApplicationPool(), metadataReader.UserID)
	exec(`UPDATE users SET display_name='Synthetic Person',display_name_source='scim',display_name_updated_at=$2 WHERE id=$1`, metadataReader.UserID, now)
	exec(`INSERT INTO scim_identities(id,external_id,user_name,user_id,oidc_identity_id,oidc_issuer,oidc_subject,active,created_at,updated_at)
		SELECT gen_random_uuid(),'fixture-person','assigned@example.test',user_id,id,issuer,subject,true,$2,$2 FROM oidc_identities WHERE id=$1`, identity, now)
	exec(`INSERT INTO device_directory_assignments(id,device_id,kind,provider,subject_id,source,verified,started_at)
		SELECT gen_random_uuid(),$1,'user',issuer,subject,'manual',true,$3 FROM oidc_identities WHERE id=$2`, device, identity, now)

	if err := service.SetEmailIndex(fakeEmailIndex{}); err != nil {
		t.Fatal(err)
	}
	verifiedEmail := "person.verified@example.test"
	otherIdentity := identity
	index := sha256.Sum256([]byte(verifiedEmail))
	exec(`INSERT INTO user_email_identities(id,user_id,blind_index_version,blind_index,nonce,ciphertext,tag,state,source,oidc_identity_id)
		SELECT gen_random_uuid(),user_id,1,$2,decode('000000000000000000000000','hex'),'\x01'::bytea,decode('00000000000000000000000000000000','hex'),'verified','oidc',id
		FROM oidc_identities WHERE id=$1`, otherIdentity, index[:])

	assertMatches := func(session auth.Session, query, want string) {
		t.Helper()
		page, err := service.ListDevicesQuery(ctx, session, ListQuery{Search: query, Sort: "name", Direction: "asc"})
		if err != nil {
			t.Fatalf("search %q: %v", query, err)
		}
		if want == "" {
			if len(page.Items) != 0 || page.NextCursor != nil {
				t.Fatalf("search %q disclosed a match: %+v", query, page)
			}
		} else if len(page.Items) != 1 || page.Items[0].ID != want || page.NextCursor != nil {
			t.Fatalf("search %q: want only %s, got %+v", query, want, page)
		}
	}
	assertMatches(fleetReader, "Target device", device)
	for _, query := range []string{"FIXTURE_%TAG", "quality desk", "south wing", "stockroom holder", "synthetic person", "assigned@example.test"} {
		assertMatches(metadataReader, query, device)
		assertMatches(fleetReader, query, "")
	}
	for _, query := range []string{"former holder", "fixture%tag", "subject-"} {
		assertMatches(metadataReader, query, "")
	}
	// The verified contact address is stored encrypted, so only a whole address
	// matches, through its blind index, and only for a metadata reader.
	assertMatches(metadataReader, verifiedEmail, device)
	assertMatches(metadataReader, "person.verified@EXAMPLE.test", device)
	assertMatches(fleetReader, verifiedEmail, "")
	assertMatches(metadataReader, verifiedEmail[:len(verifiedEmail)-1], "")
	assertMatches(metadataReader, "other.person@example.test", "")
}

type fakeEmailIndex struct{}

func (fakeEmailIndex) EmailBlindIndex(_ context.Context, canonical []byte) ([32]byte, error) {
	return sha256.Sum256(canonical), nil
}
