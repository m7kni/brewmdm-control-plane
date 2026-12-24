package fleetbrewfilesuite

import (
	"crypto/sha256"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
)

func TestManualEnrolmentRetryTimeIsForTheLastBrowserIssuance(t *testing.T) {
	t.Parallel()
	kit := newAgentKit(t, func(kit *agentKit, config *httpapi.RouterConfig) {
		config.MDMEnrolmentLifecycle = &httpapi.MDMEnrolmentLifecycleRoutesConfig{Sessions: kit.sessions, Service: enrolmentProfileLifecycle(kit), ExpectedOrigin: agentKitOrigin}
	})
	const path = "/api/v1/mdm/enrolment-profiles"
	var now time.Time
	if err := kit.pool.QueryRow(kit.ctx, `SELECT date_trunc('second', clock_timestamp())`).Scan(&now); err != nil {
		t.Fatal(err)
	}
	// Seed retained evidence only; this test neither signs a device check-in
	// nor changes what any check-in may do.
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := kit.pool.Exec(kit.ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	lineage := func(seed string, consumedAt time.Time) [32]byte {
		t.Helper()
		digest := sha256.Sum256([]byte(seed))
		exec(`INSERT INTO mdm_scep_challenges(digest,expires_at,consumed_at) VALUES($1,$2,$3)`, digest[:], consumedAt.Add(mdm.FirstTokenUpdateWindow), consumedAt)
		exec(`INSERT INTO mdm_issued_profile_rights(challenge_sha256,rights_mask) VALUES($1,8191)`, digest[:])
		return digest
	}
	identity := func(seed string, challenge [32]byte, at time.Time, channel *string, revoked *time.Time) [32]byte {
		t.Helper()
		der := []byte(seed)
		digest := sha256.Sum256(der)
		exec(`INSERT INTO mdm_scep_identities(certificate_sha256,certificate_der,expires_at,issued_at,device_channel_id,revoked_at) VALUES($1,$2,$3,$4,$5,$6)`, digest[:], der, now.Add(time.Hour), at, channel, revoked)
		exec(`INSERT INTO mdm_issued_profile_identities(certificate_sha256,challenge_sha256) VALUES($1,$2)`, digest[:], challenge[:])
		return digest
	}
	seed := func(owner, channel string, enrolment uuid.UUID, holderAt, downloadAt, refusalAt time.Time) (uuid.UUID, [32]byte) {
		t.Helper()
		exec(`INSERT INTO mdm_devices(device_channel_id,authentication_generation,created_at,updated_at) VALUES($1,$2,$3,$3)`, channel, uuid.New(), holderAt)
		holder := identity(channel+" fixture holder", lineage(channel+" holder lineage", holderAt), holderAt, &channel, nil)
		exec(`INSERT INTO mdm_certificate_auth_associations(device_channel_id,certificate_sha256,created_at) VALUES($1,$2,$3)`, channel, holder[:], holderAt)
		subject := uuid.NewSHA1(uuid.NameSpaceURL, []byte("brewmdm:mdm-device:"+channel))
		kind := audit.MDMRebindSubjectDeviceChannel
		if enrolment != uuid.Nil {
			// TokenUpdate settled the old lineage before the refusal.
			tokenAt := holderAt.Add(time.Second)
			exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,token_update_tally,topic,push_magic,token_hex,created_at,updated_at,last_seen_at) VALUES($1,$2,$2,'device',true,1,'fixture-topic','fixture-push','00',$3,$3,$3)`, enrolment, channel, tokenAt)
			exec(`INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask,issued_at) VALUES($1,8191,$2)`, enrolment, tokenAt)
			subject, kind = enrolment, audit.MDMRebindSubjectEnrolment
		}
		issuance := uuid.New()
		challenge := lineage(channel+" download lineage", downloadAt)
		exec(`INSERT INTO mdm_profile_issuance_receipts(id,idempotency_digest,actor_user_id,request_fingerprint,challenge_sha256,profile_uuid,mdm_uuid,scep_uuid,profile_sha256,access_rights,issued_at,expires_at) VALUES($1,$2,$3,$2,$2,$4,$5,$6,$2,8191,$7::timestamptz,$7::timestamptz+interval '15 minutes')`, issuance, challenge[:], owner, uuid.New(), uuid.New(), uuid.New(), downloadAt)
		// The check-in producer audits in UTC and, since the owner ruling on
		// #2884, leaves the refused identity unrevoked.
		refusalAt = refusalAt.UTC()
		refused := identity(channel+" fixture refused certificate", challenge, downloadAt, nil, nil)
		entry, err := audit.NewMDMEnrolmentRebindRefused(audit.Server(), subject, kind, refused, refusalAt)
		if err != nil {
			t.Fatal(err)
		}
		tx, err := kit.pool.Begin(kit.ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(kit.ctx) }()
		if err = audit.NewPostgresAppender().Append(kit.ctx, tx, entry); err != nil {
			t.Fatal(err)
		}
		if err = tx.Commit(kit.ctx); err != nil {
			t.Fatal(err)
		}
		return issuance, holder
	}
	older, _ := seed(kit.owner.UserID, "fixture-other-channel", uuid.Nil, now.Add(-8*time.Minute), now.Add(-5*time.Minute), now.Add(-10*time.Second))
	holderAt := now.Add(-3 * time.Minute)
	const firstChannel = "fixture-manual-retry-channel"
	latest, holder := seed(kit.owner.UserID, firstChannel, uuid.Nil, holderAt, now.Add(-time.Minute), now.Add(-20*time.Second))
	otherOwner := seedAPITokenBrowserSession(kit.ctx, t, kit.h, authz.Owner)
	otherOwnersLatest, _ := seed(otherOwner.UserID, "fixture-other-owner-channel", uuid.Nil, now.Add(-4*time.Minute), now.Add(-30*time.Second), now.Add(-5*time.Second))
	load := func() map[uuid.UUID]*time.Time {
		t.Helper()
		w := kit.console(http.MethodGet, path, "", "")
		if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("profile list = %d, want a no-store success", w.Code)
		}
		// Read the wire shape so this assertion also compiles against the unfixed route.
		var list struct {
			Profiles []struct {
				IssuanceID     uuid.UUID  `json:"issuanceId"`
				RetryNotBefore *time.Time `json:"retryNotBefore"`
			}
		}
		kit.decode(w, &list)
		result := map[uuid.UUID]*time.Time{}
		for _, row := range list.Profiles {
			result[row.IssuanceID] = row.RetryNotBefore
		}
		return result
	}
	found := load()
	want := holderAt.Add(mdm.FirstTokenUpdateWindow)
	if got := found[latest]; got == nil || !got.Equal(want) {
		t.Fatalf("last issuance retry time = %v, want the matching hold deadline %v", got, want)
	}
	if found[older] != nil || found[otherOwnersLatest] != nil {
		t.Fatal("an older issuance or another Owner's issuance returned a retry time")
	}
	if _, err := kit.h.MigrationPool().Exec(kit.ctx, `UPDATE mdm_scep_identities SET expires_at=$2 WHERE certificate_sha256=$1`, holder[:], now.Add(-10*time.Second)); err != nil {
		t.Fatal(err)
	}
	if got := load()[latest]; got != nil {
		t.Fatalf("expired holding identity returned a stale deadline: %v", got)
	}

	// Model the persisted result of a successful Authenticate with a new
	// lineage: the old association is gone and the generation has rotated.
	// The replacement has not sent TokenUpdate, so it must hold temporarily.
	replace := func(channel string, enrolment uuid.UUID, old [32]byte, issuedAt, attachedAt time.Time) {
		t.Helper()
		if enrolment != uuid.Nil {
			tx, err := kit.pool.Begin(kit.ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(kit.ctx) }()
			if err := mdm.ArchiveIssuedRights(kit.ctx, tx, channel, attachedAt); err != nil {
				t.Fatal(err)
			}
			if err := tx.Commit(kit.ctx); err != nil {
				t.Fatal(err)
			}
			exec(`UPDATE mdm_enrolments SET enabled=false,checked_out=false,token_update_tally=0,topic=NULL,push_magic=NULL,token_hex=NULL,updated_at=$2,last_seen_at=$2 WHERE id=$1`, enrolment, attachedAt)
		}
		exec(`UPDATE mdm_scep_identities SET revoked_at=$2 WHERE certificate_sha256=$1`, old[:], attachedAt)
		exec(`DELETE FROM mdm_certificate_auth_associations WHERE device_channel_id=$1`, channel)
		exec(`UPDATE mdm_devices SET authentication_generation=gen_random_uuid(),updated_at=$2 WHERE device_channel_id=$1`, channel, attachedAt)
		replacement := identity(channel+" replacement holder", lineage(channel+" replacement lineage", issuedAt), issuedAt, &channel, nil)
		exec(`INSERT INTO mdm_certificate_auth_associations(device_channel_id,certificate_sha256,created_at) VALUES($1,$2,$3)`, channel, replacement[:], attachedAt)
	}
	requireTimedHold := func(channel string, enrolment uuid.UUID, want time.Time) {
		t.Helper()
		hold, err := mdm.ReadDeviceChannelHold(kit.ctx, kit.pool, channel)
		if err != nil || !hold.Held || hold.Enrolment != enrolment || hold.Until == nil || !hold.Until.Equal(want) {
			t.Fatalf("replacement fixture did not establish a new timed hold until %v: %+v, %v", want, hold, err)
		}
	}
	requireNoRetry := func(issuance uuid.UUID, subjectKind string) {
		t.Helper()
		got, ok := load()[issuance]
		if !ok || got != nil {
			t.Fatalf("%s refusal after replacement: issuance present=%t, retry time=%v, want a listed issuance with no retry time", subjectKind, ok, got)
		}
	}
	// The first channel had no enrolment. A replacement can be issued before
	// the refusal, but did not own the channel until after the old hold ended.
	firstReplacementAt := now.Add(-40 * time.Second)
	replace(firstChannel, uuid.Nil, holder, firstReplacementAt, now.Add(-5*time.Second))
	requireTimedHold(firstChannel, uuid.Nil, firstReplacementAt.Add(mdm.FirstTokenUpdateWindow))
	requireNoRetry(latest, "device-channel")

	const reenrolledChannel = "fixture-reenrolled-retry-channel"
	enrolment := uuid.New()
	refused, previous := seed(kit.owner.UserID, reenrolledChannel, enrolment, now.Add(-2*time.Minute), now.Add(-15*time.Second), now.Add(-12*time.Second))
	hold, err := mdm.ReadDeviceChannelHold(kit.ctx, kit.pool, reenrolledChannel)
	if err != nil || !hold.Held || hold.Enrolment != enrolment || hold.Until != nil {
		t.Fatalf("original fixture did not establish an untimed hold on the refusal subject: %+v, %v", hold, err)
	}
	if got, ok := load()[refused]; !ok || got != nil {
		t.Fatalf("original untimed hold: issuance present=%t, retry time=%v", ok, got)
	}
	// CheckOut permits a new lineage to authenticate to the same channel.
	// Re-authentication clears checked_out but retains the enrolment UUID.
	exec(`UPDATE mdm_enrolments SET enabled=false,checked_out=true,token_update_tally=0,topic=NULL,push_magic=NULL,token_hex=NULL,updated_at=$2 WHERE id=$1`, enrolment, now.Add(-11*time.Second))
	secondReplacementAt := now.Add(-10 * time.Second)
	replace(reenrolledChannel, enrolment, previous, secondReplacementAt, now.Add(-5*time.Second))
	deadline := secondReplacementAt.Add(mdm.FirstTokenUpdateWindow)
	requireTimedHold(reenrolledChannel, enrolment, deadline)
	requireNoRetry(refused, "enrolment")
	requireTimedHold(reenrolledChannel, enrolment, deadline) // The read does not release the hold.
}
