package cohort

import (
	"context"
	"crypto/sha256"
	"errors"
	"io/fs"
	"os"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb/rolefixture"
)

var (
	cohortSchemaOnce   sync.Once
	cohortSchemaSource appschema.Source
	cohortSchemaErr    error
)

func cohortDB(t *testing.T) *testdb.Harness {
	t.Helper()
	cohortSchemaOnce.Do(func() {
		root := os.DirFS("../../../db/schema")
		files := fstest.MapFS{}
		names, err := fs.Glob(root, "*.sql")
		if err != nil {
			cohortSchemaErr = err
			return
		}
		for _, name := range names {
			raw, err := fs.ReadFile(root, name)
			if err != nil {
				cohortSchemaErr = err
				return
			}
			files[name] = &fstest.MapFile{Data: raw}
		}
		cohortSchemaSource, cohortSchemaErr = appschema.Build(files)
	})
	if cohortSchemaErr != nil {
		t.Fatal(cohortSchemaErr)
	}
	return testdb.StartWithSchema(t, cohortSchemaSource)
}

func cohortSession(t *testing.T, h *testdb.Harness, role string) auth.Session {
	t.Helper()
	user, err := rolefixture.Create(t.Context(), h.ApplicationPool(), rolefixture.RoleSpec{Role: role})
	if err != nil {
		t.Fatal(err)
	}
	return signInCohortUser(t, h, user, uuid.New())
}

func signInCohortUser(t *testing.T, h *testdb.Harness, user, sid uuid.UUID) auth.Session {
	t.Helper()
	ctx := t.Context()
	digest := sha256.Sum256([]byte(sid.String()))
	csrf := sha256.Sum256([]byte("csrf-" + sid.String()))
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,idle_expires_at,absolute_expires_at)VALUES($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 day')`, sid, user, digest[:], csrf[:]); err != nil {
		t.Fatal(err)
	}
	testdb.SignIn(ctx, t, h.ApplicationPool(), sid)
	return auth.Session{ID: sid.String(), UserID: user.String(), Scope: authz.GeneralSession}
}

func seedIssuance(t *testing.T, h *testdb.Harness, session auth.Session, channel string) (uuid.UUID, []byte) {
	t.Helper()
	ctx := t.Context()
	id := uuid.New()
	digest := sha256.Sum256([]byte(id.String()))
	certificate := sha256.Sum256([]byte("certificate-" + id.String()))
	statements := []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO mdm_scep_challenges(digest,expires_at)VALUES($1,clock_timestamp()+interval '1 hour')`, []any{digest[:]}},
		{`INSERT INTO mdm_issued_profile_rights(challenge_sha256,rights_mask)VALUES($1,8191)`, []any{digest[:]}},
		{`INSERT INTO mdm_scep_identities(certificate_sha256,certificate_der,expires_at,device_channel_id)VALUES($1,$1,clock_timestamp()+interval '1 year',$2)`, []any{certificate[:], channel}},
		{`INSERT INTO mdm_issued_profile_identities(certificate_sha256,challenge_sha256)VALUES($1,$2)`, []any{certificate[:], digest[:]}},
		{`INSERT INTO mdm_profile_issuance_receipts(id,idempotency_digest,actor_user_id,request_fingerprint,challenge_sha256,profile_uuid,mdm_uuid,scep_uuid,profile_sha256,access_rights,issued_at,expires_at)VALUES($1,$2,$3,$2,$2,$4,$5,$6,$2,8191,$7::timestamptz,$7::timestamptz+interval '15 minutes')`, []any{id, digest[:], session.UserID, uuid.New(), uuid.New(), uuid.New(), time.Now().UTC()}},
	}
	for _, statement := range statements {
		if _, err := h.ApplicationPool().Exec(ctx, statement.sql, statement.args...); err != nil {
			t.Fatal(err)
		}
	}
	return id, certificate[:]
}

func TestCurrentRoleFollowsAuthenticatedIssuanceAcrossReenrolment(t *testing.T) {
	t.Parallel()
	h := cohortDB(t)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	owner := cohortSession(t, h, "owner")
	operator := cohortSession(t, h, "operator")
	enrolment, channel, generation := uuid.New(), "cohort-"+uuid.NewString(), uuid.New()
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_devices(device_channel_id,platform,model_family,authentication_generation)VALUES($1,'macos','Mac',$2)`, channel, generation); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally)VALUES($1,$2,$2,'device','com.apple.mgmt.synthetic','magic','aa',true,1)`, enrolment, channel); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask)VALUES($1,8191)`, enrolment); err != nil {
		t.Fatal(err)
	}
	server, cert := seedIssuance(t, h, owner, channel)
	if err := AnnotateProfileRole(ctx, h.ApplicationPool(), operator, server, "server"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("operator annotation=%v", err)
	}
	if err := AnnotateProfileRole(ctx, h.ApplicationPool(), owner, server, "server"); err != nil {
		t.Fatal(err)
	}
	if err := AnnotateProfileRole(ctx, h.ApplicationPool(), owner, server, "laptop"); !errors.Is(err, ErrConflict) {
		t.Fatalf("mutable role annotation=%v", err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_certificate_auth_associations(device_channel_id,certificate_sha256)VALUES($1,$2)`, channel, cert); err != nil {
		t.Fatal(err)
	}
	read := func() (ProfileRole, string) {
		t.Helper()
		tx, err := h.ApplicationPool().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		role, gen, err := ReadCurrentProfileRoleTx(ctx, tx, enrolment)
		if err != nil {
			t.Fatal(err)
		}
		return role, gen
	}
	role, gen := read()
	if !role.Current || role.Role != "server" || role.IssuanceID != server.String() || gen != generation.String() {
		t.Fatalf("server role=%+v gen=%s", role, gen)
	}
	laptop, nextCert := seedIssuance(t, h, owner, channel)
	if err := AnnotateProfileRole(ctx, h.ApplicationPool(), owner, laptop, "laptop"); err != nil {
		t.Fatal(err)
	}
	next := uuid.New()
	tx, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, `DELETE FROM mdm_certificate_auth_associations WHERE device_channel_id=$1`, channel); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, `INSERT INTO mdm_certificate_auth_associations(device_channel_id,certificate_sha256)VALUES($1,$2)`, channel, nextCert); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, `UPDATE mdm_devices SET authentication_generation=$2 WHERE device_channel_id=$1`, channel, next); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	role, gen = read()
	if !role.Current || role.Role != "laptop" || role.IssuanceID != laptop.String() || gen != next.String() {
		t.Fatalf("same enrollment role=%+v gen=%s", role, gen)
	}
	if _, err = h.ApplicationPool().Exec(ctx, `UPDATE mdm_devices SET authentication_generation=NULL WHERE device_channel_id=$1`, channel); err != nil {
		t.Fatal(err)
	}
	role, _ = read()
	if role.Current {
		t.Fatal("legacy generation acquired current role")
	}
}
