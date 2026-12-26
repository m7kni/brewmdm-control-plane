package audit

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// The wrapped constraints admit only the new event's closed shape: they must
// not open the event vocabulary, and the prior vocabulary must keep working.
func TestMDMConfigurationWithdrawnAuditSQL(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	directory := os.DirFS("../../db/schema")
	names, err := fs.Glob(directory, "*.sql")
	if err != nil {
		t.Fatal(err)
	}
	files := fstest.MapFS{}
	for _, name := range names {
		content, readErr := fs.ReadFile(directory, name)
		if readErr != nil {
			t.Fatal(readErr)
		}
		files[name] = &fstest.MapFile{Data: content}
	}
	source, err := appschema.Build(files)
	if err != nil {
		t.Fatal(err)
	}
	h := testdb.StartWithSchema(t, source)
	actor, subject := uuid.New(), uuid.New()
	if _, err = h.ApplicationPool().Exec(ctx, `WITH person AS (INSERT INTO users(id,state) VALUES ($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'operator',false FROM person`, actor); err != nil {
		t.Fatal(err)
	}
	insert := func(event string, withActor bool, withSubject bool, data string) error {
		var a, s any
		if withActor {
			a = actor
		}
		if withSubject {
			s = subject
		}
		_, err := h.ApplicationPool().Exec(ctx, `INSERT INTO audit_events(event_type,actor_user_id,subject_id,occurred_at,data) VALUES($1,$2,$3,clock_timestamp(),$4::jsonb)`, event, a, s, data)
		return err
	}
	valid := `{"schemaVersion":1,"configurationKind":"declaration","configuration":"` + uuid.NewString() + `","previewId":"` + uuid.NewString() + `","devices":3,"directTargets":1,"layerTargets":0,"cohortTargets":2,"publicationId":"` + uuid.NewString() + `"}`
	if err = insert("mdm.configuration.withdrawn", true, true, valid); err != nil {
		t.Fatalf("valid event refused: %v", err)
	}
	profile := strings.NewReplacer(`"declaration"`, `"profile"`, `"cohortTargets":2`, `"cohortTargets":0`, `"layerTargets":0`, `"layerTargets":2`).Replace(valid)
	profile = strings.Replace(profile, profile[strings.Index(profile, `"publicationId":`):], `"publicationId":null}`, 1)
	if err = insert("mdm.configuration.withdrawn", true, true, profile); err != nil {
		t.Fatalf("profile event without cohort refused: %v", err)
	}
	// The acknowledgement pair is additive, optional and closed.
	fingerprint := strings.Repeat("ab", 32)
	pair := `,"deadlineAcknowledgements":2,"deadlineMutationFingerprint":"` + fingerprint + `"}`
	withPair := func(data string) string { return strings.TrimSuffix(data, "}") + pair }
	if err = insert("mdm.configuration.withdrawn", true, true, withPair(valid)); err != nil {
		t.Fatalf("acknowledged event refused: %v", err)
	}
	if err = insert("mdm.configuration.withdrawn", true, true, withPair(profile)); err != nil {
		t.Fatalf("acknowledged profile event refused: %v", err)
	}
	for name, bad := range map[string]struct {
		actor, subject bool
		data           string
	}{
		"count without fingerprint": {true, true, strings.TrimSuffix(valid, "}") + `,"deadlineAcknowledgements":2}`},
		"fingerprint without count": {true, true, strings.TrimSuffix(valid, "}") + `,"deadlineMutationFingerprint":"` + fingerprint + `"}`},
		"zero count":                {true, true, strings.Replace(withPair(valid), `"deadlineAcknowledgements":2`, `"deadlineAcknowledgements":0`, 1)},
		"negative count":            {true, true, strings.Replace(withPair(valid), `"deadlineAcknowledgements":2`, `"deadlineAcknowledgements":-2`, 1)},
		"fractional count":          {true, true, strings.Replace(withPair(valid), `"deadlineAcknowledgements":2`, `"deadlineAcknowledgements":2.5`, 1)},
		"string count":              {true, true, strings.Replace(withPair(valid), `"deadlineAcknowledgements":2`, `"deadlineAcknowledgements":"2"`, 1)},
		"uppercase fingerprint":     {true, true, strings.Replace(withPair(valid), fingerprint, strings.ToUpper(fingerprint), 1)},
		"short fingerprint":         {true, true, strings.Replace(withPair(valid), fingerprint, fingerprint[:63], 1)},
		"null fingerprint":          {true, true, strings.Replace(withPair(valid), `"`+fingerprint+`"`, `null`, 1)},
		"a reason beside the pair":  {true, true, withPair(valid)[:len(withPair(valid))-1] + `,"reason":"x"}`},
		"an extension beside it":    {true, true, withPair(valid)[:len(withPair(valid))-1] + `,"deadlineExtensions":[]}`},
	} {
		err := insert("mdm.configuration.withdrawn", bad.actor, bad.subject, bad.data)
		var pgError *pgconn.PgError
		if !errors.As(err, &pgError) || pgError.Code != "23514" {
			t.Errorf("%s: err=%v, want a CHECK violation", name, err)
		}
	}
	for name, bad := range map[string]struct {
		actor, subject bool
		data           string
	}{
		"no actor":                     {false, true, valid},
		"no subject":                   {true, false, valid},
		"extra key":                    {true, true, strings.Replace(valid, `"devices":3`, `"devices":3,"deviceIds":[]`, 1)},
		"missing key":                  {true, true, strings.Replace(valid, `"layerTargets":0,`, ``, 1)},
		"unknown kind":                 {true, true, strings.Replace(valid, `"declaration"`, `"app"`, 1)},
		"bad preview id":               {true, true, strings.Replace(valid, `"previewId":"`, `"previewId":"x`, 1)},
		"negative devices":             {true, true, strings.Replace(valid, `"devices":3`, `"devices":-3`, 1)},
		"fractional targets":           {true, true, strings.Replace(valid, `"directTargets":1`, `"directTargets":1.5`, 1)},
		"string count":                 {true, true, strings.Replace(valid, `"devices":3`, `"devices":"3"`, 1)},
		"publication null with cohort": {true, true, valid[:strings.Index(valid, `"publicationId":`)] + `"publicationId":null}`},
		"v2":                           {true, true, strings.Replace(valid, `"schemaVersion":1`, `"schemaVersion":2`, 1)},
		"empty reference":              {true, true, strings.Replace(valid, `"configuration":"`+between(valid, `"configuration":"`, `"`)+`"`, `"configuration":""`, 1)},
	} {
		err := insert("mdm.configuration.withdrawn", bad.actor, bad.subject, bad.data)
		var pgError *pgconn.PgError
		if !errors.As(err, &pgError) || pgError.Code != "23514" {
			t.Errorf("%s: err=%v, want a CHECK violation", name, err)
		}
	}
	// The wrapper does not open the vocabulary, and prior shapes still hold.
	var pgError *pgconn.PgError
	if err = insert("mdm.configuration.withdrawn.extra", true, true, valid); !errors.As(err, &pgError) || pgError.Code != "23503" {
		t.Errorf("unknown event admitted: %v", err)
	}
	if err = insert("mdm.declaration.unassigned", true, true, `{}`); !errors.As(err, &pgError) || pgError.Code != "23514" {
		t.Errorf("prior event shape no longer enforced: %v", err)
	}
	if err = insert("mdm.declaration.unassigned", true, true, `{"schemaVersion":1,"declarationId":"`+uuid.NewString()+`"}`); err != nil {
		t.Errorf("prior event refused: %v", err)
	}
}

func between(text, start, end string) string {
	i := strings.Index(text, start)
	if i < 0 {
		return ""
	}
	rest := text[i+len(start):]
	return rest[:strings.Index(rest, end)]
}
