// Package schema embeds the exact authoritative pre-v1 schema and its checked
// digest. The application package applies it; this package only owns bytes.
package schema

import (
	"embed"
	"encoding/hex"
	"errors"
	"io/fs"
	"strings"

	"github.com/m7kni/brewmdm-control-plane/db/migrations"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
)

//go:generate go run ../../tools/schemadigest -schema . -out schema.sha256

//go:embed *.sql schema.sha256
var embedded embed.FS

func Source() (appschema.Source, error) {
	sub, err := fs.Sub(embedded, ".")
	if err != nil {
		return appschema.Source{}, errors.New("open embedded schema")
	}
	built, err := appschema.BuildSQLOnly(sub)
	if err != nil {
		return appschema.Source{}, err
	}
	digestFile, err := embedded.ReadFile("schema.sha256")
	if err != nil {
		return appschema.Source{}, errors.New("read embedded schema digest")
	}
	expected, err := hex.DecodeString(strings.TrimSpace(string(digestFile)))
	if err != nil || len(expected) != len(built.Digest) {
		return appschema.Source{}, errors.New("embedded schema digest is invalid")
	}
	if !built.MatchesDigest(expected) {
		return appschema.Source{}, errors.New("embedded schema digest does not match schema fragments; run go generate ./db/schema")
	}
	return appschema.WithMigrations(built, migrations.Files)
}
