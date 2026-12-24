// Command schemadigest records the digest of the exact executable schema bytes.
package main

import (
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"testing/fstest"

	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
)

func main() {
	schemaDir := flag.String("schema", "", "schema fragment directory")
	output := flag.String("out", "", "digest output path")
	flag.Parse()
	if *schemaDir == "" || *output == "" {
		fmt.Fprintln(os.Stderr, "schema and out are required")
		os.Exit(2)
	}
	files := fstest.MapFS{}
	entries, err := os.ReadDir(*schemaDir)
	if err != nil {
		fmt.Fprintln(os.Stderr, "read schema directory:", err)
		os.Exit(1)
	}
	for _, entry := range entries {
		if entry.IsDir() || filepath.Ext(entry.Name()) != ".sql" {
			continue
		}
		content, readErr := fs.ReadFile(os.DirFS(*schemaDir), entry.Name())
		if readErr != nil {
			fmt.Fprintln(os.Stderr, "read schema fragment:", readErr)
			os.Exit(1)
		}
		files[entry.Name()] = &fstest.MapFile{Data: content}
	}
	source, err := appschema.Build(files)
	if err != nil {
		fmt.Fprintln(os.Stderr, "build schema digest:", err)
		os.Exit(1)
	}
	target := *output
	if !filepath.IsAbs(target) {
		target = filepath.Join(*schemaDir, target)
	}
	// #nosec G306 -- the schema digest is public generated metadata, not a secret.
	if err := os.WriteFile(target, []byte(source.HexDigest()+"\n"), 0o644); err != nil {
		fmt.Fprintln(os.Stderr, "write schema digest:", err)
		os.Exit(1)
	}
}
