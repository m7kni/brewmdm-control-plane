// Command availabilityindexgen builds or verifies the embedded availability registry.
//
//	availabilityindexgen -out F -built-at T -source-as-of T -generator-version V [-input F]...
//	availabilityindexgen -refresh -out F -source-as-of T -generator-version V -input FORMULA -input CASK
//	availabilityindexgen -verify F
//
// Inputs are derived statements (see availabilityindex.Statements); each is read once, its
// SHA-256 recorded in the manifest and nothing else retained. Only -refresh requires a full
// list of each kind. The command prints count, bytes and digest, and fails when a ceiling is
// crossed. It writes F and F.sha256; -verify checks F against that sidecar.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/availabilityindex"
)

type list []string

func (l *list) String() string     { return strings.Join(*l, ",") }
func (l *list) Set(v string) error { *l = append(*l, v); return nil }

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "availabilityindexgen:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	flags := flag.NewFlagSet("availabilityindexgen", flag.ContinueOnError)
	refresh := flags.Bool("refresh", false, "require a full formula and cask list and use the feed timestamp as the build epoch")
	out := flags.String("out", "", "registry output path")
	fallback := flags.Bool("fallback", false, "require a full snapshot younger than the stale limit when verifying")
	verify := flags.String("verify", "", "registry path to verify against its .sha256 sidecar")
	builtAt := flags.String("built-at", "", "builtAt, canonical UTC (2006-01-02T15:04:05Z)")
	sourceAsOf := flags.String("source-as-of", "", "sourceAsOf, canonical UTC")
	version := flags.String("generator-version", "", "generator version")
	var inputs list
	flags.Var(&inputs, "input", "derived statements input (repeatable)")
	if err := flags.Parse(args); err != nil {
		return err
	}
	limits, err := availabilityindex.LimitsV1()
	if err != nil {
		return err
	}
	if *verify != "" {
		return verifyFile(*verify, limits, *fallback)
	}
	if *out == "" {
		return fmt.Errorf("-out or -verify is required")
	}
	if *refresh {
		// The same verified feeds and publication dates must produce the
		// same payload on retries and on the scheduled refresh.
		*builtAt = *sourceAsOf
	}
	built, err := time.Parse("2006-01-02T15:04:05Z", *builtAt)
	if err != nil {
		return fmt.Errorf("-built-at: %w", err)
	}
	asOf, err := time.Parse("2006-01-02T15:04:05Z", *sourceAsOf)
	if err != nil {
		return fmt.Errorf("-source-as-of: %w", err)
	}
	var lists [][]availabilityindex.Entry
	var digests []string
	for _, path := range inputs {
		raw, err := os.ReadFile(path) // #nosec G304 -- the operator names the input.
		if err != nil {
			return err
		}
		sum := sha256.Sum256(raw)
		digests = append(digests, hex.EncodeToString(sum[:]))
		entries, err := availabilityindex.ParseStatements(raw, limits)
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		lists = append(lists, entries)
	}
	entries, err := availabilityindex.MergeEntries(limits, lists...)
	if err != nil {
		return err
	}
	if *refresh {
		if err := checkPackageCounts(entries); err != nil {
			return err
		}
	}
	payload, err := availabilityindex.Encode(availabilityindex.Source{
		BuiltAt: built, SourceAsOf: asOf, GeneratorVersion: *version, InputDigests: digests, Entries: entries,
	}, limits)
	if err != nil {
		return err
	}
	registry, err := availabilityindex.Parse(payload, limits)
	if err != nil {
		return err
	}
	if err := os.WriteFile(*out, payload, 0o644); err != nil { // #nosec G306 -- a committed, non-secret artifact.
		return err
	}
	if err := os.WriteFile(*out+".sha256", []byte(registry.Digest()+"\n"), 0o644); err != nil { // #nosec G306 -- as above.
		return err
	}
	fmt.Printf("entries=%d bytes=%d sha256=%s\n", registry.Len(), registry.Bytes(), registry.Digest())
	return nil
}

func checkPackageCounts(entries []availabilityindex.Entry) error {
	// Match the shipped-list test. A successful HTTP response and a
	// valid signature alone cannot detect an incomplete upstream export.
	const minimumPackages = 5000
	counts := make(map[availabilityindex.Kind]int)
	for _, entry := range entries {
		counts[entry.Kind]++
	}
	for _, kind := range []availabilityindex.Kind{availabilityindex.KindFormula, availabilityindex.KindCask} {
		if counts[kind] < minimumPackages {
			return fmt.Errorf("%s feed has %d packages, expected at least %d, check the upstream export and retry the refresh", kind, counts[kind], minimumPackages)
		}
	}
	return nil
}

func verifyFile(path string, limits availabilityindex.Limits, fallback bool) error {
	raw, err := os.ReadFile(path) // #nosec G304 -- the operator names the path.
	if err != nil {
		return err
	}
	sidecar, err := os.ReadFile(path + ".sha256") // #nosec G304 -- as above.
	if err != nil {
		return err
	}
	registry, err := availabilityindex.Parse(raw, limits)
	if err != nil {
		return err
	}
	if strings.TrimSpace(string(sidecar)) != registry.Digest() || string(sidecar) != registry.Digest()+"\n" {
		return fmt.Errorf("%s does not match its recorded digest %q", path, strings.TrimSpace(string(sidecar)))
	}
	if fallback {
		if err := checkPackageCounts(registry.Entries()); err != nil {
			return err
		}
		fresh, err := registry.FreshnessAt(time.Now())
		if err != nil {
			return err
		}
		if fresh.Age >= limits.StaleAfter {
			return fmt.Errorf("snapshot age %s must be below %s", fresh.Age, limits.StaleAfter)
		}
		fmt.Printf("snapshot source date: %s\n", registry.Manifest().SourceAsOf.Format(time.RFC3339))
	}
	fmt.Printf("entries=%d bytes=%d sha256=%s\n", registry.Len(), registry.Bytes(), registry.Digest())
	return nil
}
