// Command advisory-catalogue generates advisory identity candidates from
// captured local Homebrew and OSV metadata. It can carry forward verified
// prior decisions but never performs network requests or makes new approvals.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/advisory"
)

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "advisory-catalogue:", err)
		os.Exit(1)
	}
}

func run(arguments []string, stdout, stderr io.Writer) error {
	if stdout == nil || stderr == nil {
		return errors.New("command output is unavailable")
	}
	flags := flag.NewFlagSet("advisory-catalogue", flag.ContinueOnError)
	flags.SetOutput(stderr)
	var homebrewPath, osvPath, priorPath, outputPath string
	var version, generatedAt string
	var homebrewURL, homebrewFetchedAt, homebrewTapGitHead, homebrewFetchError string
	var osvURL, osvFetchedAt, osvGeneration, osvFetchError string
	flags.StringVar(&homebrewPath, "homebrew", "", "captured Homebrew formula JSON path")
	flags.StringVar(&osvPath, "osv", "", "captured OSV JSON or all.zip path")
	flags.StringVar(&priorPath, "prior", "", "optional prior reviewed catalogue path")
	flags.StringVar(&outputPath, "output", "", "catalogue output path, or - for stdout")
	flags.StringVar(&version, "version", "candidate-v1", "catalogue version")
	flags.StringVar(&generatedAt, "generated-at", "", "deterministic RFC3339 generation timestamp")
	flags.StringVar(&homebrewURL, "homebrew-source-url", "", "Homebrew source URL recorded in provenance")
	flags.StringVar(&homebrewFetchedAt, "homebrew-fetched-at", "", "Homebrew capture RFC3339 timestamp")
	flags.StringVar(&homebrewTapGitHead, "homebrew-tap-git-head", "", "Homebrew tap revision")
	flags.StringVar(&homebrewFetchError, "homebrew-fetch-error", "", "redacted Homebrew capture error to retain")
	flags.StringVar(&osvURL, "osv-source-url", "", "OSV source URL recorded in provenance")
	flags.StringVar(&osvFetchedAt, "osv-fetched-at", "", "OSV capture RFC3339 timestamp")
	flags.StringVar(&osvGeneration, "osv-generation", "", "OSV export generation/revision")
	flags.StringVar(&osvFetchError, "osv-fetch-error", "", "redacted OSV capture error to retain")
	if err := flags.Parse(arguments); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("unexpected arguments")
	}
	if homebrewPath == "" || osvPath == "" || outputPath == "" {
		return errors.New("-homebrew, -osv, and -output are required")
	}
	homebrewRaw, err := os.ReadFile(homebrewPath) // #nosec G304 -- the offline command intentionally reads the caller-selected snapshot.
	if err != nil {
		return fmt.Errorf("read Homebrew snapshot: %w", err)
	}
	osvRaw, err := os.ReadFile(osvPath) // #nosec G304 -- the offline command intentionally reads the caller-selected snapshot.
	if err != nil {
		return fmt.Errorf("read OSV snapshot: %w", err)
	}
	homebrewMetadata, err := snapshotMetadata(homebrewURL, homebrewFetchedAt, homebrewTapGitHead, "", homebrewFetchError)
	if err != nil {
		return fmt.Errorf("homebrew metadata: %w", err)
	}
	osvMetadata, err := snapshotMetadata(osvURL, osvFetchedAt, "", osvGeneration, osvFetchError)
	if err != nil {
		return fmt.Errorf("OSV metadata: %w", err)
	}
	homebrew, err := advisory.ParseHomebrewSnapshot(homebrewRaw, homebrewMetadata)
	if err != nil {
		return err
	}
	osv, err := advisory.ParseOSVSnapshot(osvRaw, osvMetadata)
	if err != nil {
		return err
	}
	var prior *advisory.Catalogue
	if priorPath != "" {
		priorRaw, readErr := os.ReadFile(priorPath) // #nosec G304 -- the prior catalogue is an explicit offline input.
		if readErr != nil {
			return fmt.Errorf("read prior catalogue: %w", readErr)
		}
		parsed, parseErr := advisory.ParseCatalogue(priorRaw)
		if parseErr != nil {
			return fmt.Errorf("parse prior catalogue: %w", parseErr)
		}
		prior = &parsed
	}
	generated, err := parseOptionalTime(generatedAt)
	if err != nil {
		return fmt.Errorf("generated-at: %w", err)
	}
	result, err := advisory.GenerateCandidates(advisory.GenerateOptions{
		Homebrew: homebrew, OSV: osv, Version: version, GeneratedAt: generated, Prior: prior,
	})
	if err != nil {
		return err
	}
	encoded, err := advisory.MarshalCatalogue(result.Catalogue)
	if err != nil {
		return fmt.Errorf("marshal catalogue: %w", err)
	}
	if outputPath == "-" {
		if _, err := stdout.Write(encoded); err != nil {
			return fmt.Errorf("write catalogue: %w", err)
		}
	} else if err := writeFileAtomic(outputPath, encoded); err != nil {
		return fmt.Errorf("write catalogue: %w", err)
	}
	approved, pending, unverifiedUnique := result.ReviewCounts()
	if _, err := fmt.Fprintf(stderr, "generated %d rows; input drift events: %d; approved: %d; pending: %d; unverified unique: %d\n",
		len(result.Catalogue.Rows), len(result.Drifts), approved, pending, unverifiedUnique); err != nil {
		return fmt.Errorf("write summary: %w", err)
	}
	return nil
}

func writeFileAtomic(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".advisory-catalogue-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(f.Name()) }()
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

func snapshotMetadata(sourceURL, fetchedAt, tapGitHead, generation, fetchError string) (advisory.SnapshotMetadata, error) {
	parsed, err := parseOptionalTime(fetchedAt)
	if err != nil {
		return advisory.SnapshotMetadata{}, err
	}
	return advisory.SnapshotMetadata{SourceURL: sourceURL, FetchedAt: parsed, TapGitHead: tapGitHead, Generation: generation, FetchError: fetchError}, nil
}

func parseOptionalTime(value string) (time.Time, error) {
	if value == "" {
		return time.Time{}, nil
	}
	parsed, err := time.Parse(time.RFC3339Nano, value)
	if err != nil {
		return time.Time{}, err
	}
	return parsed.UTC(), nil
}
