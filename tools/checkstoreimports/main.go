// Command checkstoreimports ensures every generated store package has a
// production importer. This prevents sqlc output from silently becoming dead
// code while its callers use hand-written queries instead.
package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

func main() {
	root := flag.String("root", ".", "repository root")
	flag.Parse()

	missing, err := check(*root)
	if err != nil {
		fmt.Fprintln(os.Stderr, "check generated store imports:", err)
		os.Exit(1)
	}
	if len(missing) == 0 {
		return
	}

	fmt.Fprintln(os.Stderr, "generated store packages have no non-test importers:")
	for _, path := range missing {
		fmt.Fprintln(os.Stderr, " - internal/store/"+path)
	}
	os.Exit(1)
}

func check(root string) ([]string, error) {
	absoluteRoot, err := filepath.Abs(root)
	if err != nil {
		return nil, fmt.Errorf("resolve repository root: %w", err)
	}
	modulePath, err := modulePath(filepath.Join(absoluteRoot, "go.mod"))
	if err != nil {
		return nil, err
	}
	targets, err := generatedStorePackages(absoluteRoot, modulePath)
	if err != nil {
		return nil, err
	}
	imported := make(map[string]bool, len(targets))

	err = filepath.WalkDir(absoluteRoot, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			if entry.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		if filepath.Ext(path) != ".go" || strings.HasSuffix(path, "_test.go") {
			return nil
		}

		file, parseErr := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
		if parseErr != nil {
			return fmt.Errorf("parse %s: %w", path, parseErr)
		}
		for _, spec := range file.Imports {
			importPath, unquoteErr := strconv.Unquote(spec.Path.Value)
			if unquoteErr != nil {
				return fmt.Errorf("unquote import in %s: %w", path, unquoteErr)
			}
			if name, ok := targets[importPath]; ok {
				imported[name] = true
			}
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("scan Go imports: %w", err)
	}

	missing := make([]string, 0)
	for _, path := range targets {
		if !imported[path] {
			missing = append(missing, path)
		}
	}
	sort.Strings(missing)
	return missing, nil
}

func generatedStorePackages(root, modulePath string) (map[string]string, error) {
	storeRoot := filepath.Join(root, "internal", "store")
	targets := make(map[string]string)
	err := filepath.WalkDir(storeRoot, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if !entry.IsDir() || path == storeRoot {
			return nil
		}
		generated, generatedErr := containsGeneratedGo(path)
		if generatedErr != nil {
			return generatedErr
		}
		if !generated {
			return nil
		}
		relativePath, relativeErr := filepath.Rel(storeRoot, path)
		if relativeErr != nil {
			return fmt.Errorf("resolve generated package path: %w", relativeErr)
		}
		importPath := modulePath + "/internal/store/" + filepath.ToSlash(relativePath)
		targets[importPath] = filepath.ToSlash(relativePath)
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("find generated store packages: %w", err)
	}
	return targets, nil
}

func containsGeneratedGo(directory string) (bool, error) {
	entries, err := os.ReadDir(directory)
	if err != nil {
		return false, fmt.Errorf("read generated package directory: %w", err)
	}
	for _, entry := range entries {
		if entry.IsDir() || filepath.Ext(entry.Name()) != ".go" {
			continue
		}
		// directory is discovered beneath the fixed repository internal/store root,
		// and entry names come from ReadDir rather than caller input.
		contents, readErr := os.ReadFile(filepath.Join(directory, entry.Name())) //nolint:gosec
		if readErr != nil {
			return false, fmt.Errorf("read generated package file: %w", readErr)
		}
		if strings.Contains(string(contents), "Code generated") {
			return true, nil
		}
	}
	return false, nil
}

func modulePath(goModPath string) (string, error) {
	// goModPath is the fixed go.mod child of the resolved repository root.
	file, err := os.Open(goModPath) //nolint:gosec
	if err != nil {
		return "", fmt.Errorf("read go.mod: %w", err)
	}
	defer func() { _ = file.Close() }()

	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) == 2 && fields[0] == "module" {
			return strings.Trim(fields[1], "\""), nil
		}
	}
	if err := scanner.Err(); err != nil {
		return "", fmt.Errorf("scan go.mod: %w", err)
	}
	return "", errors.New("go.mod has no module directive")
}
