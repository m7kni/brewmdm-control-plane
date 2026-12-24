package repotest

import (
	"go/ast"
	"go/parser"
	"go/token"
	"sync"
)

type sourceKey struct {
	path, source string
	mode         parser.Mode
}

type parsedFile struct {
	once sync.Once
	set  *token.FileSet
	file *ast.File
	err  error
}

var parsedFiles sync.Map // sourceKey -> *parsedFile, local to one go test binary.

// ParseFile shares a read-only syntax tree and its positions between guards.
// Callers still read through their own filesystem. The exact bytes are part
// of the key so an edited file or a fixture at the same path is scanned afresh.
func ParseFile(path string, source []byte, mode parser.Mode) (*token.FileSet, *ast.File, error) {
	key := sourceKey{path, string(source), mode}
	value, _ := parsedFiles.LoadOrStore(key, new(parsedFile))
	parsed := value.(*parsedFile)
	parsed.once.Do(func() {
		parsed.set = token.NewFileSet()
		parsed.file, parsed.err = parser.ParseFile(parsed.set, path, source, mode)
	})
	return parsed.set, parsed.file, parsed.err
}
