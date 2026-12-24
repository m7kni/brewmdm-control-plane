package repotest

import (
	"go/parser"
	"sync"
	"testing"
)

func TestParseFileSeparatesNamesModesAndErrors(t *testing.T) {
	t.Parallel()
	source := []byte("// Package plant is a fixture.\npackage plant")
	set, plain, err := ParseFile("one.go", source, 0)
	if err != nil {
		t.Fatal(err)
	}
	var readers sync.WaitGroup
	for range 8 {
		readers.Go(func() {
			otherSet, other, err := ParseFile("one.go", source, 0)
			if err != nil || set != otherSet || plain != other {
				t.Errorf("concurrent reader got a different parse: %v", err)
			}
		})
	}
	readers.Wait()
	if _, commented, err := ParseFile("one.go", source, parser.ParseComments); err != nil || commented.Doc == nil || plain.Doc != nil {
		t.Fatalf("comment modes overlapped: %v", err)
	}
	if otherSet, other, err := ParseFile("two.go", source, 0); err != nil || otherSet.Position(other.Pos()).Filename != "two.go" {
		t.Fatalf("lost the second source location: %v", err)
	}
	if _, _, err := ParseFile("one.go", []byte("package"), 0); err == nil {
		t.Fatal("a previous parse hid a syntax error")
	}
}
