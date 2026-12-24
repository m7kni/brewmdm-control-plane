package fleetclient

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

type directoryBinding struct {
	parent *os.Root
	name   string
	root   *os.Root
	info   fs.FileInfo
}
type treeRoot struct {
	root     *os.Root
	bindings []directoryBinding
}

func (t *treeRoot) close() {
	for i := len(t.bindings) - 1; i >= 0; i-- {
		_ = t.bindings[i].root.Close()
	}
}

// Open every component from an already pinned parent, refuse links, and bind
// the Root to the no-follow descriptor before exposing it to any caller.
func acquireTree(directory string, create bool, hooks rootHooks) (*treeRoot, error) {
	absolute, err := filepath.Abs(directory)
	if err != nil {
		return nil, errTree
	}
	if create && absolute == string(os.PathSeparator) {
		return nil, errTree
	}
	base, err := os.OpenRoot(string(os.PathSeparator))
	if err != nil {
		return nil, errTree
	}
	initial, err := base.Stat(".")
	if err != nil {
		_ = base.Close()
		return nil, errTree
	}
	tree := &treeRoot{root: base, bindings: []directoryBinding{{root: base, info: initial}}}
	good := false
	defer func() {
		if !good {
			tree.close()
		}
	}()
	parts := strings.Split(strings.TrimPrefix(absolute, string(os.PathSeparator)), string(os.PathSeparator))
	current := ""
	for i, part := range parts {
		if part == "" {
			continue
		}
		parent := tree.root
		current += string(os.PathSeparator) + part
		if create && i == len(parts)-1 {
			// Creation changes parent metadata. Every ancestor must be trusted against
			// other users before mkdir; equivalent-UID/privileged attackers are outside
			// this boundary. This closes the mkdir-to-first-stat provenance gap.
			for _, binding := range tree.bindings {
				if !trustedExportDirectory(binding.root, binding.info) {
					return nil, errTree
				}
			}
			if err = tree.verify(); err != nil {
				return nil, err
			}
			if err = parent.Mkdir(part, 0700); err != nil {
				if errors.Is(err, os.ErrExist) {
					return nil, errExportExists
				}
				return nil, errTree
			}
			refreshed, e := parent.Stat(".")
			if e != nil {
				return nil, errTree
			}
			tree.bindings[len(tree.bindings)-1].info = refreshed
		}
		before, e := parent.Lstat(part)
		if e != nil || !before.IsDir() || before.Mode()&os.ModeSymlink != 0 {
			return nil, errTree
		}
		hooks.before(current)
		pin, e := parent.OpenFile(part, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if e != nil {
			hooks.after(current)
			return nil, errTree
		}
		pinned, e := pin.Stat()
		if e != nil || !sameDirectory(before, pinned) {
			_ = pin.Close()
			hooks.after(current)
			return nil, errTree
		}
		child, e := parent.OpenRoot(part)
		hooks.after(current)
		if e != nil {
			_ = pin.Close()
			return nil, errTree
		}
		opened, e := child.Stat(".")
		_ = pin.Close()
		if e != nil || !sameDirectory(before, opened) {
			_ = child.Close()
			return nil, errTree
		}
		tree.bindings = append(tree.bindings, directoryBinding{parent: parent, name: part, root: child, info: opened})
		tree.root = child
	}
	if err = tree.verify(); err != nil {
		return nil, err
	}
	good = true
	return tree, nil
}

// The acquired directory inode is the authority. Before any use, each Root
// is bound to its checked no-follow descriptor. At completion every held
// handle and parent-relative edge must still name that inode and mode.
// Transient ancestor rename-and-restore may be accepted: it cannot redirect
// already pinned handles. Unrelated ancestor directory-entry metadata changes
// do not invalidate this authority; source files retain their strict ctime checks.
func (t *treeRoot) verify() error {
	for _, binding := range t.bindings {
		held, err := binding.root.Stat(".")
		if err != nil || !sameDirectory(binding.info, held) {
			return errTree
		}
		if binding.parent != nil {
			edge, e := binding.parent.Lstat(binding.name)
			if e != nil || !sameDirectory(binding.info, edge) {
				return errTree
			}
		}
	}
	return nil
}

// Export itself changes the destination directory's metadata; only its parent
// chain must remain unchanged. The destination identity and mode stay bound.
func (t *treeRoot) verifyExport() error {
	last := len(t.bindings) - 1
	for i, binding := range t.bindings {
		held, err := binding.root.Stat(".")
		if err != nil {
			return errTree
		}
		if i == last {
			if !os.SameFile(binding.info, held) || binding.info.Mode() != held.Mode() {
				return errTree
			}
		} else if !sameDirectory(binding.info, held) {
			return errTree
		}
		if binding.parent != nil {
			edge, e := binding.parent.Lstat(binding.name)
			if e != nil || !os.SameFile(binding.info, edge) || binding.info.Mode() != edge.Mode() {
				return errTree
			}
		}
	}
	return nil
}

func sameDirectory(a, b fs.FileInfo) bool {
	return a.IsDir() && b.IsDir() && os.SameFile(a, b) && a.Mode() == b.Mode()
}
