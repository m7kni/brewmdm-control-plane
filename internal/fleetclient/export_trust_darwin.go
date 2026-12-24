//go:build darwin && cgo

package fleetclient

/*
#include <sys/acl.h>
#include <sys/types.h>
#include <unistd.h>
#include <errno.h>
static int fleet_no_allow_acl(int fd) {
 acl_t acl=acl_get_fd_np(fd,ACL_TYPE_EXTENDED);
 if (!acl) return errno==ENOENT;
 acl_entry_t entry;
 int next=ACL_FIRST_ENTRY, rc;
 while ((rc=acl_get_entry(acl,next,&entry))==0) {
  acl_tag_t tag;
  if (acl_get_tag_type(entry,&tag)!=0 || tag==ACL_EXTENDED_ALLOW) {acl_free(acl);return 0;}
  next=ACL_NEXT_ENTRY;
 }
 int saved_errno=errno;
 acl_free(acl);
 // Darwin returns -1 with errno EINVAL after the last entry.
 return rc==-1 && saved_errno==EINVAL;
}
*/
import "C"

import (
	"io/fs"
	"os"
	"syscall"
)

func trustedExportDirectory(root *os.Root, info fs.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || (stat.Uid != 0 && stat.Uid != uint32(os.Geteuid())) {
		return false
	}
	if info.Mode().Perm()&0022 != 0 && info.Mode()&os.ModeSticky == 0 {
		return false
	}
	f, err := root.OpenFile(".", os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	return C.fleet_no_allow_acl(C.int(f.Fd())) == 1
}
