// Keeps Chromium's network change detection from seeing the host's interface changes.
//
// Chromium's Linux network change notifier subscribes to the kernel's routing netlink
// groups (link and address events) with bind(). Every interface or address that appears or
// disappears on the host, such as a container runtime adding and removing a bridge or a
// veth pair, then reaches the browser as a network change, which closes its pooled sockets
// and fails requests in flight with net::ERR_NETWORK_CHANGED. The console suite talks only
// to 127.0.0.1, so a change on the host is never meaningful to it. There is no Chromium
// switch to ignore it.
//
// This library is preloaded into the browser only (browser-network-isolation.ts). It
// refuses a bind() of a routing netlink socket to any multicast group. Chromium then
// follows its own documented path for a notifier that cannot subscribe
// (AddressTrackerLinux::AbortAndForceOnline): it stops tracking and treats the host as
// online. A bind with no groups, which getifaddrs() in libc makes to list interfaces, and
// every other socket are passed through untouched.
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <linux/netlink.h>
#include <stddef.h>
#include <sys/socket.h>

#ifndef SO_PROTOCOL
#define SO_PROTOCOL 38
#endif

int bind(int fd, const struct sockaddr *addr, socklen_t len) {
  static int (*real_bind)(int, const struct sockaddr *, socklen_t);
  if (addr != NULL && len >= sizeof(struct sockaddr_nl) && addr->sa_family == AF_NETLINK &&
      ((const struct sockaddr_nl *)addr)->nl_groups != 0) {
    int protocol = 0;
    socklen_t size = sizeof(protocol);
    if (getsockopt(fd, SOL_SOCKET, SO_PROTOCOL, &protocol, &size) == 0 && protocol == NETLINK_ROUTE) {
      errno = EPERM;
      return -1;
    }
  }
  if (real_bind == NULL) real_bind = (int (*)(int, const struct sockaddr *, socklen_t))dlsym(RTLD_NEXT, "bind");
  return real_bind(fd, addr, len);
}
