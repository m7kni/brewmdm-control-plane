---
kind: guide
reader: operator
---

# Shared package storage

There are two package stores: the endpoint update packages (`BREWMDM_ENDPOINT_UPDATE_PACKAGE_ROOT`) and,
where MDM is configured, the package catalogue (`/var/lib/brewmdm/package-catalogue`). Every
[node](../../monitoring.md#control-plane-nodes) must share both, in one of two ways:

- **Directories**, the default. All nodes mount the same directory for each store.
- **A bucket** on an S3-compatible service, chosen in Settings > All settings > Features > Package storage. Each node keeps its
  own directories, which hold its checked copies. See [use a bucket](#use-a-bucket).

The storage of each store holds a small file or object, `.brewmdm-store-id`, and the database records the
identity it must contain. A node compares them once, when it starts. "Directory" below means the store's
directory or its place in the bucket:

| At start | Result |
| --- | --- |
| The database has no identity for the store | The node marks the directory and records it. |
| The directory carries the recorded identity | The node starts. |
| The marker is absent or different, and no other node is live | The node adopts the directory: it gives it a new identity, records that and logs a warning. Packages stored in the earlier directory are missing until you copy them across. |
| The marker is absent or different, and another node is live | The node exits with status 1. The refusal is recorded as `package-storage.not-shared`, and an error log says what to correct. Both go to your telemetry collector and not to the container's own log. |

`package-storage.unavailable` means that the check could not finish: the directory cannot be written,
does not keep owner-only file modes, or the database did not answer.

A bucket that cannot be reached does not stop a node from starting, so devices can check in and you can
still open Settings to correct the connection. The node moves no packages to or from the bucket, checks it again
every 30 seconds and shows a warning in Settings > System until the check passes. If the check then
finds another bucket than the running nodes use, the node logs an error and moves no packages until you
correct the setting and restart it.

A node that stopped without a clean stop counts as live for 30 seconds. A replacement that starts on
a different directory in that time is refused, and starts once the time has passed. When you move to
new storage, start one node first and let it adopt the directory. If two nodes start together on
unmarked directories, both can refuse.

Leave `.brewmdm-store-id` out when you copy packages to new storage. The new directory then gets its own
identity, and a node restarted on the old directory is refused while another node is live. A copy that
includes the file has the same identity as the original, so the check cannot tell the two apart.

On NFS, mount the directory with `lookupcache=positive`. By default the client can remember for 30
seconds or more that a package was missing, so a node could refuse a download of a package that
another node has just stored.

Readiness does not cover this storage. If the directory becomes unavailable while nodes run, package
uploads and downloads fail and device check-ins continue. The same is true of a bucket, except that a
node still serves the packages it already has a copy of.

## When an upload fails

If the package store has no room, free space or increase its quota. If it cannot be written,
check that the directory is mounted read-write for the server and that the bucket permits uploads.
Check the local directory even when you use a bucket. The server stages the upload there first.

The health banner and **Settings > System** show the warning on the node that saw the failure.
Retry the upload after repairing the store. A successful publication to the affected store on that
node clears the warning. Restarting the node also clears its record of the failure.

## Use a bucket

The server address must be an HTTPS origin with no path. Plain HTTP works only for a numeric loopback
address. The server connects directly, without an outbound proxy, and does not follow redirects. It
refuses unspecified, link-local, multicast and this-network addresses, including when a hostname
resolves to one. Private and loopback addresses are otherwise allowed. The server puts the bucket name
in the path, not in the host name.

Before upgrading, replace a bucket address that needs a proxy, redirect or refused address with a
directly reachable endpoint. Otherwise package transfers fail after the upgrade, although a node can
still serve packages already copied locally. Give the access key these
permissions on the bucket, and nothing else:

- read, write and delete objects;
- list the bucket, without which the service can report a missing package as a refusal;
- abort multipart uploads. Packages over 64 MiB are sent in parts.

Keep the bucket private and turn on the service's encryption at rest. Add a lifecycle rule that removes unfinished
multipart uploads after a day or more. Do not add one that expires objects: the server never deletes a
package, and the database keeps referring to it.

The secret key is encrypted in the database like the other connections in Settings, and is never shown
again. Saving first writes, reads and deletes a test object. If that fails, nothing is saved, and the
server's log carries the error code the service returned.

A package is stored once, under its SHA-256. The first download through a node copies the package into
that node's directory and checks the digest there. You may delete those copies while the node is stopped. Leave room for every
package on each node.

## Move from directories to a bucket

Devices cannot check in while the nodes are stopped in step 3. Back up the package directories first.

1. Save the bucket in Settings > All settings > Features > Package storage. The running nodes keep using the directories.
2. Copy the packages. Run the command inside a running node's container, which has the configuration and the
    directories it needs:

    ```sh
    /usr/local/bin/brewmdmd copy-packages-to-bucket
    ```

    It checks each file against its name, uploads it, reads it back and checks the digest again. It
    prints one line for each store with the number of packages `copied`, the number `alreadyPresent` and
    the names of any `damaged` files, which it does not copy. It exits with an error if any file is
    damaged or the copy stops. You can run it again at any time. If nodes have separate
    directories, run it on each one.

3. Upload no packages from here on. Run the command once more to pick up packages stored since, then stop every node.
4. Start one node. It adopts the bucket and logs a warning that says so. Check that a package stored before
   the move still downloads.
5. Start the other nodes.

To replace the keys of the same bucket, save the connection again and restart the nodes one at a time. To
move to another bucket, copy the objects with the service's own tools, without `.brewmdm-store-id`, save the new
bucket, stop every node and start them as in steps 4 and 5.

Returning to directories copies nothing back. A package that is only in the bucket must be uploaded
again, or copied from the bucket into the directory under the same name.
