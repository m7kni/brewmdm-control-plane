---
description: Run two or more BrewMDM control plane nodes on one database - what they must share, how upgrades and lost nodes behave, and what is not supported.
kind: guide
reader: operator
---

# Run more than one node

A node is one running control plane process. One node is the default and needs nothing on this page. Run
two or more when you want the service to continue while a node is replaced or lost.

More nodes protect you from losing a node and nothing else. The database, the package storage and the
load balancer are yours to keep available.

BrewMDM is pre-release. An automated test runs two nodes on one host, behind a load balancer with no
affinity, and kills one of them. It does this with each kind of package storage, and on shared directories
with HAProxy as the load balancer. It does not cover the loss of a host, a storage server or a database.
The automated test is not proof that a layout across hosts works. Test failover in your own environment
before you rely on it.

## The supported layout

Every node serves the same deployment and must be given the same things.

| Part | Requirement |
| --- | --- |
| Image | The same image, pinned by digest, on every node. Digests differ only during an [upgrade](#upgrade). |
| Configuration and secrets | The same origins, secrets and key versions on every node. Only values that belong to the host, such as the listen address, may differ. |
| Database | One PostgreSQL primary, reached directly or through a pooler in session mode. See [the database](#the-database). |
| Load balancer | One for each origin the control plane serves, with no session affinity. See [the load balancer](#the-load-balancer). |
| Package storage | One S3-compatible bucket, or one shared directory for each package store. See [package storage](#package-storage). |
| Clocks | Accurate time on every host, as in [requirements](requirements.md#compute-and-image). |

Every node answers requests. One of them at a time also runs the scheduled work, such as sweeps and
syncs. The nodes choose it themselves through a lease in the database. See
[control plane nodes](../../monitoring.md#control-plane-nodes) for the timings.

Size each node to carry the whole fleet alone. That is what happens when another node is lost, and
during an upgrade.

## Package storage

The nodes must share the packages you upload. Choose one of two ways:

| | Shared directory | Bucket |
| --- | --- | --- |
| What you supply | A file system that every host mounts, such as NFS | A bucket on any S3-compatible service, reached over HTTPS |
| Where you choose it | The directory mounts of each node | **Settings > All settings > Features > Package storage**, once for all nodes |
| What each node keeps | Nothing of its own | Its own directories, as copies of the packages it has handled |
| When it is unavailable | Package uploads and downloads fail | Uploads fail. A node still serves the packages it has a copy of. |

Device check-ins continue in both cases. A node refuses to start if its storage is not the storage the
running nodes use. Choose a bucket when the hosts have no file system in common.
[Shared package storage](package-storage.md#shared-package-storage) has the checks, the permissions a bucket
needs and the steps to move to one.

## The load balancer

- Check `GET /readyz` on each node and send traffic only to nodes that answer 200. A node answers 503
  while it stops and while it cannot write to the database. One that is still starting may not answer at all.
- Do not turn on session affinity. Consecutive requests from one browser or device can go to different
  nodes.
- Set **Keep answering requests after a node is told to stop for** (`system.shutdownDrainSeconds`) in the
  console's Settings a little longer than the load balancer takes to act on a failed check. Give your
  process supervisor a stop timeout longer than that.
- When the load balancer has to answer for a node it cannot reach, have it answer 503, not 502 or 504. The
  macOS agent treats 503 as temporary and tries again. It treats 502 and 504 as a failed request.
- Follow [network and TLS](network-and-tls.md) for everything else. The `Host` header, the
  `Mdm-Signature` header and request bodies must pass through unchanged.

The asset origin is served by separate processes with their own rules. Running several of those is not
covered here. See [asset origin](network-and-tls.md#asset-origin-mutual-tls-you-terminate-yourself).

## The database

You need one writable primary. Failover is yours to operate, and this project does not test it.

- **Use synchronous replication.** With asynchronous replication, a failover can lose writes that the
  server already confirmed, such as an escrowed recovery key or a queued command. BrewMDM does not detect
  that loss.
- **Keep one address that leads to the primary.** Every node uses the database URLs it started with. A node
  attached to a read-only server reports not ready.
- **Do not use a transaction-mode pooler.** The server depends on session state, such as prepared statements
  and a connection that listens for notifications.

During a failover no node can write, so every node reports not ready and requests fail. Nodes keep trying
the database, and scheduled work restarts on whichever node takes the lease next. Afterwards, check that
**Settings > System** lists every node, and restart any node that stopped.

### Clock changes

Keep time synchronised on the database and every server. The registry heartbeat checks for a jump
in the server clock and for disagreement with PostgreSQL. A difference of 30 seconds can invalidate
node liveness. **Settings > System** and the health banner warn when either check fails.
Check time synchronisation, then confirm that the scheduled work lease is held and that devices
can check in. The warning clears after a stable interval and a successful heartbeat that confirms
the clocks agree. The server logs both the incident and the recovery.

### Disk space

Monitor free space and quotas on the PostgreSQL data, WAL and tablespace volumes at the host or
storage provider. Database size alone cannot tell BrewMDM how much space remains.

When PostgreSQL reports a full disk during a request, the affected node logs one error and shows
a warning in **Settings > System** and the health banner. The warning records what happened since
the node started. A successful read cannot prove that writes work again. If you cannot sign in,
check the server and database logs directly. Free space or extend the affected volume, verify that
writes succeed and check the outcome of interrupted work before retrying it.

### Connection budget

Divide the database's connection limit by the largest number of nodes that can run at once. An upgrade
adds the new nodes to the old ones. Each node opens these connections:

| Connections | Default maximum | When |
| --- | --- | --- |
| Application pool | 16 to 32, depending on CPUs | Always |
| Receipt maintenance pool | 4 | Always |
| Migration pool | 4 | Only while the node starts |
| Package catalogue listener | 1 | Only on the node that runs the scheduled work, where MDM is configured |

With the defaults, two nodes can reach 81 connections and a third during an upgrade can take that past
120. PostgreSQL's own default limit is 100. Raise that limit or make the pools smaller, and leave room for
your own tools. See [database pool size](../../monitoring.md#database-pool-size).

## Add a second node

1. Move both package stores to a bucket or to shared directories, following
   [shared package storage](package-storage.md#shared-package-storage). Start only the first node on it and
   check that an existing package still downloads.
2. Check the [connection budget](#connection-budget).
3. Put the load balancer in front of the first node, with the `/readyz` check.
4. Start the second node with the same image digest, configuration and secrets. Give it the same shared
   directories or, with a bucket, empty directories of its own. It refuses to start if its package storage is
   not the storage the first node uses.
5. Open **Settings > System**. Both nodes must be listed as live, with no warning about different releases
   or configuration.
6. Add the second node to the load balancer. Stop the first node and check that people can sign in and
   devices can check in, then start it again.

Set up the [node alerts](../../monitoring.md#control-plane-nodes) before you rely on this layout.

## Upgrade

Some upgrades require every node to stop. Follow the stopped procedure to
[cross migration 323](upgrade-backup-restore.md#convert-to-role-assignments),
[move from release B to multiple roles](upgrade-backup-restore.md#enable-multiple-role-assignments) or
[expand Admin access](upgrade-backup-restore.md#expand-admin-access).
For releases that support rolling upgrades, follow
[upgrade several nodes](upgrade-backup-restore.md#upgrade-several-nodes).

## When a node is lost

- Requests that the node was handling fail. Devices and browsers have to send them again.
- The load balancer sends new requests to the other nodes once its check fails.
- If the node ran the scheduled work, another node takes over within 45 seconds.
- **Settings > System** stops showing the node as live 30 seconds after its last heartbeat.

Start a replacement with the same inputs. You do not need to remove the lost node first.

## Rotate the data-encryption wrapping key

Give every node the new key and the previous one, and restart them one at a time. The stored envelope moves
to the new key only when every live node holds it. Follow
[rotate the data-encryption wrapping key](../../backup-and-restore.md#rotate-the-data-encryption-wrapping-key).

Nodes compare key versions, not the keys themselves. Two nodes given different keys under one version are not
detected, so take the value for every node from one place.

## Change the sign-in binding

The binding is stored once and every node must match it. Follow the
[binding change procedure](../../operator-guide.md#oidc-startup-binding). The simplest way is to stop every
node, apply the change and start them all with the new inputs. Devices cannot check in while the nodes are
stopped.

To keep devices served, leave the nodes running while you apply the change, then restart them one at a time
with the new inputs. Run `apply` from the same image as the running nodes. Until the last node has restarted:

- sign-in and step-up can fail, because a request can reach a node that still has the old inputs;
- a node that restarts with the old inputs refuses to start.

The two-node test does not cover this change.

## What is not supported

- More than one site, or nodes in different regions.
- More than one writable database, or a transaction-mode pooler.
- Different image digests, except during an upgrade.
- Separate package directories for each node without a bucket.
- Different configuration or secrets on each node.
