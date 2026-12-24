// Formal model of BrewMDM MDM command FIFO preemption and enrolment lifecycle dual-lock archival.
// Mirrors internal/mdm/command/{machine,postgres,cancellation}.go, internal/mdm/{enrolment_lifecycle,target_mutation}.go,
// and channel-hold / foreign-lineage rebind admission in internal/mdm/checkin/{postgres,rebind}.go.
module mdm_command_and_lifecycle {
  type Cmd = { id: int, kind: str, state: str, expiresAt: int, attempts: int, hadNotNow: bool }
  type Right = { eid: int, mask: int, lineage: int, cert: int }
  type QueueState = {
    now: int, nextId: int, cmds: int -> Cmd, alarms: Set[int], erased: bool,
    lastOffered: int, lastNotNowEnded: bool, outOfOrderOffer: bool, staleExecution: bool
  }
  type LifeState = {
    chLock: int, linLocks: int -> int, txPhase: int -> str, channelHeld: bool, foreignRebindOnHeld: bool,
    retired: bool, retiredLineages: Set[int], boundCert: int, boundLineage: int,
    liveRights: Set[Right], archivedRights: Set[Right], allIssuedRights: Set[Right]
  }

  pure val TXS = Set(1, 2)
  pure val KINDS = Set("DeviceInformation", "DisableLostMode", "EnableLostMode", "DeviceLock", "EraseDevice")
  pure val PRIORITY_KINDS = Set("EraseDevice", "DeviceLock", "EnableLostMode")
  pure val LINEAGES = Set(1, 2, 3)
  pure val MASKS = Set(7167, 8191)
  pure val MAX_CMDS = 6
  pure val MAX_TIME = 8

  var q: QueueState
  var life: LifeState

  pure def isLive(c: Cmd, t: int): bool = (c.state == "queued" or c.state == "in_flight") and c.expiresAt > t

  pure def hasPriority(c: Cmd, m: int -> Cmd, t: int): bool =
    if (not(c.kind.in(PRIORITY_KINDS))) false
    else if (c.kind != "EnableLostMode") true
    else not(m.keys().exists(k => isLive(m.get(k), t) and m.get(k).kind == "DisableLostMode" and m.get(k).id < c.id))

  pure def precedes(a: Cmd, b: Cmd, m: int -> Cmd, t: int): bool =
    if ((a.state == "in_flight") != (b.state == "in_flight")) a.state == "in_flight"
    else if (hasPriority(a, m, t) != hasPriority(b, m, t)) hasPriority(a, m, t)
    else a.id < b.id

  pure def pickNextId(m: int -> Cmd, t: int): int = {
    val liveIds = m.keys().filter(k => isLive(m.get(k), t))
    if (liveIds.size() == 0) 0
    else liveIds.fold(0, (best, k) => if (best == 0 or precedes(m.get(k), m.get(best), m, t)) k else best)
  }

  // Independent FIFO+preemption violation check (does not call precedes/pickNextId).
  pure def effectivePriority(c: Cmd, m: int -> Cmd, t: int): bool =
    c.kind.in(Set("EraseDevice", "DeviceLock")) or (c.kind == "EnableLostMode" and not(m.keys().exists(j =>
      isLive(m.get(j), t) and m.get(j).kind == "DisableLostMode" and m.get(j).id < c.id)))

  pure def violatesOrder(chosen: Cmd, m: int -> Cmd, t: int): bool = {
    val cPrio = effectivePriority(chosen, m, t)
    m.keys().exists(k =>
      val o = m.get(k)
      val oPrio = effectivePriority(o, m, t)
      k != chosen.id and isLive(o, t) and (
        (o.state == "in_flight" and chosen.state != "in_flight")
        or (o.state == chosen.state and ((oPrio and not(cPrio)) or (oPrio == cPrio and o.id < chosen.id)))))
  }

  // refuseForeignLineageRebind: same-lineage renewal/reauth passes on a held channel; foreign lineage needs release.
  pure def rebindPermitted(l: LifeState, newLin: int): bool = newLin == l.boundLineage or not(l.channelHeld)

  action init = all {
    q' = { now: 0, nextId: 1, cmds: Map(), alarms: Set(), erased: false,
           lastOffered: 0, lastNotNowEnded: false, outOfOrderOffer: false, staleExecution: false },
    life' = { chLock: 0, linLocks: LINEAGES.mapBy(_ => 0), txPhase: TXS.mapBy(_ => "idle"),
              channelHeld: true, foreignRebindOnHeld: false, retired: false, retiredLineages: Set(),
              boundCert: 1, boundLineage: 1, liveRights: Set(), archivedRights: Set(), allIssuedRights: Set() },
  }

  // --- Subsystem 1: MDM command FIFO preemption, NotNow, cancellation, and expiry ---
  action enqueueCmd(kind: str, ttl: int): bool = all {
    not(life.retired), not(q.erased), q.nextId <= MAX_CMDS, ttl > 0,
    val c = { id: q.nextId, kind: kind, state: "queued", expiresAt: q.now + ttl, attempts: 0, hadNotNow: false }
    all { q' = { ...q, cmds: q.cmds.put(q.nextId, c), nextId: q.nextId + 1, lastNotNowEnded: false }, life' = life }
  }

  action pollIdle: bool = {
    val chosen = pickNextId(q.cmds, q.now)
    all {
      not(life.retired), not(q.erased), chosen != 0,
      val c = q.cmds.get(chosen)
      val upd = if (c.state == "queued") { ...c, state: "in_flight", attempts: c.attempts + 1 } else c
      all {
        q' = { ...q, cmds: q.cmds.set(chosen, upd), lastOffered: chosen, lastNotNowEnded: false,
               outOfOrderOffer: q.outOfOrderOffer or violatesOrder(c, q.cmds, q.now),
               staleExecution: q.staleExecution or not(isLive(c, q.now)) }, life' = life,
      }
    }
  }

  action reportNotNow(cid: int): bool = all {
    not(life.retired), not(q.erased), cid.in(q.cmds.keys()),
    val c = q.cmds.get(cid)
    all { c.state == "in_flight", c.expiresAt > q.now,
          q' = { ...q, cmds: q.cmds.set(cid, { ...c, state: "queued", hadNotNow: true }), lastOffered: 0, lastNotNowEnded: true }, life' = life }
  }

  action reportTerminal(cid: int, ack: bool): bool = all {
    not(life.retired), not(q.erased), cid.in(q.cmds.keys()),
    val c = q.cmds.get(cid)
    all { c.state == "in_flight", c.expiresAt > q.now,
          q' = { ...q, cmds: q.cmds.set(cid, { ...c, state: if (ack) "acknowledged" else "failed" }),
                 erased: q.erased or (ack and c.kind == "EraseDevice"), lastOffered: 0, lastNotNowEnded: false,
                 staleExecution: q.staleExecution or (c.expiresAt <= q.now) }, life' = life }
  }

  action cancelPending(cid: int): bool = all {
    not(life.retired), not(q.erased), cid.in(q.cmds.keys()),
    val c = q.cmds.get(cid)
    all { c.state == "queued", c.expiresAt > q.now, (c.attempts == 0 or c.hadNotNow),
          q' = { ...q, cmds: q.cmds.set(cid, { ...c, state: "cancelled" }) }, life' = life }
  }

  action tickAndParkExpired: bool = all {
    q.now < MAX_TIME,
    val t = q.now + 1
    val expiring = q.cmds.keys().filter(k =>
      (q.cmds.get(k).state == "queued" or q.cmds.get(k).state == "in_flight") and q.cmds.get(k).expiresAt <= t)
    val parked = q.cmds.keys().mapBy(k => if (k.in(expiring)) { ...q.cmds.get(k), state: "parked" } else q.cmds.get(k))
    all { q' = { ...q, now: t, cmds: parked, alarms: q.alarms.union(expiring) }, life' = life }
  }

  // --- Subsystem 2: Dual-lock (LockDeviceChannel -> LockCertificateLineage), rebind hold & ArchiveIssuedRights ---
  action acquireChannelLock(tx: int): bool = all {
    life.txPhase.get(tx) == "idle", life.chLock == 0, not(LINEAGES.exists(l => life.linLocks.get(l) == tx)),
    life' = { ...life, chLock: tx, txPhase: life.txPhase.set(tx, "ch") }, q' = q,
  }

  action acquireLineageLock(tx: int, lin: int): bool = all {
    (life.txPhase.get(tx) == "ch" and lin == life.boundLineage) or life.txPhase.get(tx) == "idle",
    life.linLocks.get(lin) == 0, not(lin.in(life.retiredLineages)),
    val nextPhase = if (life.txPhase.get(tx) == "ch") "dual" else "lin_only"
    all { life' = { ...life, linLocks: life.linLocks.set(lin, tx), txPhase: life.txPhase.set(tx, nextPhase) }, q' = q }
  }

  action releaseLocks(tx: int): bool = all {
    life.txPhase.get(tx) != "idle",
    life' = { ...life, chLock: if (life.chLock == tx) 0 else life.chLock,
              linLocks: LINEAGES.mapBy(l => if (life.linLocks.get(l) == tx) 0 else life.linLocks.get(l)),
              txPhase: life.txPhase.set(tx, "idle") }, q' = q,
  }

  action issueRights(tx: int, eid: int, mask: int): bool = all {
    life.txPhase.get(tx) == "dual", life.chLock == tx, life.linLocks.get(life.boundLineage) == tx,
    life.channelHeld, not(life.retired), not(life.boundLineage.in(life.retiredLineages)),
    not(life.liveRights.exists(r => r.eid == eid)),
    val rec = { eid: eid, mask: mask, lineage: life.boundLineage, cert: life.boundCert }
    all { life' = { ...life, liveRights: life.liveRights.union(Set(rec)), allIssuedRights: life.allIssuedRights.union(Set(rec)) }, q' = q }
  }

  action releaseChannel(tx: int): bool = all {
    life.txPhase.get(tx) == "dual", life.chLock == tx, life.linLocks.get(life.boundLineage) == tx,
    life.channelHeld, not(life.retired),
    life' = { ...life, channelHeld: false }, q' = q,
  }

  action authenticateReenrol(tx: int, newLin: int): bool = all {
    life.txPhase.get(tx) == "dual", life.chLock == tx, life.linLocks.get(life.boundLineage) == tx,
    not(life.retired), not(newLin.in(life.retiredLineages)), rebindPermitted(life, newLin),
    life' = { ...life, archivedRights: life.archivedRights.union(life.liveRights), liveRights: Set(),
              channelHeld: true, foreignRebindOnHeld: life.foreignRebindOnHeld or (life.channelHeld and newLin != life.boundLineage),
              boundCert: life.boundCert + 1, boundLineage: newLin },
    q' = { ...q, cmds: Map(), lastOffered: 0, lastNotNowEnded: false },
  }

  action retireChannel(tx: int): bool = all {
    life.txPhase.get(tx) == "dual", life.chLock == tx, life.linLocks.get(life.boundLineage) == tx, not(life.retired),
    val parked = q.cmds.keys().mapBy(k =>
      if (q.cmds.get(k).state == "queued" or q.cmds.get(k).state == "in_flight")
        { ...q.cmds.get(k), state: "parked" } else q.cmds.get(k))
    all {
      life' = { ...life, retired: true, channelHeld: false, retiredLineages: life.retiredLineages.union(Set(life.boundLineage)),
                archivedRights: life.archivedRights.union(life.liveRights), liveRights: Set() },
      q' = { ...q, cmds: parked, lastOffered: 0, lastNotNowEnded: false },
    }
  }

  action step = any {
    nondet kind = KINDS.oneOf()
    nondet ttl = Set(1, 2, 3).oneOf()
    enqueueCmd(kind, ttl),
    pollIdle,
    nondet cid = 1.to(MAX_CMDS).oneOf()
    any { reportNotNow(cid), reportTerminal(cid, true), reportTerminal(cid, false), cancelPending(cid) },
    tickAndParkExpired,
    nondet tx = TXS.oneOf()
    nondet lin = LINEAGES.oneOf()
    nondet eid = Set(1, 2).oneOf()
    nondet mask = MASKS.oneOf()
    any { acquireChannelLock(tx), acquireLineageLock(tx, lin), releaseLocks(tx),
          issueRights(tx, eid, mask), releaseChannel(tx), authenticateReenrol(tx, lin), retireChannel(tx) },
  }

  // --- Safety invariants ---
  invariant invAtMostOneInFlight = q.cmds.keys().filter(k => q.cmds.get(k).state == "in_flight").size() <= 1
  invariant invFifoPreemptionOrder = not(q.outOfOrderOffer) and (q.lastNotNowEnded implies q.lastOffered == 0)
  invariant invNoStaleOrExpiredExecution =
    not(q.staleExecution)
    and q.alarms.forall(k => k.in(q.cmds.keys()) implies q.cmds.get(k).state == "parked")
    and (life.retired implies q.cmds.keys().forall(k => q.cmds.get(k).state != "queued" and q.cmds.get(k).state != "in_flight"))
  invariant invDualLockOrderNoDeadlock =
    TXS.forall(tx => (life.txPhase.get(tx) == "dual") implies (life.chLock == tx and LINEAGES.exists(l => life.linLocks.get(l) == tx)))
    and TXS.forall(tx => (life.txPhase.get(tx) == "lin_only") implies life.chLock != tx)
    and TXS.forall(tx => (life.txPhase.get(tx) == "idle") implies (life.chLock != tx and not(LINEAGES.exists(l => life.linLocks.get(l) == tx))))
  invariant invNoRightsLossOnArchival =
    not(life.foreignRebindOnHeld)
    and life.allIssuedRights == life.liveRights.union(life.archivedRights)
    and life.liveRights.intersect(life.archivedRights) == Set()
    and (life.retired implies life.liveRights == Set())

  // --- Deterministic witness tests ---
  run preemptionAfterNotNowTest =
    init.then(enqueueCmd("DeviceInformation", 3)).then(pollIdle).then(enqueueCmd("EraseDevice", 3))
      .then(reportNotNow(1)).then(all { assert(q.lastOffered == 0 and q.lastNotNowEnded), pollIdle })
      .then(all { assert(q.lastOffered == 2), reportTerminal(2, true) })
      .then(all { assert(q.erased and invAtMostOneInFlight and invFifoPreemptionOrder), q' = q, life' = life })
  run enableWaitsForOlderDisableTest =
    init.then(enqueueCmd("DisableLostMode", 3)).then(pollIdle).then(reportNotNow(1))
      .then(enqueueCmd("EnableLostMode", 3)).then(pollIdle)
      .then(all { assert(q.lastOffered == 1 and invFifoPreemptionOrder), q' = q, life' = life })
  run sameLineageReauthArchivalTest =
    init.then(acquireChannelLock(1)).then(acquireLineageLock(1, 1)).then(issueRights(1, 1, 8191))
      .then(issueRights(1, 2, 8191))
      .then(all { assert(not(rebindPermitted(life, 2)) and rebindPermitted(life, 1)), authenticateReenrol(1, 1) })
      .then(issueRights(1, 1, 8191)).then(releaseLocks(1))
      .then(all { assert(life.boundCert == 2 and life.boundLineage == 1 and life.channelHeld
        and life.liveRights.size() == 1 and life.archivedRights.size() == 2 and invNoRightsLossOnArchival), q' = q, life' = life })
  run crossLineageReleaseRebindTest =
    init.then(acquireChannelLock(1)).then(acquireLineageLock(1, 1)).then(issueRights(1, 1, 8191))
      .then(all { assert(not(rebindPermitted(life, 2))), releaseChannel(1) })
      .then(authenticateReenrol(1, 2)).then(releaseLocks(1))
      .then(acquireChannelLock(2)).then(acquireLineageLock(2, 2)).then(issueRights(2, 1, 7167))
      .then(retireChannel(2)).then(releaseLocks(2))
      .then(all { assert(life.boundLineage == 2 and life.liveRights.size() == 0
        and life.archivedRights.size() == 2 and invNoRightsLossOnArchival), q' = q, life' = life })
}
