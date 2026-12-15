/* Copyright 2026 The Inspektor Gadget authors
 * SPDX-License-Identifier: Apache-2.0 */
#ifndef ENFORCE_EXEC_SHARED_K3_H
#define ENFORCE_EXEC_SHARED_K3_H

/* Live mode switch K3: taint tracking for an Audit -> Strict class change
 * (fullruntime/README.md, "Live mode switch: kernel contract").
 *
 * One cell per route slot, in its own ARRAY (no field is added to
 * se_route_anchor). Every write is a plain store under that slot's route
 * lock (se_route_anchor.lock); the census reads it under the same lock.
 *
 *   incarnation     the route incarnation the cell belongs to. Stamped, and
 *                   the counters zeroed, only at a first publication's
 *                   commit. A cell of another incarnation is tainted.
 *   taint_sequence  bumped at every taint event that leaves a mark the
 *                   census counts (a tainted TASK, an untracked task): a
 *                   would-deny or uncertain-deny exec terminal, an ENTRY
 *                   or Audit-fault admission. The
 *                   class-change request carries the value its census read;
 *                   a moved sequence refuses the commit.
 *   sticky          bumped at every Audit event that leaves no task mark:
 *                   a root barrier operation, a mapping-gate would-deny, a
 *                   frozen Audit exec admitted after its route turned
 *                   Strict; and an unevaluated birth, whose child joins
 *                   its cgroup only at cgroup_post_fork, after the bump,
 *                   so a census in between could not see it. Nonzero refuses Audit -> Strict for the rest of
 *                   the incarnation (the container's life). An
 *                   unevaluated birth, or a root barrier setns into the
 *                   route's own mount namespace, by an untracked task moves
 *                   the sequence instead (se_k3_untracked_locked).
 *   mntns           the inum of the route init's mount namespace (the
 *                   first publication's init_mntns, which the adoption
 *                   verifies); stamped with the incarnation. */
struct se_k3_route {
	__u32 incarnation, mntns;
	__u64 taint_sequence, sticky;
};
_Static_assert(sizeof(struct se_k3_route) == 24, "K3 route cell wire size");

/* Route lock held. A missing cell (only an out-of-range slot) records
 * nothing; the commit check then refuses (no cell is tainted). */
static __attribute__((always_inline)) inline void
se_k3_taint_locked(struct se_k3_route *k)
{
	if (k)
		k->taint_sequence++;
}
static __attribute__((always_inline)) inline void
se_k3_sticky_locked(struct se_k3_route *k)
{
	if (k)
		k->sticky++;
}

/* An unevaluated birth or a root barrier setns into the route's own mount
 * namespace (se_k3_setns_own_locked) under Audit, route lock held (the
 * caller passes only those two events). untracked: the current task has
 * no TASK (no se_opaque_keys entry): a runtime exec entry (runc's stages,
 * the command it starts) or a task born of one. Such a task never
 * gains a TASK (a TASK is built only at a birth whose parent has one, or
 * by an adoption, which a first publication follows and resets this
 * cell), so the census counts it untracked, with every task it forks,
 * while it is in the route's cgroup (one that leaves it is out of the
 * census, as it is out of Strict's reach: README, gap 5):
 *   birth  the forking task is in the cgroup, alive, from task_alloc until
 *          cgroup_post_fork links the child, so a census after the bump
 *          counts the parent or the child; a census before it reads a
 *          sequence that moved, and the commit refuses;
 *   setns  joins the container's own mount namespace, the one its tasks
 *          already have: the joining task gets no root, mount or file it
 *          could not reach before, so nothing it hands on (an fd passed
 *          to a tracked task) outlives it. A setns into any other
 *          namespace (the host's, another container's) could leave such
 *          an fd behind and stays sticky. With nstype 0 it can also join a
 *          network, IPC, UTS, PID, cgroup or time namespace, which the
 *          barrier allows under Strict when setns names the type. What
 *          else outlives the entry (a mount, unshare, chroot,
 *          pivot_root) is its own root barrier operation, which stays
 *          sticky.
 * The sequence moves. A tracked task leaves no mark the census counts:
 * sticky, as before. */
static __attribute__((always_inline)) inline void
se_k3_untracked_locked(struct se_k3_route *k, int untracked)
{
	if (untracked)
		se_k3_taint_locked(k);
	else
		se_k3_sticky_locked(k);
}

/* A root barrier setns by an untracked task, route lock held: 1 when it is
 * live history. kind and inum are those of the namespace file setns holds
 * (se_k3_ns_target), 0 when not proven.
 *   CLONE_NEWNS: only the mount namespace stamped in this incarnation's
 *     cell;
 *   the network, IPC, UTS, PID, cgroup and time namespaces: any. A setns
 *     that names one of these types is never judged (root_barrier.h); only
 *     nstype 0 (crun) brings it here, and it changes no root, mount or
 *     file, like the named one.
 * A user namespace, an unknown kind, an unproven target, an unstamped cell
 * or a cell of another incarnation is 0: sticky. */
#define SE_K3_NEWNS 0x00020000
/* CLONE_NEWTIME, NEWCGROUP, NEWUTS, NEWIPC, NEWPID, NEWNET */
#define SE_K3_NEW_OTHER                                                   \
	(0x00000080 | 0x02000000 | 0x04000000 | 0x08000000 | 0x20000000 | \
	 0x40000000)
static __attribute__((always_inline)) inline int
se_k3_setns_own_locked(const struct se_k3_route *k, __u32 incarnation,
		       __u32 kind, __u32 inum)
{
	if (!k || !incarnation || k->incarnation != incarnation || !k->mntns)
		return 0;
	if (kind == SE_K3_NEWNS)
		return inum == k->mntns;
	return kind && !(kind & ~SE_K3_NEW_OTHER) && !(kind & (kind - 1));
}

/* The setns target stash (the product's real_owner_ns_stashes, task
 * storage): the fexit of proc_ns_file writes it on every call
 * (se_k3_ns_note), the barrier reads it (se_k3_ns_target). faults is the
 * node's fault count (real_owner_ns_faults): every failed storage helper of
 * the fexit bumps it, and a stash is read only under the count it was
 * written under, so one that a failed write left behind is never read. */
struct se_k3_ns_stash {
	__u32 kind; /* CLONE_NEW*, 0: not a namespace file */
	__u32 inum;
	__u64 faults;
};
static __attribute__((always_inline)) inline __u64
se_k3_ns_faults(__u64 *faults)
{
	return __sync_fetch_and_add(faults, 0);
}
/* v is the task's stash (created), or 0 when the helper failed. */
static __attribute__((always_inline)) inline void
se_k3_ns_note(struct se_k3_ns_stash *v, __u64 *faults, __u32 kind, __u32 inum)
{
	if (!v) {
		__sync_fetch_and_add(faults, 1);
		return;
	}
	v->kind = kind;
	v->inum = inum;
	v->faults = se_k3_ns_faults(faults);
}
/* The barrier's read: kind << 32 | inum, or 0 (sticky). */
static __attribute__((always_inline)) inline __u64
se_k3_ns_target(const struct se_k3_ns_stash *v, __u64 *faults)
{
	if (!v || v->faults != se_k3_ns_faults(faults))
		return 0;
	return (__u64)v->kind << 32 | v->inum;
}

/* A first publication's commit, route lock held: the new incarnation
 * starts with no history; mntns is the request's init mount namespace.
 * Never called by a revision. */
static __attribute__((always_inline)) inline void
se_k3_reset_locked(struct se_k3_route *k, __u32 incarnation, __u32 mntns)
{
	if (!k)
		return;
	k->incarnation = incarnation;
	k->mntns = mntns;
	k->taint_sequence = 0;
	k->sticky = 0;
}

/* The Audit -> Strict commit check, route lock held: 1 refuses. A missing
 * cell, a cell of another incarnation (also a route adopted by objects
 * that predate the cell), sticky history or a sequence that moved since
 * the request's census all refuse. */
static __attribute__((always_inline)) inline int
se_k3_tainted_locked(const struct se_k3_route *k, __u32 incarnation,
		     __u64 token)
{
	return !k || !incarnation || k->incarnation != incarnation ||
	       k->sticky || k->taint_sequence != token;
}

/* An Audit decision taken outside the route lock (a mapping-gate
 * would-deny, an unevaluated birth, an Audit admission fault that holds
 * no claim) is re-checked under the lock where its K3 bump happens, so a
 * class change cannot commit between the decision and the bump:
 *   same   the route the decision read: same cgroup, ACTIVE, same
 *          incarnation;
 *   live   the cgroup's route is ACTIVE (any incarnation);
 *   cls    its execution class now;
 *   final  no retry is left (a birth and an admission fault never retry;
 *          the mapping gate's last pass).
 * SE_K3_AUDIT: still Audit, allow and bump. SE_K3_RETRY: the route moved,
 * judge again. SE_K3_DENY: the class read last is Strict (or unknown), so
 * deny as Strict does. SE_K3_UNSELECTED: no live route, allow, no bump. */
#define SE_K3_AUDIT 0
#define SE_K3_RETRY 1
#define SE_K3_DENY 2
#define SE_K3_UNSELECTED 3
static __attribute__((always_inline)) inline int
se_k3_audit_recheck(int same, int live, __u32 cls, int final)
{
	if (same && cls == 1)
		return SE_K3_AUDIT;
	if (!final)
		return SE_K3_RETRY;
	if (!live)
		return SE_K3_UNSELECTED;
	return cls == 1 ? SE_K3_AUDIT : SE_K3_DENY;
}

/* The mapping gate's invariant faults (no cover, a slot outside the route
 * array, no anchor): no route can switch class through them, so they never
 * deny. A pass with retries left judges again; the last pass allows (the
 * caller keeps the Audit would-deny, as before K3), with no bump. */
static __attribute__((always_inline)) inline int se_k3_gate_fault(int final)
{
	return final ? SE_K3_UNSELECTED : SE_K3_RETRY;
}

/* The route an Audit-fault admission's K3 events go to (no claim held).
 * A claim that names a route (a first admission's addition B identity, or
 * a frozen pass's recorded route) is that route. With none, a first
 * admission falls back to the current cgroup's route; a later (frozen)
 * pass never does: the cgroup's route now may be another route, or the
 * same one republished (another incarnation), whose class is not this
 * exec's, so nothing moves and the frozen Audit fault is allowed. */
#define SE_K3_FAULT_NONE 0
#define SE_K3_FAULT_CLAIM 1
#define SE_K3_FAULT_CGROUP 2
static __attribute__((always_inline)) inline int
se_k3_fault_route(__u32 incarnation, int later)
{
	if (incarnation)
		return SE_K3_FAULT_CLAIM;
	return later ? SE_K3_FAULT_NONE : SE_K3_FAULT_CGROUP;
}

/* The route of an Audit exec-fault trace (real_owner_k3_exec_fault), for
 * se_k3_fault_route: an exec whose capsule froze (frozen: phase FROZEN,
 * this task and bprm, its entry marker consumed) names the route it froze
 * on (the token's incarnation; 0 names none) and is a later pass (*later
 * 1), so se_k3_fault_route never falls back to the current cgroup's
 * route; any other exec names no route and is a first pass (the cgroup's
 * route). Returns the incarnation to trace. */
static __attribute__((always_inline)) inline __u32
se_k3_exec_fault_route(int frozen, __u32 token_incarnation, __u32 *later)
{
	*later = !!frozen;
	return frozen ? token_incarnation : 0;
}

/* The class a mapping-gate verdict is reported with (em_refuse), or -1 to
 * judge again. Only a Strict re-check turns the would-deny into a deny;
 * Audit and UNSELECTED (no live route, a gate invariant fault) keep it an
 * Audit would-deny, emitted and counted as before K3 (UNSELECTED only
 * skipped the bump). */
static __attribute__((always_inline)) inline int se_k3_refuse_class(int k3,
								    int cls)
{
	if (k3 == SE_K3_RETRY)
		return -1;
	return k3 == SE_K3_DENY ? 2 : cls;
}

/* The admission's taint events, route lock held (the cell and the route
 * read by the caller under that lock). owned: an owned Audit claim (the
 * caller passes only ENTRY candidates: tracked owned admissions are left
 * to the exec terminal); else an Audit admission fault, which holds no
 * claim. tracked: the task has a TASK (se_opaque_keys). marked: the
 * fault's TASK taint word was set before this lock. same/cls: the fault's
 * route now (same incarnation, ACTIVE) and its class.
 *   ENTRY (owned, untracked): the sequence moves (the census counts the
 *     task untracked; the held claim makes a class change busy meanwhile).
 *   Fault, route still Audit: the sequence moves; but a tracked task whose
 *     word could not be set leaves no mark the census counts, so the
 *     sticky counter moves instead.
 *   Fault, route turned Strict (or unknown) since the fault was decided: 1,
 *     the caller denies (STRICT_FAULT), nothing moves.
 *   Fault, route gone: nothing moves.
 * Returns 1 when the admission must deny. */
static __attribute__((always_inline)) inline int
se_k3_admission_locked(struct se_k3_route *k, int owned, int tracked,
		       int marked, int same, __u32 cls)
{
	if (owned) {
		if (!tracked)
			se_k3_taint_locked(k);
		return 0;
	}
	int d = se_k3_audit_recheck(same, same, cls, 1);
	if (d == SE_K3_DENY)
		return 1;
	if (d == SE_K3_AUDIT) {
		if (tracked && !marked)
			se_k3_sticky_locked(k);
		else
			se_k3_taint_locked(k);
	}
	return 0;
}

/* The TASK taint word's values (struct se_pool_task_wire.k3_taint). Set
 * once, never cleared for the TASK's life; a child inherits it. */
#define SE_K3_TASK_TAINTED 1U

#endif
