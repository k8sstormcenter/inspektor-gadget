/* Copyright 2026 The Inspektor Gadget authors
 * SPDX-License-Identifier: Apache-2.0 */
/* Host contract for the live mode switch K3 (full/shared_k3.h): the ACTUAL
 * helpers the product calls under the route lock. The admission's taint
 * events (ENTRY, an Audit fault of a tracked task, of an untracked task,
 * the sticky fallback when the TASK word cannot be set, a class flip
 * between the fault decision and the bump), the class re-check of the
 * mapping gate and the unevaluated birth (a publish landing between the
 * early refuse and the re-check), and the Audit -> Strict commit check.
 * TestK3SourcePins pins the product call sites to these helpers. */
#include <linux/bpf.h>
#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "shared_k3.h"

#define INC 9
#define AUDIT 1
#define STRICT 2
#define MNTNS 4026532001U

static struct se_k3_route k;

#define NEWNS 0x20000
static void reset(void)
{
	memset(&k, 0xa5, sizeof(k));
	se_k3_reset_locked(&k, INC, MNTNS);
	assert(k.incarnation == INC && k.mntns == MNTNS && !k.taint_sequence &&
	       !k.sticky);
}

/* Every input of se_k3_audit_recheck. */
static void recheck(void)
{
	for (int same = 0; same < 2; same++)
		for (int live = 0; live < 2; live++)
			for (__u32 cls = 0; cls < 4; cls++)
				for (int final = 0; final < 2; final++) {
					int want;
					if (same && cls == AUDIT)
						want = SE_K3_AUDIT;
					else if (!final)
						want = SE_K3_RETRY;
					else if (!live)
						want = SE_K3_UNSELECTED;
					else
						want = cls == AUDIT ?
							       SE_K3_AUDIT :
							       SE_K3_DENY;
					assert(se_k3_audit_recheck(
						       same, live, cls,
						       final) == want);
				}
	/* A class that is not Audit is never allowed on the last pass of a
	 * live route: Strict, unset and unknown all deny. */
	assert(se_k3_audit_recheck(1, 1, 0, 1) == SE_K3_DENY);
	assert(se_k3_audit_recheck(1, 1, 3, 1) == SE_K3_DENY);
}

/* ENTRY: an owned Audit claim of an untracked task moves the sequence; a
 * tracked owned admission moves nothing (the exec terminal decides). */
static void admission_entry(void)
{
	reset();
	assert(!se_k3_admission_locked(&k, 1, 0, 0, 1, AUDIT));
	assert(k.taint_sequence == 1 && !k.sticky);
	assert(!se_k3_admission_locked(&k, 1, 1, 0, 1, AUDIT));
	assert(k.taint_sequence == 1 && !k.sticky);
	/* An owned claim holds the route: its class is not re-read. */
	assert(!se_k3_admission_locked(&k, 1, 0, 0, 1, STRICT));
	assert(k.taint_sequence == 2);
}

/* An Audit fault of a tracked task whose TASK word was set: the census
 * counts the word, the sequence moves. */
static void admission_fault_tracked(void)
{
	reset();
	assert(!se_k3_admission_locked(&k, 0, 1, 1, 1, AUDIT));
	assert(k.taint_sequence == 1 && !k.sticky);
}

/* An Audit fault of an untracked task: the census counts it untracked, the
 * sequence moves. */
static void admission_fault_untracked(void)
{
	reset();
	assert(!se_k3_admission_locked(&k, 0, 0, 0, 1, AUDIT));
	assert(k.taint_sequence == 1 && !k.sticky);
}

/* A tracked task whose TASK word could not be set leaves no mark the
 * census counts: the sticky counter moves, which refuses Audit -> Strict
 * for the incarnation. */
static void admission_fault_fallback(void)
{
	reset();
	assert(!se_k3_admission_locked(&k, 0, 1, 0, 1, AUDIT));
	assert(!k.taint_sequence && k.sticky == 1);
	assert(se_k3_tainted_locked(&k, INC, 0));
}

/* The route turned Strict between the fault decision (no claim held) and
 * the bump: the admission denies and nothing moves. A route gone or of
 * another incarnation moves nothing and keeps the Audit verdict. */
static void admission_fault_flip(void)
{
	reset();
	assert(se_k3_admission_locked(&k, 0, 1, 1, 1, STRICT) == 1);
	assert(se_k3_admission_locked(&k, 0, 0, 0, 1, STRICT) == 1);
	assert(se_k3_admission_locked(&k, 0, 1, 0, 1, 0) == 1);
	assert(!k.taint_sequence && !k.sticky);
	assert(!se_k3_admission_locked(&k, 0, 1, 1, 0, STRICT));
	assert(!se_k3_admission_locked(&k, 0, 0, 0, 0, AUDIT));
	assert(!k.taint_sequence && !k.sticky);
	/* A missing cell moves nothing and still decides the verdict. */
	assert(se_k3_admission_locked(0, 0, 1, 1, 1, STRICT) == 1);
	assert(!se_k3_admission_locked(0, 0, 0, 0, 1, AUDIT));
}

/* The mapping gate: the early refuse judged Audit, a publish lands before
 * the re-check (em_k3_would_deny). A flip to Strict at the same
 * incarnation retries while passes are left and denies on the last; a new
 * incarnation (same 0) retries, and on the last pass its class decides;
 * an unselected cgroup allows without a bump. Only an AUDIT result bumps
 * sticky. */
static void mapping_gate_publish_between(void)
{
	reset();
	int r = se_k3_audit_recheck(1, 1, AUDIT, 0);
	assert(r == SE_K3_AUDIT);
	se_k3_sticky_locked(&k);
	assert(se_k3_audit_recheck(1, 1, STRICT, 0) == SE_K3_RETRY);
	assert(se_k3_audit_recheck(1, 1, STRICT, 1) == SE_K3_DENY);
	assert(se_k3_audit_recheck(0, 1, AUDIT, 0) == SE_K3_RETRY);
	assert(se_k3_audit_recheck(0, 1, AUDIT, 1) == SE_K3_AUDIT);
	assert(se_k3_audit_recheck(0, 1, STRICT, 1) == SE_K3_DENY);
	assert(se_k3_audit_recheck(0, 0, STRICT, 1) == SE_K3_UNSELECTED);
	assert(k.sticky == 1);
}

/* The mapping gate's invariant faults (an invalid slot, a missing anchor,
 * no cover): the last pass allows as an Audit would-deny (UNSELECTED, so
 * em_refuse keeps the class), earlier passes retry; never DENY. */
static void mapping_gate_fault(void)
{
	assert(se_k3_gate_fault(1) == SE_K3_UNSELECTED);
	assert(se_k3_gate_fault(0) == SE_K3_RETRY);
	/* em_refuse's class: a final gate fault, like any UNSELECTED, stays
	 * an Audit would-deny (emitted, counted), never a silent allow. */
	assert(se_k3_refuse_class(se_k3_gate_fault(1), AUDIT) == AUDIT);
	assert(se_k3_refuse_class(se_k3_gate_fault(0), AUDIT) == -1);
	assert(se_k3_refuse_class(se_k3_audit_recheck(0, 0, STRICT, 1),
				  AUDIT) == AUDIT);
	assert(se_k3_refuse_class(SE_K3_AUDIT, AUDIT) == AUDIT);
	assert(se_k3_refuse_class(SE_K3_DENY, AUDIT) == STRICT);
}

/* An Audit fault's route (real_owner_k3_admit): the claim's route, else
 * the cgroup's on a first admission only. A frozen pass with no route moves
 * nothing; one whose frozen route was republished (another incarnation,
 * now Strict) is allowed and that route's cell does not move. */
static void admission_fault_frozen(void)
{
	assert(se_k3_fault_route(0, 0) == SE_K3_FAULT_CGROUP);
	assert(se_k3_fault_route(0, 1) == SE_K3_FAULT_NONE);
	assert(se_k3_fault_route(INC, 0) == SE_K3_FAULT_CLAIM);
	assert(se_k3_fault_route(INC, 1) == SE_K3_FAULT_CLAIM);
	for (int tracked = 0; tracked < 2; tracked++)
		for (int marked = 0; marked <= tracked; marked++) {
			reset();
			/* The token's incarnation INC, the route's now INC + 1:
			 * same is 0. */
			assert(!se_k3_admission_locked(&k, 0, tracked, marked,
						       0, STRICT));
			assert(!se_k3_admission_locked(&k, 0, tracked, marked,
						       0, AUDIT));
			assert(!k.taint_sequence && !k.sticky);
		}
}

/* An Audit exec fault (real_owner_k3_exec_fault) after the task moved into
 * a cgroup bound to Strict route B between passes. Frozen on route A (a
 * later pass): the trace names A, never the cgroup's B; with no route
 * recorded it names none, nothing moves and the exec is allowed. Not
 * frozen (a first pass, or a stale capsule whose entry marker is still
 * pending): the current cgroup's route B, and B Strict denies. Before, every
 * exec fault traced the cgroup's route (later 0): a frozen Audit exec was
 * denied by B and tainted it. */
static void exec_fault_moved(void)
{
	__u32 later = 9;
	__u32 inc = se_k3_exec_fault_route(1, INC, &later);
	assert(inc == INC && later == 1 &&
	       se_k3_fault_route(inc, later) == SE_K3_FAULT_CLAIM);
	/* A's own re-check: A still Audit, same incarnation: no deny. */
	reset();
	assert(!se_k3_admission_locked(&k, 0, 1, 1, 1, AUDIT));
	/* B is never looked at: nothing on B moves. */
	inc = se_k3_exec_fault_route(1, 0, &later);
	assert(!inc && later == 1 &&
	       se_k3_fault_route(inc, later) == SE_K3_FAULT_NONE);
	inc = se_k3_exec_fault_route(0, INC, &later);
	assert(!inc && !later &&
	       se_k3_fault_route(inc, later) == SE_K3_FAULT_CGROUP);
	/* The cgroup's route B, ACTIVE Strict at its incarnation: deny. */
	reset();
	assert(se_k3_admission_locked(&k, 0, 0, 0, 1, STRICT));
}

/* The unevaluated birth calls the re-check with same == live and final
 * (real_owner_k3_unevaluated_birth): Audit bumps sticky, Strict
 * denies, no live route (or one still adopting) allows with no bump. */
static void unevaluated_birth(void)
{
	assert(se_k3_audit_recheck(1, 1, AUDIT, 1) == SE_K3_AUDIT);
	assert(se_k3_audit_recheck(1, 1, STRICT, 1) == SE_K3_DENY);
	assert(se_k3_audit_recheck(0, 0, STRICT, 1) == SE_K3_UNSELECTED);
	assert(se_k3_audit_recheck(0, 0, AUDIT, 1) == SE_K3_UNSELECTED);
}

/* An unevaluated birth or a root barrier setns of an untracked task (a
 * runtime exec entry) moves the sequence, which the census token then
 * matches once the entry is gone; a tracked task's is sticky for the
 * incarnation. */
static void untracked_event(void)
{
	reset();
	se_k3_untracked_locked(&k, 1);
	se_k3_untracked_locked(&k, 1);
	assert(k.taint_sequence == 2 && !k.sticky);
	assert(se_k3_tainted_locked(&k, INC, 0));
	assert(!se_k3_tainted_locked(&k, INC, 2));
	se_k3_untracked_locked(&k, 0);
	assert(k.taint_sequence == 2 && k.sticky == 1);
	assert(se_k3_tainted_locked(&k, INC, 2));
	se_k3_untracked_locked(0, 1);
	se_k3_untracked_locked(0, 0);
}

/* A setns counts as the entry's own only into the mount namespace stamped
 * in this incarnation's cell: the host's or another container's (any other
 * inum), an unprovable target (0), an unstamped cell or another
 * incarnation is sticky. */
static void setns_own(void)
{
	reset();
	assert(se_k3_setns_own_locked(&k, INC, NEWNS, MNTNS));
	assert(!se_k3_setns_own_locked(&k, INC, NEWNS, MNTNS + 1));
	assert(!se_k3_setns_own_locked(&k, INC, NEWNS, 0));
	assert(!se_k3_setns_own_locked(&k, INC + 1, NEWNS, MNTNS));
	assert(!se_k3_setns_own_locked(&k, 0, NEWNS, MNTNS));
	assert(!se_k3_setns_own_locked(0, INC, NEWNS, MNTNS));
	/* The barrier's decision: only an untracked setns into its own
	 * namespace moves the sequence. */
	se_k3_untracked_locked(&k, 1 && se_k3_setns_own_locked(&k, INC, NEWNS,
							       MNTNS + 1));
	assert(k.sticky == 1 && !k.taint_sequence);
	se_k3_untracked_locked(&k, 1 && se_k3_setns_own_locked(&k, INC, NEWNS,
							       MNTNS));
	assert(k.sticky == 1 && k.taint_sequence == 1);
	se_k3_reset_locked(&k, INC, 0);
	assert(!se_k3_setns_own_locked(&k, INC, NEWNS, 0));
}

/* The kind decides with nstype 0 (crun): every kind but mount and user is
 * live history whatever its inum; a user namespace, no kind, an unknown bit
 * and two kinds at once are sticky. */
static void setns_kind(void)
{
	static const __u32 other[] = { 0x80,	   0x02000000, 0x04000000,
				       0x08000000, 0x20000000, 0x40000000 };
	static const __u32 bad[] = { 0,
				     0x10000000,
				     0x1,
				     0x100,
				     0x80000000,
				     0x08000000 | 0x40000000,
				     NEWNS | 0x40000000 };
	reset();
	for (unsigned i = 0; i < sizeof(other) / sizeof(other[0]); i++) {
		assert(se_k3_setns_own_locked(&k, INC, other[i], MNTNS + 1));
		assert(!se_k3_setns_own_locked(&k, INC + 1, other[i], MNTNS));
		assert(!se_k3_setns_own_locked(0, INC, other[i], MNTNS));
	}
	for (unsigned i = 0; i < sizeof(bad) / sizeof(bad[0]); i++)
		assert(!se_k3_setns_own_locked(&k, INC, bad[i], MNTNS));
}

/* The setns target stash (shared_k3.h): the barrier reads the last file
 * proc_ns_file saw, under the fault count it was written under. */
static void ns_stash(void)
{
	const __u64 own = (__u64)NEWNS << 32 | MNTNS;
	struct se_k3_ns_stash v = {};
	__u64 faults = 0;
	assert(se_k3_ns_target(&v, &faults) == 0);
	se_k3_ns_note(&v, &faults, NEWNS, MNTNS);
	/* Every check of the call, and no exit hook: it stays. */
	assert(se_k3_ns_target(&v, &faults) == own);
	assert(se_k3_ns_target(&v, &faults) == own);
	/* The next setns: another namespace, then a pidfd. */
	se_k3_ns_note(&v, &faults, NEWNS, MNTNS + 1);
	assert(se_k3_ns_target(&v, &faults) == own + 1);
	se_k3_ns_note(&v, &faults, NEWNS, MNTNS);
	se_k3_ns_note(&v, &faults, 0, 0);
	assert(se_k3_ns_target(&v, &faults) == 0 && faults == 0);
	/* A failed write leaves {own} behind: it is not read. */
	se_k3_ns_note(&v, &faults, NEWNS, MNTNS);
	se_k3_ns_note(0, &faults, NEWNS, MNTNS + 1);
	assert(faults == 1 && v.inum == MNTNS);
	assert(se_k3_ns_target(&v, &faults) == 0);
	/* A failure between this call's write and its check: sticky. */
	se_k3_ns_note(&v, &faults, NEWNS, MNTNS);
	assert(se_k3_ns_target(&v, &faults) == own);
	faults++;
	assert(se_k3_ns_target(&v, &faults) == 0);
	/* No stash. */
	assert(se_k3_ns_target(0, &faults) == 0);
}

/* The Audit -> Strict commit check. */
static void commit_check(void)
{
	reset();
	assert(!se_k3_tainted_locked(&k, INC, 0));
	assert(se_k3_tainted_locked(0, INC, 0));
	assert(se_k3_tainted_locked(&k, 0, 0));
	assert(se_k3_tainted_locked(&k, INC + 1, 0));
	se_k3_taint_locked(&k);
	assert(se_k3_tainted_locked(&k, INC, 0));
	assert(!se_k3_tainted_locked(&k, INC, 1));
	se_k3_sticky_locked(&k);
	assert(se_k3_tainted_locked(&k, INC, 1));
	/* Only a first publication clears the history. */
	se_k3_reset_locked(&k, INC + 1, MNTNS);
	assert(!se_k3_tainted_locked(&k, INC + 1, 0));
	assert(se_k3_tainted_locked(&k, INC, 0));
	/* Null cells are safe. */
	se_k3_taint_locked(0);
	se_k3_sticky_locked(0);
	se_k3_reset_locked(0, INC, MNTNS);
}

int main(int argc, char **argv)
{
	static const struct {
		const char *name;
		void (*run)(void);
	} scenarios[] = {
		{ "recheck", recheck },
		{ "admission-entry", admission_entry },
		{ "admission-fault-tracked", admission_fault_tracked },
		{ "admission-fault-untracked", admission_fault_untracked },
		{ "admission-fault-fallback", admission_fault_fallback },
		{ "admission-fault-flip", admission_fault_flip },
		{ "mapping-gate-publish-between",
		  mapping_gate_publish_between },
		{ "admission-fault-frozen", admission_fault_frozen },
		{ "exec-fault-moved", exec_fault_moved },
		{ "mapping-gate-fault", mapping_gate_fault },
		{ "unevaluated-birth", unevaluated_birth },
		{ "untracked-event", untracked_event },
		{ "setns-own", setns_own },
		{ "setns-kind", setns_kind },
		{ "ns-stash", ns_stash },
		{ "commit-check", commit_check },
	};
	if (argc != 2)
		return 2;
	for (unsigned i = 0; i < sizeof(scenarios) / sizeof(scenarios[0]); i++)
		if (!strcmp(argv[1], scenarios[i].name)) {
			scenarios[i].run();
			printf("%s: PASS\n", argv[1]);
			return 0;
		}
	return 2;
}
