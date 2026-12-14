/* Copyright 2026 The Inspektor Gadget authors
 * SPDX-License-Identifier: Apache-2.0 */
/* Host contract for G019 gap 3 (per-record route holders, product
 * publisher): the ACTUAL shared_route.h / shared_snapshot.h transitions with
 * ENFORCE_EXEC_POOL_OPAQUE_PRODUCT_PUBLISHER_CANDIDATE. A revision commits
 * while the previous record has holders (it becomes RETIRING and keeps
 * them); holders release against their own record; fresh claims always
 * stamp the ACTIVE record; a RETIRING record is dropped only once it has no
 * holder (drop() mirrors real_owner_snapshot_drop's checks and order). */
#include <linux/bpf.h>
#include <assert.h>
#include <stdio.h>
#include <string.h>

static struct bpf_spin_lock *held;
static unsigned lock_errors;
static void bpf_spin_lock(struct bpf_spin_lock *lock)
{
	if (held)
		lock_errors++;
	held = lock;
}
static void bpf_spin_unlock(struct bpf_spin_lock *lock)
{
	if (held != lock)
		lock_errors++;
	held = NULL;
}

#define ENFORCE_EXEC_SOURCE_MODE_PIN_CANDIDATE 1
#define ENFORCE_EXEC_POOL_OPAQUE_PRODUCT_PUBLISHER_CANDIDATE 1
#define SE_ROUTE_CAPACITY 2
#include "shared_route.h"
#include "shared_k3.h"

#define CGROUP 7
#define SCOPE 31

static struct se_route_anchor a;
static struct se_shared_binding b;
static struct se_shared_object objects[3];
static struct bpf_spin_lock object_authority; /* stands in for the route lock */
/* Live mode switch K3: the slot's cell and the request's census token. */
static struct se_k3_route k3;
static __u64 token;

static void reset(void)
{
	memset(&a, 0, sizeof(a));
	memset(&b, 0, sizeof(b));
	memset(&k3, 0xa5, sizeof(k3)); /* dirty: the first publication resets */
	token = 0;
	for (__u32 i = 0; i < 3; i++)
		objects[i].state = (struct se_object){
			.slot = i, .generation = 1, .phase = SE_OBJECT_READY
		};
	b.state.scope = SCOPE;
	bpf_spin_lock(&a.lock);
	assert(!se_route_open_locked(&a, CGROUP, SCOPE, 0));
	bpf_spin_unlock(&a.lock);
}
/* Stage object o into record with class cls and commit it (first
 * publication or revision), as real_owner_commit_locked does: a revision's
 * class verdict (se_route_revision_class: a flagless class change is
 * refused), the preflight, then for a class change the drain
 * (se_route_class_change_drained_locked), and toward Strict the K3 check
 * (se_k3_tainted_locked against token); a first publication resets the K3
 * cell. 0 committed, -1 refused, 1 busy (a class change with holders), 2
 * tainted (K3); on -1, 1 and 2 nothing changed but the candidate, which is
 * aborted. */
static int publish_class(__u32 record, __u32 o, __u32 cls, __u32 class_change)
{
	struct se_pin_ticket h = { .object_slot = o,
				   .object_generation =
					   objects[o].state.generation };
	if (se_snapshot_prepare_locked(&b.state, record, &h, 1, cls))
		return -1;
	struct se_ticket_request r = { .scope = SCOPE,
				       .serial = b.state.records[record].serial,
				       .record = record,
				       .kind = SE_COMMAND_PIN };
	__u32 receipt;
	assert(!se_ticket_command(&object_authority, &b, &objects[o], &r,
				  &receipt));
	assert(!se_snapshot_prepared_locked(&b.state.records[record]));
	bpf_spin_lock(&a.lock);
	int first_publication = a.phase != SE_ROUTE_ACTIVE;
	int change = a.phase == SE_ROUTE_ACTIVE ?
			     se_route_revision_class(class_change,
						     a.execution_class, cls) :
			     0;
	int refused = change < 0 || se_route_commit_preflight_locked(
					    &a, &b.state, record,
					    b.state.records[record].serial,
					    a.admission_serial) ?
			      -1 :
		      change > 0 && se_route_class_change_drained_locked(
					    &a, &b.state) < 0 ?
			      -1 :
		      change > 0 && !se_route_class_change_drained_locked(
					    &a, &b.state) ?
			      1 :
		      change > 0 && cls == 2 &&
				      se_k3_tainted_locked(&k3, a.incarnation,
							   token) ?
			      2 :
			      0;
	if (!refused) {
		se_route_commit_publish_locked(&a, &b.state, record);
		if (first_publication)
			se_k3_reset_locked(&k3, a.incarnation, 4026531841U);
	}
	bpf_spin_unlock(&a.lock);
	if (refused) {
		struct se_snapshot *s = &b.state.records[record];
		assert(!se_snapshot_retire_locked(s));
		r.kind = SE_COMMAND_RELEASE;
		assert(!se_ticket_command(&object_authority, &b, &objects[o],
					  &r, &receipt));
		assert(!se_snapshot_reclaim_locked(s));
	}
	return refused;
}
static int publish(__u32 record, __u32 o)
{
	return publish_class(record, o, 2, 0) ? -1 : 0;
}
/* real_owner_snapshot_drop: 0 dropped (or FREE), 1 holders remain, -1. */
static int drop(__u32 record)
{
	bpf_spin_lock(&a.lock);
	struct se_snapshot *s = &b.state.records[record];
	__u32 phase = s->phase, count = s->count;
	int holders = s->claims || se_route_rec_held(&a, record);
	struct se_ticket_request r = { .scope = s->scope,
				       .serial = s->serial,
				       .record = record,
				       .kind = SE_COMMAND_RELEASE };
	__u32 o = s->tickets[0].object_slot;
	bpf_spin_unlock(&a.lock);
	if (phase == SE_SNAPSHOT_FREE)
		return 0;
	if (phase != SE_SNAPSHOT_RETIRING || count != 1)
		return -1;
	if (holders)
		return 1;
	__u32 receipt;
	if (se_ticket_command(&object_authority, &b, &objects[o], &r, &receipt))
		return -1;
	bpf_spin_lock(&a.lock);
	int result = se_snapshot_reclaim_locked(s);
	if (!result)
		*SE_ROUTE_REC(&a, record) = (struct se_route_rec){};
	bpf_spin_unlock(&a.lock);
	return result;
}
static int claim(struct se_route_claim *c)
{
	*c = (struct se_route_claim){};
	bpf_spin_lock(&a.lock);
	int r = se_route_claim_locked(&a, se_route_locator(0, a.incarnation),
				      CGROUP, c);
	bpf_spin_unlock(&a.lock);
	return r;
}
static int release(struct se_route_claim *c)
{
	bpf_spin_lock(&a.lock);
	int r = se_route_release_locked(&a, c);
	bpf_spin_unlock(&a.lock);
	return r;
}
static void quiescent(void)
{
	assert(!held && !lock_errors);
	assert(!a.early_claims && !a.source_pins);
	for (__u32 i = 0; i < 2; i++)
		assert(!a.rec[i].early_claims && !a.rec[i].source_pins &&
		       !b.state.records[i].claims);
}
static void first(void)
{
	assert(!publish(0, 0));
	assert(a.rec[0].phase == SE_SNAPSHOT_ACTIVE &&
	       a.rec[0].generation == 1 && a.rec[0].serial == 1);
}

/* A held claim no longer blocks the commit: its record turns RETIRING and
 * keeps the holder (route total and rec[old]); the new record is ACTIVE
 * with no holder; a fresh claim stamps the new record. */
static void commit_while_held(void)
{
	first();
	struct se_route_claim held0;
	assert(claim(&held0) == SE_ROUTE_OWNED && held0.record == 0);
	assert(!publish(1, 1));
	assert(a.active_record == 1 && a.payload_generation == 2);
	assert(a.rec[0].phase == SE_SNAPSHOT_RETIRING &&
	       a.rec[0].early_claims == 1 && a.early_claims == 1);
	assert(a.rec[1].phase == SE_SNAPSHOT_ACTIVE && !a.rec[1].early_claims);
	struct se_route_claim fresh;
	assert(claim(&fresh) == SE_ROUTE_OWNED && fresh.record == 1 &&
	       fresh.generation == 2);
	assert(a.rec[1].early_claims == 1 && a.early_claims == 2);
	/* The held claim is still valid against its RETIRING record. */
	assert(!release(&held0) && !a.rec[0].early_claims);
	assert(!release(&fresh));
	assert(!drop(0) && objects[0].state.pins == 0);
	quiescent();
}

/* The RETIRING record is dropped only once its holders are gone, and a
 * third revision (into that record) is refused meanwhile. Withdrawal is
 * refused while any holder remains. */
static void drop_and_third_revision(void)
{
	first();
	struct se_route_claim held0;
	assert(claim(&held0) == SE_ROUTE_OWNED);
	assert(!publish(1, 1));
	assert(drop(0) == 1 && objects[0].state.pins == 1);
	assert(publish(0, 2) == -1); /* record 0 is still RETIRING */
	bpf_spin_lock(&a.lock);
	assert(se_route_withdraw_locked(&a, &b.state) < 0);
	bpf_spin_unlock(&a.lock);
	assert(!release(&held0));
	assert(!drop(0) && objects[0].state.pins == 0);
	assert(!publish(0, 2) && a.payload_generation == 3 &&
	       a.rec[1].phase == SE_SNAPSHOT_RETIRING);
	assert(!drop(1));
	quiescent();
}

/* A reader of the RETIRING record (a claim already bound to it, moved to a
 * reader by the transfer) holds it: the ticket RELEASE is refused while it
 * reads; once it releases (allowed on RETIRING), the drop goes through. */
static void reader_holds_retiring(void)
{
	first();
	struct se_route_claim c;
	assert(claim(&c) == SE_ROUTE_OWNED);
	assert(!publish(1, 1));
	struct se_reader_owner owner = {};
	struct se_reader_token token = {};
	bpf_spin_lock(&a.lock);
	assert(!se_route_transfer_locked(&a, &b.state, &c, 0xc0, &owner,
					 &token));
	bpf_spin_unlock(&a.lock);
	assert(!c.owned && !a.rec[0].early_claims && token.record == 0 &&
	       b.state.records[0].claims == 1);
	assert(drop(0) == 1);
	struct se_ticket_request r = { .scope = SCOPE,
				       .serial = b.state.records[0].serial,
				       .record = 0,
				       .kind = SE_COMMAND_RELEASE };
	__u32 receipt;
	assert(se_ticket_command(&object_authority, &b, &objects[0], &r,
				 &receipt) < 0 &&
	       objects[0].state.pins == 1);
	/* A fresh reader never lands on the RETIRING record. */
	struct se_reader_owner fresh = {};
	struct se_reader_token fresh_token = {};
	bpf_spin_lock(&a.lock);
	assert(se_reader_acquire_retiring_locked(&b.state, 0, 1, 2, SCOPE, 0xc1,
						 &fresh, &fresh_token) < 0);
	assert(!se_reader_release_locked(&b.state, &owner, &token));
	bpf_spin_unlock(&a.lock);
	assert(!drop(0));
	quiescent();
}

/* A copied claim of a record that was dropped and reused by a later
 * generation is refused (its generation is no longer that record's), as is
 * a forged generation on a live record. */
static void reused_record_refused(void)
{
	first();
	struct se_route_claim c;
	assert(claim(&c) == SE_ROUTE_OWNED);
	struct se_route_claim copy = c;
	assert(!release(&c));
	assert(!publish(1, 1) && !drop(0));
	assert(!publish(0, 2) && !drop(1)); /* record 0 now generation 3 */
	assert(release(&copy) < 0 && !a.early_claims);
	struct se_route_claim live;
	assert(claim(&live) == SE_ROUTE_OWNED && live.record == 0);
	struct se_route_claim forged = live;
	forged.generation = 1;
	assert(release(&forged) < 0);
	assert(!release(&live));
	quiescent();
}

/* A source pin holds its record: the pinned re-claim (claim_source) works
 * on the RETIRING record (and stamps its identity), the identity
 * re-claim (unpinned) only on the ACTIVE one; the pin releases against its
 * RETIRING record; the drop waits for it. */
static void source_pin_on_retiring(void)
{
	first();
	struct se_route_claim c;
	assert(claim(&c) == SE_ROUTE_OWNED);
	struct se_source_mode_owner owner = {};
	struct se_source_mode_token token = {};
	bpf_spin_lock(&a.lock);
	assert(!se_route_source_pin_acquire_locked(&a, &c, 0xa0, 5, &owner,
						   &token));
	bpf_spin_unlock(&a.lock);
	assert(token.record == 0 && a.rec[0].source_pins == 1);
	assert(!release(&c));
	assert(!publish(1, 1));
	assert(drop(0) == 1);
	struct se_route_claim again = {};
	bpf_spin_lock(&a.lock);
	assert(se_route_claim_source_locked(&a, &owner, 0xa0, 5, 2, &again) ==
	       SE_ROUTE_OWNED);
	/* Unpinned identity re-claim of the RETIRING record: refused. */
	struct se_route_claim ident = {};
	assert(se_route_claim_ident_locked(&a, &owner.token, 2, &ident) ==
	       SE_ROUTE_STRICT_FAULT);
	bpf_spin_unlock(&a.lock);
	assert(again.record == 0 && again.generation == 1 &&
	       again.serial == 1 && a.rec[0].early_claims == 1);
	assert(!release(&again));
	bpf_spin_lock(&a.lock);
	assert(!se_route_source_pin_release_locked(&a, &owner, &token, 0xa0,
						   5));
	bpf_spin_unlock(&a.lock);
	assert(!a.rec[0].source_pins && !a.source_pins);
	assert(!drop(0));
	quiescent();
}

/* Saturation: a claim at the ~0U total faults and leaves every count. */
static void saturation(void)
{
	first();
	a.early_claims = (__u32)~0U;
	struct se_route_claim c;
	assert(claim(&c) == SE_ROUTE_STRICT_FAULT && !c.owned &&
	       !a.rec[0].early_claims);
	a.early_claims = 0;
	quiescent();
}

/* Live mode switch K1. Without the class-change flag a revision to the
 * other class is refused, with or without holders, and nothing changes
 * (today's behaviour). With the flag and the same class it is an ordinary
 * revision: no drain, it commits past a held claim. */
static void class_change_flagless(void)
{
	first();
	assert(publish_class(1, 1, 1, 0) == -1);
	assert(a.execution_class == 2 && a.payload_generation == 1 &&
	       a.active_record == 0 && !b.state.records[1].phase);
	struct se_route_claim c;
	assert(claim(&c) == SE_ROUTE_OWNED);
	assert(publish_class(1, 1, 1, 0) == -1);
	assert(!publish_class(1, 1, 2, 1)); /* flag, same class */
	assert(a.execution_class == 2 && a.payload_generation == 2 &&
	       a.rec[0].phase == SE_SNAPSHOT_RETIRING);
	assert(!release(&c) && !drop(0));
	quiescent();
}

/* With the flag and no holder the flip commits: the anchor takes the new
 * class, the old record is RETIRING with no holder and drops at once, a
 * fresh claim stamps the new class. And back. */
static void class_change_drained(void)
{
	first();
	assert(!publish_class(1, 1, 1, 1));
	assert(a.execution_class == 1 && a.payload_generation == 2 &&
	       a.rec[0].phase == SE_SNAPSHOT_RETIRING);
	assert(!drop(0));
	struct se_route_claim c;
	assert(claim(&c) == SE_ROUTE_OWNED && c.execution_class == 1 &&
	       c.record == 1);
	assert(!release(&c));
	assert(!publish_class(0, 2, 2, 1) && a.execution_class == 2);
	assert(!drop(1));
	quiescent();
}

/* Addition A, one refusal per holder kind: an early claim on the ACTIVE
 * record (the candidate preflight alone would commit past it, as
 * class_change_flagless shows), a source pin, a reader. Busy is 1
 * (retryable) and changes nothing; once the holder is gone the same
 * request commits. */
static void class_change_busy_early_claim(void)
{
	first();
	struct se_route_claim c;
	assert(claim(&c) == SE_ROUTE_OWNED && c.record == 0);
	bpf_spin_lock(&a.lock);
	assert(!se_route_rec_held(&a, 1)); /* the candidate is free */
	bpf_spin_unlock(&a.lock);
	assert(publish_class(1, 1, 1, 1) == 1);
	assert(a.execution_class == 2 && a.payload_generation == 1);
	assert(!release(&c));
	assert(!publish_class(1, 1, 1, 1) && a.execution_class == 1);
	assert(!drop(0));
	quiescent();
}
static void class_change_busy_source_pin(void)
{
	first();
	struct se_route_claim c;
	assert(claim(&c) == SE_ROUTE_OWNED);
	struct se_source_mode_owner owner = {};
	struct se_source_mode_token token = {};
	bpf_spin_lock(&a.lock);
	assert(!se_route_source_pin_acquire_locked(&a, &c, 0xa0, 5, &owner,
						   &token));
	bpf_spin_unlock(&a.lock);
	assert(!release(&c) && !a.early_claims && a.source_pins == 1);
	assert(publish_class(1, 1, 1, 1) == 1);
	assert(a.execution_class == 2 && a.payload_generation == 1);
	bpf_spin_lock(&a.lock);
	assert(!se_route_source_pin_release_locked(&a, &owner, &token, 0xa0,
						   5));
	bpf_spin_unlock(&a.lock);
	assert(!publish_class(1, 1, 1, 1) && a.execution_class == 1);
	assert(!drop(0));
	quiescent();
}
static void class_change_busy_reader(void)
{
	first();
	struct se_route_claim c;
	assert(claim(&c) == SE_ROUTE_OWNED);
	struct se_reader_owner owner = {};
	struct se_reader_token token = {};
	bpf_spin_lock(&a.lock);
	assert(!se_route_transfer_locked(&a, &b.state, &c, 0xc0, &owner,
					 &token));
	bpf_spin_unlock(&a.lock);
	assert(!a.early_claims && !a.source_pins &&
	       b.state.records[0].claims == 1);
	assert(publish_class(1, 1, 1, 1) == 1);
	assert(a.execution_class == 2 && a.payload_generation == 1);
	bpf_spin_lock(&a.lock);
	assert(!se_reader_release_locked(&b.state, &owner, &token));
	bpf_spin_unlock(&a.lock);
	assert(!publish_class(1, 1, 1, 1) && a.execution_class == 1);
	assert(!drop(0));
	quiescent();
}

/* The drain check's own refusals: a RETIRING record (binding or anchor
 * mirror; the publisher drops record ^ 1 first, so this is the locked
 * backstop), an unresolved source, an adopting or non-ACTIVE route. */
static void class_change_drain_backstops(void)
{
	first();
	struct se_route_claim c;
	assert(claim(&c) == SE_ROUTE_OWNED);
	assert(!publish(1, 1)); /* same class, record 0 RETIRING and held */
	assert(!release(&c));
	bpf_spin_lock(&a.lock);
	assert(se_route_class_change_drained_locked(&a, &b.state) == 0);
	b.state.records[0].phase = SE_SNAPSHOT_FREE; /* mirror alone */
	assert(se_route_class_change_drained_locked(&a, &b.state) == 0);
	b.state.records[0].phase = SE_SNAPSHOT_RETIRING;
	bpf_spin_unlock(&a.lock);
	assert(!drop(0));
	bpf_spin_lock(&a.lock);
	assert(se_route_class_change_drained_locked(&a, &b.state) == 1);
	/* Holders that leave on their own: busy (0, OPAQUE_REAL_CMD_BUSY). */
	a.unresolved_sources = 1;
	assert(se_route_class_change_drained_locked(&a, &b.state) == 0);
	a.unresolved_sources = 0;
	/* A route waiting for holders cannot fix: -1 (plain retry, at once),
	 * even with holders. */
	a.adopting = 1;
	assert(se_route_class_change_drained_locked(&a, &b.state) == -1);
	a.source_pins = 1;
	assert(se_route_class_change_drained_locked(&a, &b.state) == -1);
	a.source_pins = 0;
	a.adopting = 0;
	a.phase = SE_ROUTE_WITHDRAWN;
	assert(se_route_class_change_drained_locked(&a, &b.state) == -1);
	a.phase = SE_ROUTE_ACTIVE;
	assert(se_route_class_change_drained_locked(&a, &b.state) == 1);
	bpf_spin_unlock(&a.lock);
	quiescent();
}

/* K3: Audit -> Strict refuses when the taint sequence moved since the
 * census (token), and commits with the current token. Nothing changes on
 * a refusal. */
static void k3_sequence_moved(void)
{
	first();
	assert(k3.incarnation == a.incarnation && !k3.taint_sequence &&
	       !k3.sticky && k3.mntns == 4026531841U);
	assert(!publish_class(1, 1, 1, 1) && a.execution_class == 1);
	assert(!drop(0));
	token = k3.taint_sequence;
	bpf_spin_lock(&a.lock);
	se_k3_taint_locked(&k3); /* a taint event after the census */
	bpf_spin_unlock(&a.lock);
	assert(publish_class(0, 2, 2, 1) == 2);
	assert(a.execution_class == 1 && a.payload_generation == 2 &&
	       a.active_record == 1 && !b.state.records[0].phase);
	token = k3.taint_sequence; /* a fresh census */
	assert(!publish_class(0, 2, 2, 1) && a.execution_class == 2);
	assert(!drop(1));
	quiescent();
}

/* K3: sticky history refuses Audit -> Strict for the incarnation, with any
 * token; an ordinary revision does not reset it. */
static void k3_sticky(void)
{
	first();
	assert(!publish_class(1, 1, 1, 1) && !drop(0));
	bpf_spin_lock(&a.lock);
	se_k3_sticky_locked(&k3);
	bpf_spin_unlock(&a.lock);
	token = k3.taint_sequence;
	assert(publish_class(0, 2, 2, 1) == 2 && a.execution_class == 1);
	assert(!publish_class(0, 2, 1, 0) && a.execution_class == 1 &&
	       k3.sticky == 1); /* a revision keeps the history */
	assert(!drop(1));
	assert(publish_class(1, 1, 2, 1) == 2 && a.execution_class == 1);
	quiescent();
}

/* K3: Strict -> Audit ignores taint; a cell of another incarnation (or
 * none) refuses Audit -> Strict. */
static void k3_strict_to_audit_and_stale(void)
{
	first();
	bpf_spin_lock(&a.lock);
	se_k3_taint_locked(&k3);
	se_k3_sticky_locked(&k3);
	bpf_spin_unlock(&a.lock);
	assert(!publish_class(1, 1, 1, 1) && a.execution_class == 1);
	assert(!drop(0));
	bpf_spin_lock(&a.lock);
	k3 = (struct se_k3_route){ .incarnation = a.incarnation + 1 };
	bpf_spin_unlock(&a.lock);
	token = 0;
	assert(publish_class(0, 2, 2, 1) == 2 && a.execution_class == 1);
	assert(se_k3_tainted_locked(0, a.incarnation, 0));
	assert(se_k3_tainted_locked(&k3, 0, 0)); /* no incarnation */
	k3.incarnation = a.incarnation;
	assert(!publish_class(0, 2, 2, 1) && a.execution_class == 2);
	assert(!drop(1));
	quiescent();
}

/* se_route_revision_class truth table. */
static void class_change_verdict(void)
{
	assert(se_route_revision_class(0, 1, 1) == 0);
	assert(se_route_revision_class(1, 2, 2) == 0);
	assert(se_route_revision_class(0, 1, 2) == -1);
	assert(se_route_revision_class(0, 2, 1) == -1);
	assert(se_route_revision_class(1, 1, 2) == 1);
	assert(se_route_revision_class(1, 2, 1) == 1);
}

int main(int argc, char **argv)
{
	assert(argc == 2);
	static const struct {
		const char *name;
		void (*run)(void);
	} scenarios[] = {
		{ "commit-while-held", commit_while_held },
		{ "drop-and-third-revision", drop_and_third_revision },
		{ "reader-holds-retiring", reader_holds_retiring },
		{ "reused-record-refused", reused_record_refused },
		{ "source-pin-on-retiring", source_pin_on_retiring },
		{ "saturation", saturation },
		{ "class-change-flagless", class_change_flagless },
		{ "class-change-drained", class_change_drained },
		{ "class-change-busy-early-claim",
		  class_change_busy_early_claim },
		{ "class-change-busy-source-pin",
		  class_change_busy_source_pin },
		{ "class-change-busy-reader", class_change_busy_reader },
		{ "class-change-drain-backstops",
		  class_change_drain_backstops },
		{ "class-change-verdict", class_change_verdict },
		{ "k3-sequence-moved", k3_sequence_moved },
		{ "k3-sticky", k3_sticky },
		{ "k3-strict-to-audit-and-stale",
		  k3_strict_to_audit_and_stale },
	};
	for (size_t i = 0; i < sizeof(scenarios) / sizeof(scenarios[0]); i++) {
		if (strcmp(argv[1], "all") &&
		    strcmp(argv[1], scenarios[i].name))
			continue;
		reset();
		scenarios[i].run();
		printf("%s: PASS\n", scenarios[i].name);
	}
	return 0;
}
