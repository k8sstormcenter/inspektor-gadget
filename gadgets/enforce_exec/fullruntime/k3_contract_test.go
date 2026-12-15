// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package fullruntime

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestK3Contract drives full/shared_k3.h (live mode switch K3) on the host,
// at -O0 and -O2: the admission's taint events (ENTRY, a tracked and an
// untracked Audit fault, the sticky fallback, a class flip between the
// fault decision and the bump), the class re-check of the mapping gate and
// the unevaluated birth (a publish between the early refuse and the
// re-check), and the Audit -> Strict commit check.
func TestK3Contract(t *testing.T) {
	cc, err := exec.LookPath("cc")
	if err != nil {
		t.Fatal(err)
	}
	scenarios := []string{
		"recheck", "admission-entry", "admission-fault-tracked",
		"admission-fault-untracked", "admission-fault-fallback", "admission-fault-flip", "admission-fault-frozen", "exec-fault-moved",
		"mapping-gate-publish-between", "mapping-gate-fault", "unevaluated-birth", "untracked-event", "setns-own", "setns-kind", "ns-stash", "commit-check",
	}
	for _, optimization := range []string{"-O0", "-O2"} {
		t.Run(optimization, func(t *testing.T) {
			binary := filepath.Join(t.TempDir(), "k3")
			args := []string{
				"-std=gnu11", optimization, "-Wall", "-Wextra", "-Werror",
				"-iquote", "../full", "testdata/k3_contract.c", "-o", binary,
			}
			if out, err := exec.CommandContext(t.Context(), cc, args...).CombinedOutput(); err != nil {
				t.Fatalf("compile K3 fixture: %v\n%s", err, out)
			}
			for _, scenario := range scenarios {
				t.Run(scenario, func(t *testing.T) {
					out, err := exec.CommandContext(t.Context(), binary, scenario).CombinedOutput()
					if err != nil {
						t.Fatalf("K3 contract: %v\n%s", err, out)
					}
					if !strings.Contains(string(out), scenario+": PASS") {
						t.Fatalf("scenario did not run: %q", out)
					}
				})
			}
		})
	}
}

// TestK3SourcePins pins the product call sites of the K3 helpers that
// TestK3Contract drives: each taint event calls its helper under the route
// lock, the commit checks the cell, and the census is a read-only command.
func TestK3SourcePins(t *testing.T) {
	read := func(path string) string {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return squashSpace(string(raw))
	}
	verdict := read("bpf/opaque_real_owner_child_candidate.bpf.c")
	product := read("bpf/opaque_real_owner_product_publisher.h")
	gate := read("../full/shared_exec_map.h")
	judge := read("../full/shared_exec_map_judge.h")
	completion := read("../full/shared_pool_opaque_exec_work_completion_candidate.h")
	inherit := read("../full/shared_pool_opaque_inherit_candidate.h")
	capsule := read("../full/shared_exec_capsule.h")
	for name, pin := range map[string]struct {
		src, text string
		n         int
	}{
		"admission calls the helper under the route lock":    {verdict, "bpf_spin_lock(&a->lock);\n\tint same = a->incarnation == incarnation && incarnation &&\n\t\t   a->phase == SE_ROUTE_ACTIVE;\n\tint deny = se_k3_admission_locked(k3, r == SE_ROUTE_OWNED, tracked,\n\t\t\t\t\t  marked, same, a->execution_class);\n\tbpf_spin_unlock(&a->lock);\n\treturn deny ? SE_ROUTE_STRICT_FAULT : r;", 1},
		"a frozen fault never falls back to the cgroup":      {verdict, "int route = se_k3_fault_route(incarnation, later);\n\t\tif (route == SE_K3_FAULT_NONE)\n\t\t\treturn r;", 1},
		"the cgroup fallback is a first admission's":         {verdict, "if (route == SE_K3_FAULT_CGROUP) {\n\t\t\tconst __u64 *entry =\n\t\t\t\tse_opaque_real_route_index(&cgroup);", 1},
		"admission passes the later bit":                     {verdict, "r = real_owner_k3_admit(claim->slot, claim->incarnation, r,\n\t\t\t\t\tcgroup, *frozen & SE_CAP_LATER);", 1},
		"a frozen fault names its frozen route":              {verdict, `#ifdef ENFORCE_EXEC_POOL_OPAQUE_PRODUCT_PUBLISHER_CANDIDATE /* A frozen pass's Audit fault names its frozen route for K3 * (real_owner_k3_admit), never the current cgroup's. */ #define SE_CAP_K3_FROZEN_FAULT_ROUTE_LOCKED(claim, token) \ do { \ (claim)->slot = (token)->slot; \ (claim)->incarnation = (token)->incarnation; \ } while (0) #endif`, 1},
		"unpinned frozen fault records its route":            {capsule, "if (ir == SE_ROUTE_AUDIT_FAULT)\n\t\t\t\tSE_CAP_K3_FROZEN_FAULT_ROUTE_LOCKED(\n\t\t\t\t\tclaim, &c->owner.token);\n\t\t\tbpf_spin_unlock(&ia->lock);", 1},
		"pinned frozen fault records its route":              {capsule, "if (r == SE_ROUTE_AUDIT_FAULT)\n\t\t\tSE_CAP_K3_FROZEN_FAULT_ROUTE_LOCKED(claim,\n\t\t\t\t\t\t\t    &c->owner.token);\n\t\tbpf_spin_unlock(&a->lock);", 1},
		"admission runs on a fault and an owned Audit claim": {verdict, "if (r == SE_ROUTE_AUDIT_FAULT ||\n\t    (r == SE_ROUTE_OWNED && claim->execution_class == 1))", 1},
		"unevaluated birth re-checks and bumps":              {verdict, "int d = se_k3_audit_recheck(live, live, a->execution_class, 1);\n\tif (d == SE_K3_AUDIT)\n\t\tse_k3_untracked_locked(k3, untracked);\n\tbpf_spin_unlock(&a->lock);\n\treturn d == SE_K3_DENY;", 1},
		"target denies an unevaluated Strict birth":          {verdict, "if (SE_SETTLE_RESULT(result) && real_owner_k3_unevaluated_birth()) {", 1},
		"root barrier Audit is sticky":                       {verdict, "operation Strict refuses: sticky history (shared_k3.h),\n\t\t * the sequence for an untracked task's setns into the\n\t\t * route's own mount namespace, or with nstype 0 into a\n\t\t * namespace that is neither a mount nor a user one. */", 1},
		"frozen Audit under Strict is sticky":                {verdict, "#define SE_CAP_K3_FROZEN_AUDIT_UNDER_STRICT_LOCKED(a, k3) \\\n\tse_k3_sticky_locked(k3)", 1},
		"mapping gate re-checks and bumps":                   {gate, "int r = se_k3_audit_recheck(live && a->incarnation == incarnation, live,\n\t\t\t\t    a->execution_class, final);\n\tif (r == SE_K3_AUDIT)\n\t\tse_k3_sticky_locked(k3);", 1},
		"mapping gate faults never deny":                     {gate, "if (!c)\n\t\treturn se_k3_gate_fault(final);", 1},
		"mapping gate bad slot never denies":                 {gate, "if (slot >= SE_ROUTE_CAPACITY)\n\t\treturn se_k3_gate_fault(final);", 1},
		"mapping gate missing anchor never denies":           {gate, "if (!a)\n\t\treturn se_k3_gate_fault(final);", 1},
		"mapping gate refuse uses the re-check":              {judge, "int k3 = se_k3_refuse_class(em_k3_would_deny(c, final), class);\n\t\tif (k3 < 0 && !final)\n\t\t\treturn EM_RETRY;\n\t\tif (k3 >= 0)\n\t\t\tclass = k3;\n\t}\n\tem_emit(c, class, cell | hook << 8, file, path_file);", 1},
		// The regression guard for a verifier difference no host test sees:
		// AL2023 6.12 refuses an LSM exit of 1 (EM_RETRY) that 6.18 proves
		// unreachable. Both mapping gate exits clamp a positive value to 0.
		"mapping gate exits clamp a positive value": {gate, "return r > 0 ? 0 : r;\n}", 2},
		"mapping gate mmap exit clamps":             {gate, "\treturn r > 0 ? 0 : r;\n}\n\nSEC(\"lsm/file_mprotect\")", 1},
		"mapping gate reports every would-deny":     {judge, "if (k3 == SE_K3_UNSELECTED)\n\t\t\treturn 0;", 0},
		"terminal taints under the route lock":      {completion, "if (taint)\n\t\tse_k3_taint_locked(k3);", 1},
		"child inherits the parent's word":          {inherit, "born->k3_taint = SE_K3_TASK_TAINTED;", 1},
		"commit checks the cell":                    {product, "return se_k3_tainted_locked(k3, route->incarnation, r->taint_sequence);", 1},
		"first publication resets the cell":         {product, "se_k3_reset_locked(k3, route->incarnation,\n\t\t\t\t   (__u32)r->init_mntns);", 1},
		// SUB-10616: a census copies only this incarnation's cell, and a
		// foreign cell on an ACTIVE route is the invariant fault (unknown,
		// never tainted); the first publication stamps the cell in the
		// commit that makes the route ACTIVE (pin above).
		"census reads only its own cell":            {product, "if (stamped) {\n\t\t\tsequence = k3->taint_sequence;\n\t\t\tsticky = k3->sticky;\n\t\t}", 1},
		"census faults on a foreign cell":           {product, "\tif (!stamped)\n\t\treturn OPAQUE_REAL_CMD_INVARIANT;", 1},
		"first publication stamps on ACTIVE":        {product, "se_route_commit_publish_locked(route, b, real_owner_record(record));\n\tif (first) {\n\t\troute->adopting = 1;\n\t\troute->adopting_faults = 0;\n\t\t/* K3: a new incarnation starts with no taint history. */\n\t\tse_k3_reset_locked(k3, route->incarnation,", 1},
		"census command":                            {product, "SEC(\"syscall.s\")\nint opaque_real_route_census(struct opaque_real_route_census_request *r)", 1},
		"census counts a foreign charge unreadable": {product, "if (!meta || !payload || meta->locator != locator ||\n\t\t    meta->account_slot != slot ||\n\t\t    meta->account_incarnation != incarnation) {\n\t\t\tunreadable++;", 1},
	} {
		if strings.Count(pin.src, squashSpace(pin.text)) != pin.n {
			t.Errorf("K3 pin %q missing or duplicated", name)
		}
	}
}

// TestK3ExitTable pins, for each row of the fullruntime README's K3 exit
// table, the code that leaves the row's trace, and checks that the table
// names every row: each exit where a non-Strict mode allows an exec, a fork
// or a mapping that Strict refuses leaves a K3 trace before it returns.
func TestK3ExitTable(t *testing.T) {
	read := func(path string) string {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return squashSpace(string(raw))
	}
	verdict := read("bpf/opaque_real_owner_child_candidate.bpf.c")
	gate := read("../full/shared_exec_map.h")
	judge := read("../full/shared_exec_map_judge.h")
	completion := read("../full/shared_pool_opaque_exec_work_completion_candidate.h")
	execTx := read("../full/shared_exec.h")
	readme := read("README.md")
	barrier := read("../../common/root_barrier.h")
	type pin struct {
		src, text string
		n         int
	}
	// The exec fault trace itself: Audit passes only, on the cgroup's
	// route (the slot and incarnation 0 select it), through the
	// admission-fault trace.
	execFault := []pin{
		{verdict, "#define REAL_OWNER_K3_EXEC_FAULT(mode) \\\n\t((mode) == 1 && real_owner_k3_exec_fault(0))", 1},
		// The route rule of real_owner_cap_admit: a frozen exec (this
		// task and bprm, entry marker consumed) traces the route it froze
		// on, as a later pass; any other the cgroup's (review 7).
		{verdict, "if (c && !(bprm && m && m->task == task && m->bprm == bprm)) {", 1},
		{verdict, "frozen = c->phase == SE_CAP_FROZEN && c->task == task &&\n\t\t\t (!bprm || c->bprm == bprm);", 1},
		{verdict, "incarnation = se_k3_exec_fault_route(frozen, incarnation, &later);\n\treturn real_owner_k3_admit(slot, incarnation, SE_ROUTE_AUDIT_FAULT,\n\t\t\t\t   bpf_get_current_cgroup_id(),\n\t\t\t\t   later) == SE_ROUTE_STRICT_FAULT;", 1},
	}
	probe := pin{verdict, "if (!(result & 1) && (result & (64 | 128)) &&\n\t    real_owner_k3_exec_fault((__u64)bprm))\n\t\tresult |= 1;", 1}
	// The missed policy tail call traces before its fault event.
	graphMiss := pin{verdict, "SE_GRAPH_MISS();\n#ifdef ENFORCE_EXEC_POOL_OPAQUE_PRODUCT_PUBLISHER_CANDIDATE\n\t\t\t/* K3: an Audit pass the policy tail call missed,\n\t\t\t * before its fault event (which then reports Strict)\n\t\t\t * and the abort. */\n\t\t\tif (!(result & 1) &&\n\t\t\t    real_owner_k3_exec_fault((__u64)bprm))\n\t\t\t\tresult |= 1;\n#endif\n#ifdef SE_VERDICT_EVENTS", 1}
	terminal := []pin{
		{completion, "return success && (tx->known_deny || tx->global_unknown ||\n\t\t\t   tx->hard_fault || tx->conflicts);", 1},
		{completion, "if (taint)\n\t\tse_k3_taint_locked(k3);", 1},
	}
	birth := pin{verdict, "int untracked = !bpf_map_lookup_elem(&se_opaque_keys, &key);\n\tbpf_spin_lock(&a->lock);\n\tint live = a->incarnation && a->incarnation == (__u32)(loc >> 32) &&\n\t\t   a->cgroup_identity == cgroup &&\n\t\t   a->phase == SE_ROUTE_ACTIVE && !a->adopting;\n\tint d = se_k3_audit_recheck(live, live, a->execution_class, 1);\n\tif (d == SE_K3_AUDIT)\n\t\tse_k3_untracked_locked(k3, untracked);", 1}
	// Only a setns of an untracked task moves the sequence: the macro
	// expands in root_barrier_judge, whose parameter op names the
	// operation; every other operation and every tracked task is sticky.
	k3h := read("../full/shared_k3.h")
	rootBarrier := []pin{
		{verdict, "int untracked = setns && !bpf_map_lookup_elem(&se_opaque_keys, &key);\n\t__u64 target = untracked && setns == 2 ? REAL_OWNER_SETNS_TARGET() : 0;\n\tint coverage = 0;\n\tbpf_spin_lock(&a->lock);", 1},
		{verdict, "se_k3_untracked_locked(\n\t\t\tk3, untracked && se_k3_setns_own_locked(\n\t\t\t\t\t\t k3, a->incarnation,\n\t\t\t\t\t\t target >> 32, (__u32)target));", 1},
		// The target is the namespace of the file setns holds, noted by
		// proc_ns_file's fexit on every call (no syscall filter: a compat
		// setns overwrites it too), read only under the fault count it
		// was written under; never the fd table. A bool return is masked,
		// and i_private is read only for a namespace file.
		{verdict, "SEC(\"fexit/proc_ns_file\")\nint BPF_PROG(real_owner_ns_file, const struct file *file, int ret)\n{\n\t__u64 *faults = real_owner_ns_fault_count();\n\tstruct se_k3_ns_stash *v = bpf_task_storage_get(\n\t\t&real_owner_ns_stashes, bpf_get_current_task_btf(), 0,\n\t\tBPF_LOCAL_STORAGE_GET_F_CREATE);\n\t__u32 kind = 0, inum = 0;", 1},
		{verdict, "if (ret & 0xff) {\n\t\tstruct ns_common *ns =\n\t\t\tBPF_CORE_READ(file, f_inode, i_private);\n\t\tkind = real_owner_ns_kind(ns);\n\t\tinum = BPF_CORE_READ(ns, inum);\n\t}\n\tif (faults)\n\t\tse_k3_ns_note(v, faults, kind, inum);\n\treturn 0;", 1},
		{verdict, "\treturn faults ? se_k3_ns_target(v, faults) : 0;", 1},
		{k3h, "\tif (!v || v->faults != se_k3_ns_faults(faults))\n\t\treturn 0;\n\treturn (__u64)v->kind << 32 | v->inum;", 1},
		{verdict, "0x6e736673", 0},
		{verdict, "count.counter", 0},
		{verdict, "#define ROOT_BARRIER_COVERED(task)                                      \\\n\treal_owner_root_barrier_coverage(op != ROOT_BARRIER_SETNS ? 0 : \\\n\t\t\t\t\t !arg || arg == 0x20000\t  ? 2 : \\\n\t\t\t\t\t\t\t\t    1)", 1},
		{barrier, "root_barrier_judge(void *ctx, enum root_barrier_op op, __u64 arg)\n{\n\t// A prefixed name: the predicate expands here, in this scope. 64 bits,\n\t// so that a wide value is a fault and not truncated to \"not covered\".\n\t__u64 root_barrier_coverage_value =\n\t\tROOT_BARRIER_COVERED(bpf_get_current_task_btf());", 1},
		{barrier, "return root_barrier_judge(ctx, ROOT_BARRIER_SETNS,", 1},
	}
	rows := map[string][]pin{
		"exec: admission fault": {
			{verdict, "if (r == SE_ROUTE_AUDIT_FAULT ||\n\t    (r == SE_ROUTE_OWNED && claim->execution_class == 1))", 1},
			{verdict, "int deny = se_k3_admission_locked(k3, r == SE_ROUTE_OWNED, tracked,\n\t\t\t\t\t  marked, same, a->execution_class);", 1},
		},
		"exec: ENTRY": {
			{verdict, "if (r == SE_ROUTE_OWNED) {\n\t\tif (tracked)\n\t\t\treturn r; /* the exec terminal decides */", 1},
		},
		"exec: frozen class mismatch": append([]pin{
			{verdict, "return frozen_class == 2 ? 1 : 128;", 1}, probe,
		}, execFault...),
		"exec: no policy program": append([]pin{
			{verdict, "if ((result & 6) != 6) {\n\t\tresult |= 64;", 1}, probe,
		}, execFault...),
		"exec: policy tail call miss": append([]pin{graphMiss}, execFault...),
		"exec: class program failure": append([]pin{
			{verdict, "if (REAL_OWNER_K3_EXEC_FAULT(mode))\n\t\tmode = 2;\n\t(void)real_owner_policy_finish_stage_one(physical, bprm);", 1},
			{verdict, "if (REAL_OWNER_K3_EXEC_FAULT(mode))\n\t\tmode = 2;\n\tlong verdict = fe_lsm_verdict(mode, 0, 1, 0);", 1},
		}, execFault...),
		"exec: rule tail call miss": append([]pin{
			{verdict, "/* K3: an Audit pass no finish program decided. */\n\tif (REAL_OWNER_K3_EXEC_FAULT(mode))\n\t\tmode = 2;", 1},
		}, execFault...),
		"exec: continuation refused": append([]pin{
			{verdict, "long verdict = real_owner_policy_failure_global(ctx, mode);", 1},
			{verdict, "return REAL_OWNER_POLICY_FAILURE(ctx, (__u64)bpf_get_current_task_btf(),", 1},
		}, execFault...),
		"exec: Audit would-deny": terminal,
		"exec: unknown Audit match": append([]pin{
			{execTx, "if (d->error == FE_AUDIT_UNKNOWN ||\n\t    (d->audit_unknown & FE_AUDIT_DIAGNOSTIC_MASK))\n\t\ttx->hard_fault |= SE_EXEC_AUDIT_UNKNOWN;", 1},
		}, terminal...),
		"exec: transaction fault": append([]pin{
			{execTx, "tx->hard_fault |= SE_EXEC_HARD_FAULT;", 1},
		}, terminal...),
		"exec: role conflict": append([]pin{
			{execTx, "tx->conflicts |= 1U << i;\n\t\t\ttx->uncertain |= 1U << i;", 1},
		}, terminal...),
		"exec: terminal commit fault": {
			{completion, "if (taint && route) {", 1},
			{completion, "se_k3_sticky_locked(k3);", 1},
		},
		"exec: frozen Audit under Strict": {
			{verdict, "#define SE_CAP_K3_FROZEN_AUDIT_UNDER_STRICT_LOCKED(a, k3) \\\n\tse_k3_sticky_locked(k3)", 1},
		},
		"fork: source refusal": {
			{verdict, "#define REAL_OWNER_K3_SOURCE_BIRTH() real_owner_k3_unevaluated_birth()", 1},
			{verdict, "if (prepared == -2)\n\t\t\treal_owner_child_missing_target();\n\t\tif (mode == 2 || REAL_OWNER_K3_SOURCE_BIRTH())\n\t\t\treturn -1;", 1},
			birth,
		},
		"fork: missing target": {
			{verdict, "se_birth_park_abandon(&mode);\n#endif\n\treal_owner_child_missing_target();\n\tif (mode == 2 || REAL_OWNER_K3_SOURCE_BIRTH())\n\t\treturn -1;", 1},
			birth,
		},
		"fork: target failure": {
			{verdict, "if (SE_SETTLE_RESULT(result) && real_owner_k3_unevaluated_birth()) {", 1},
			birth,
		},
		"root barrier": rootBarrier,
		"mapping gate": {
			{gate, "if (r == SE_K3_AUDIT)\n\t\tse_k3_sticky_locked(k3);", 1},
			{judge, "int k3 = se_k3_refuse_class(em_k3_would_deny(c, final), class);", 1},
		},
	}
	for name, pins := range rows {
		if !strings.Contains(readme, squashSpace("| `"+name+"` |")) {
			t.Errorf("K3 exit %q is not in the README exit table", name)
		}
		for i, p := range pins {
			if got := strings.Count(p.src, squashSpace(p.text)); got != p.n {
				t.Errorf("K3 exit %q pin %d: found %d, want %d", name, i, got, p.n)
			}
		}
	}
	raw, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatal(err)
	}
	_, table, ok := strings.Cut(string(raw), "| Exit | Why Strict refuses | K3 action |")
	if ok {
		table, _, ok = strings.Cut(table, "\n\n")
	}
	if !ok {
		t.Fatal("README K3 exit table not found")
	}
	got := 0
	for line := range strings.SplitSeq(table, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "| `") {
			got++
		}
	}
	if got != len(rows) {
		t.Errorf("README K3 exit table has %d rows, the test pins %d", got, len(rows))
	}
}

// TestSyscallNumberTruncationPinned (no kernel): the x86 syscall-number
// readers truncate to a signed 32-bit value, so a number with a bit in
// 32..63 set (which the kernel ignores) is judged the same as its low 32
// bits. gadgets/common/root_barrier.h is shared with node-agent and compared
// byte for byte by its forkdrift check; keep the line and comment identical.
func TestSyscallNumberTruncationPinned(t *testing.T) {
	for path, want := range map[string]string{
		"../../common/root_barrier.h":                 "// The kernel dispatches on the low 32 bits only (syscall_get_nr).\n\treturn (int)BPF_CORE_READ(regs, orig_ax);",
		"bpf/opaque_real_owner_child_candidate.bpf.c": "#define REAL_OWNER_SYSCALL_NR(regs) ((int)(regs)->orig_ax)",
	} {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(raw), want) {
			t.Errorf("%s does not truncate the syscall number; want %q", path, want)
		}
	}
}
