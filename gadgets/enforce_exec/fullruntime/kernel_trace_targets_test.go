// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package fullruntime

import (
	"bytes"
	"strings"
	"testing"

	"github.com/cilium/ebpf/btf"
)

// traceTargetSpec builds a kernel-like BTF spec with the given functions.
func traceTargetSpec(t *testing.T, fns ...*btf.Func) *btf.Spec {
	t.Helper()
	var types []btf.Type
	for _, fn := range fns {
		types = append(types, fn)
	}
	b, err := btf.NewBuilder(types, nil)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := b.Marshal(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	spec, err := btf.LoadSpecFromReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	return spec
}

// TestKernelTraceTargets: the gate admits exactly
// int mntns_install(struct nsset *, struct ns_common *) and
// void css_set_move_task(struct task_struct *, struct css_set *, struct
// css_set *, bool) (#83 rounds 3 and 9: a kernel without one is refused up
// front, not by a failed load).
func TestKernelTraceTargets(t *testing.T) {
	i32 := &btf.Int{Name: "int", Size: 4, Encoding: btf.Signed}
	boolean := &btf.Int{Name: "_Bool", Size: 1, Encoding: btf.Bool}
	ptr := func(name string) btf.FuncParam {
		return btf.FuncParam{Name: name, Type: &btf.Pointer{Target: &btf.Struct{Name: name}}}
	}
	fn := func(name string, ret btf.Type, params ...btf.FuncParam) *btf.Func {
		return &btf.Func{Name: name, Type: &btf.FuncProto{Return: ret, Params: params}, Linkage: btf.StaticFunc}
	}
	last := btf.FuncParam{Name: "use_mg_tasks", Type: boolean}
	install := fn("mntns_install", i32, ptr("nsset"), ptr("ns_common"))
	move := fn("css_set_move_task", &btf.Void{}, ptr("task_struct"), ptr("css_set"), ptr("css_set"), last)
	if err := checkTraceTargets(traceTargetSpec(t, install, move)); err != nil {
		t.Fatalf("both targets: %v", err)
	}
	for name, c := range map[string]struct {
		install, move *btf.Func
		reason        string
	}{
		"install absent":        {fn("mntns_install_isra", i32, ptr("nsset"), ptr("ns_common")), move, "no traceable mntns_install"},
		"install one parameter": {fn("mntns_install", i32, ptr("nsset")), move, "mntns_install does not have 2 parameters"},
		"install swapped":       {fn("mntns_install", i32, ptr("ns_common"), ptr("nsset")), move, "parameter 0 is not a struct nsset"},
		"install void":          {fn("mntns_install", &btf.Void{}, ptr("nsset"), ptr("ns_common")), move, "unexpected return type"},
		"move absent":           {install, fn("css_set_move_task_isra", &btf.Void{}, last), "no traceable css_set_move_task"},
		"move three parameters": {install, fn("css_set_move_task", &btf.Void{}, ptr("task_struct"), ptr("css_set"), ptr("css_set")), "does not have 4 parameters"},
		"move other struct":     {install, fn("css_set_move_task", &btf.Void{}, ptr("task_struct"), ptr("cgroup"), ptr("css_set"), last), "parameter 1 is not a struct css_set"},
		"move int":              {install, fn("css_set_move_task", i32, ptr("task_struct"), ptr("css_set"), ptr("css_set"), last), "unexpected return type"},
	} {
		err := checkTraceTargets(traceTargetSpec(t, c.install, c.move))
		if err == nil || !strings.Contains(err.Error(), c.reason) {
			t.Errorf("%s: %v, want %q", name, err, c.reason)
		}
	}
}
