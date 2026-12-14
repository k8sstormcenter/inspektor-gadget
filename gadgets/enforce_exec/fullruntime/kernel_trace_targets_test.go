// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package fullruntime

import (
	"bytes"
	"strings"
	"testing"

	"github.com/cilium/ebpf/btf"
)

// traceTargetSpec builds a kernel-like BTF spec with one function named
// mntns_install of the given parameters and return type.
func traceTargetSpec(t *testing.T, name string, params []btf.FuncParam, ret btf.Type) *btf.Spec {
	t.Helper()
	fn := &btf.Func{Name: name, Type: &btf.FuncProto{Return: ret, Params: params}, Linkage: btf.StaticFunc}
	b, err := btf.NewBuilder([]btf.Type{fn}, nil)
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
// int mntns_install(struct nsset *, struct ns_common *) (review round 3 of
// #83: a kernel without it is refused up front, not by a failed load).
func TestKernelTraceTargets(t *testing.T) {
	i32 := &btf.Int{Name: "int", Size: 4, Encoding: btf.Signed}
	nsset := &btf.Pointer{Target: &btf.Struct{Name: "nsset"}}
	ns := &btf.Pointer{Target: &btf.Struct{Name: "ns_common"}}
	good := []btf.FuncParam{{Name: "nsset", Type: nsset}, {Name: "ns", Type: ns}}
	if err := checkTraceTargets(traceTargetSpec(t, "mntns_install", good, i32)); err != nil {
		t.Fatalf("mntns_install(nsset, ns): %v", err)
	}
	for name, c := range map[string]struct {
		fn     string
		params []btf.FuncParam
		ret    btf.Type
		reason string
	}{
		"absent":        {"mntns_install_isra", good, i32, "no traceable mntns_install"},
		"one parameter": {"mntns_install", good[:1], i32, "is not mntns_install(nsset, ns)"},
		"swapped":       {"mntns_install", []btf.FuncParam{good[1], good[0]}, i32, "parameter 0 is not a struct nsset"},
		"void":          {"mntns_install", good, &btf.Void{}, "does not return int"},
	} {
		err := checkTraceTargets(traceTargetSpec(t, c.fn, c.params, c.ret))
		if err == nil || !strings.Contains(err.Error(), c.reason) {
			t.Errorf("%s: %v, want %q", name, err, c.reason)
		}
	}
}
