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
// proc_ns_file of the given parameters and return type.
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
// bool proc_ns_file(const struct file *) (#83: a kernel without it is
// refused up front, not by a failed load).
func TestKernelTraceTargets(t *testing.T) {
	boolean := &btf.Int{Name: "_Bool", Size: 1, Encoding: btf.Bool}
	file := btf.FuncParam{Name: "file", Type: &btf.Pointer{Target: &btf.Const{Type: &btf.Struct{Name: "file"}}}}
	if err := checkTraceTargets(traceTargetSpec(t, "proc_ns_file", []btf.FuncParam{file}, boolean)); err != nil {
		t.Fatalf("proc_ns_file(file): %v", err)
	}
	for name, c := range map[string]struct {
		fn     string
		params []btf.FuncParam
		ret    btf.Type
		reason string
	}{
		"absent":         {"proc_ns_file_isra", []btf.FuncParam{file}, boolean, "no traceable proc_ns_file"},
		"two parameters": {"proc_ns_file", []btf.FuncParam{file, file}, boolean, "does not have one parameter"},
		"other struct":   {"proc_ns_file", []btf.FuncParam{{Name: "inode", Type: &btf.Pointer{Target: &btf.Struct{Name: "inode"}}}}, boolean, "is not a struct file"},
		"int":            {"proc_ns_file", []btf.FuncParam{file}, &btf.Int{Name: "int", Size: 4, Encoding: btf.Signed}, "does not return bool"},
	} {
		err := checkTraceTargets(traceTargetSpec(t, c.fn, c.params, c.ret))
		if err == nil || !strings.Contains(err.Error(), c.reason) {
			t.Errorf("%s: %v, want %q", name, err, c.reason)
		}
	}
}
