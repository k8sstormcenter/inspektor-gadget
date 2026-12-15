// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package fullruntime

import (
	"encoding/hex"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// KernelIdentity is one exact kernel build: the architecture (Go GOARCH), the
// release (uname -r), the sha256 of the vmlinux BTF (/sys/kernel/btf/vmlinux,
// lowercase hex) and the vmlinux GNU build-id (/sys/kernel/notes, lowercase
// hex). The BTF digest alone does not identify a build. SharedProductKernel
// and AdmitKernel return the running kernel's identity, for status and logs;
// it is never matched against a list.
type KernelIdentity struct {
	Arch    string
	Release string
	BTF     string
	BuildID string
}

// Kernel check names, the KernelCheckError.Check of a failed check.
const (
	KernelCheckArch      = "arch"
	KernelCheckBTF       = "btf"
	KernelCheckRelease   = "release"
	KernelCheckBuildID   = "build-id"
	KernelCheckBPFLSM    = "bpf-lsm"
	KernelCheckFtrace    = "ftrace"
	KernelCheckLivepatch = "livepatch"
	// KernelCheckMinRelease: the release is older than the architecture's
	// floor (sharedProductMinRelease), or its version cannot be read.
	KernelCheckMinRelease = "min-release"
	// KernelCheckTraceTarget: the kernel BTF has no traceable function
	// the product's fentry/fexit programs attach to (mntns_install, the
	// K3 setns target; css_set_move_task, the K3 cgroup leave), or not
	// with the expected prototype. Without it the product object does not
	// load, so the exec product gate refuses up front. Only that gate runs
	// the check (admitExecKernel), never AdmitKernel: the other sections
	// attach to neither.
	KernelCheckTraceTarget = "trace-target"
)

// sharedProductMinRelease is the oldest kernel (major, minor) per
// architecture: arm64 BPF trampolines, which BPF LSM and fentry/fexit
// programs need, exist from 6.0. amd64 has none below the BTF and LSM
// checks.
var sharedProductMinRelease = map[string][2]int{"arm64": {6, 0}}

// releaseVersion parses the leading "major.minor" of a kernel release.
func releaseVersion(release string) (int, int, bool) {
	major, rest, ok := strings.Cut(release, ".")
	if !ok {
		return 0, 0, false
	}
	end := 0
	for end < len(rest) && rest[end] >= '0' && rest[end] <= '9' {
		end++
	}
	maj, err1 := strconv.Atoi(major)
	min, err2 := strconv.Atoi(rest[:end])
	if err1 != nil || err2 != nil || end == 0 {
		return 0, 0, false
	}
	return maj, min, true
}

// KernelCheckError is a failed kernel check: Check names it, Err is why. A
// read failure is a failed check too, never a pass. SharedProductKernel,
// AdmitKernel and CheckKernelRuntime report it.
type KernelCheckError struct {
	Check string
	Err   error
}

func (e *KernelCheckError) Error() string {
	if e == nil {
		return "kernel check failed"
	}
	if e.Err == nil {
		return "kernel check " + e.Check + " failed"
	}
	return e.Err.Error()
}

func (e *KernelCheckError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

func kernelCheckFailed(check string, err error) *KernelCheckError {
	return &KernelCheckError{Check: check, Err: err}
}

// AdmitKernel runs the checks of the product kernel gate (SharedProductKernel),
// without its exec-only trace-target check (KernelCheckTraceTarget),
// on the running kernel, for the other BPF LSM sections of an agent: the
// architecture is a product architecture (amd64 or arm64), the vmlinux BTF
// sha256 is readable lowercase hex, the release is non-empty (and 6.0 or
// newer on arm64: sharedProductMinRelease), the GNU
// build-id is lowercase hex, bpf is in the active LSM list, ftrace is
// enabled and the kernel is not livepatched. Every kernel is admitted the
// same way, on these checks; no build list is consulted. It returns the
// running kernel's identity. Every failure, a read failure included, is a
// bare *KernelCheckError: the caller must then not enforce.
func AdmitKernel() (KernelIdentity, error) {
	return admitKernelIdentity(sharedProductKernelProbes)
}

// admitKernelIdentity runs AdmitKernel through probe p, in order:
// architecture, BTF digest, release, build-id (an identity failure is
// reported as such), then bpf LSM, ftrace and livepatch.
func admitKernelIdentity(p sharedProductKernelProbe) (KernelIdentity, error) {
	arch := p.arch()
	if !slices.Contains(sharedProductArches, arch) {
		return KernelIdentity{}, kernelCheckFailed(KernelCheckArch, fmt.Errorf("the shared exec engine requires one of %s, running on %s", strings.Join(sharedProductArches, ", "), arch))
	}
	digest, err := p.btfDigest()
	if err != nil {
		return KernelIdentity{}, kernelCheckFailed(KernelCheckBTF, fmt.Errorf("kernel BTF: %w", err))
	}
	if !isLowerHex(digest, 64) {
		return KernelIdentity{}, kernelCheckFailed(KernelCheckBTF, fmt.Errorf("kernel BTF sha256 %q is not lowercase hex", digest))
	}
	release, err := p.release()
	if err != nil {
		return KernelIdentity{}, kernelCheckFailed(KernelCheckRelease, fmt.Errorf("kernel release: %w", err))
	}
	if release = strings.TrimSpace(release); release == "" {
		return KernelIdentity{}, kernelCheckFailed(KernelCheckRelease, fmt.Errorf("empty kernel release"))
	}
	if floor, ok := sharedProductMinRelease[arch]; ok {
		maj, min, ok := releaseVersion(release)
		if !ok {
			return KernelIdentity{}, kernelCheckFailed(KernelCheckMinRelease, fmt.Errorf("kernel release %q has no major.minor version; %s needs %d.%d or newer", release, arch, floor[0], floor[1]))
		}
		if maj < floor[0] || (maj == floor[0] && min < floor[1]) {
			return KernelIdentity{}, kernelCheckFailed(KernelCheckMinRelease, fmt.Errorf("kernel %s is older than %d.%d, the oldest %s kernel with BPF trampolines (BPF LSM)", release, floor[0], floor[1], arch))
		}
	}
	buildID, err := p.buildID()
	if err != nil {
		return KernelIdentity{}, kernelCheckFailed(KernelCheckBuildID, fmt.Errorf("kernel build-id: %w", err))
	}
	if !isLowerHex(buildID, 0) {
		return KernelIdentity{}, kernelCheckFailed(KernelCheckBuildID, fmt.Errorf("kernel build-id %q is not lowercase hex", buildID))
	}
	lsm, err := p.lsm()
	if err != nil {
		return KernelIdentity{}, kernelCheckFailed(KernelCheckBPFLSM, fmt.Errorf("LSM list: %w", err))
	}
	if err := requireBPFLSM(lsm); err != nil {
		return KernelIdentity{}, kernelCheckFailed(KernelCheckBPFLSM, err)
	}
	if err := checkSharedProductKernelRuntime(p); err != nil {
		return KernelIdentity{}, err
	}
	return KernelIdentity{Arch: arch, Release: release, BTF: digest, BuildID: buildID}, nil
}

// admitExecKernel is admitKernelIdentity plus what only the exec product
// object needs: the functions its fentry/fexit programs attach to.
func admitExecKernel(p sharedProductKernelProbe) (KernelIdentity, error) {
	id, err := admitKernelIdentity(p)
	if err != nil {
		return KernelIdentity{}, err
	}
	if err := p.traceTargets(); err != nil {
		return KernelIdentity{}, kernelCheckFailed(KernelCheckTraceTarget, err)
	}
	return id, nil
}

// CheckKernelRuntime re-reads the two kernel controls that can change while
// the agent runs: ftrace_enabled and the livepatch taint. Call it at every
// status computation; it is never cached. A failure is a *KernelCheckError
// (KernelCheckFtrace or KernelCheckLivepatch) and means NotReady: with ftrace
// off, BPF trampolines (fentry/fexit and BPF LSM) stop running, so a deny
// becomes an allow. It is detected here, not guarded.
func CheckKernelRuntime() error {
	return checkSharedProductKernelRuntime(sharedProductKernelProbes)
}

// isLowerHex reports whether s is non-empty lowercase hex of n characters
// (any even length if n is 0).
func isLowerHex(s string, n int) bool {
	if s == "" || len(s)%2 != 0 || (n != 0 && len(s) != n) || strings.ToLower(s) != s {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}
