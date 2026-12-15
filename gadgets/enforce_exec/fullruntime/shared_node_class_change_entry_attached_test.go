// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

//go:build enforce_exec_shared_qualification

package fullruntime

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"

	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/fullpolicy"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/operators"
)

// A runtime exec entry (kubectl exec, crictl exec) under Audit (README "Live
// mode switch: kernel contract", K3 exit table): runc starts its init with
// CLONE_INTO_CGROUP, so the entry and every task it forks have no TASK. Its
// unevaluated births and its setns into the container's mount namespace
// move the taint sequence, not sticky: the switch is refused while the
// entry lives and commits after it exits. Every other root barrier
// operation and every event of a tracked task stays sticky. Same
// environment as shared_node_class_change_live_attached_test.go; an
// object without the untracked rule fails (sticky).

// startSharedEntry starts /bin/sh -c script (with $CG the cgroup and $INIT
// the init's pid) as runc starts an exec entry:
// cloned into cgroup from outside (CLONE_INTO_CGROUP), in the host mount
// namespace, with no TASK. With private, it is started outside the cgroup
// in its own private mount namespace instead and the script moves itself
// in (echo $$ > "$CG/cgroup.procs"): an entry whose mount operations do
// not reach the host. Closing the returned writer ends a script that
// reads its stdin. The returned func reads its stdout so far.
func startSharedEntry(t *testing.T, cgroup string, init *sharedPipeInit, script string, private bool) (*exec.Cmd, io.WriteCloser, func() string) {
	t.Helper()
	cmd := exec.Command("/bin/sh", "-c", script)
	cmd.Env = append(os.Environ(), "CG="+cgroup, "INIT="+strconv.Itoa(init.cmd.Process.Pid))
	if private {
		cmd.SysProcAttr = &syscall.SysProcAttr{Unshareflags: syscall.CLONE_NEWNS}
	} else {
		dir, err := os.Open(cgroup)
		if err != nil {
			t.Fatal(err)
		}
		defer dir.Close()
		cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: int(dir.Fd())}
	}
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	// A file, not a pipe: a child left alive cannot hold Wait.
	path := filepath.Join(t.TempDir(), "out")
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	cmd.Stdout = file
	cmd.Stderr = os.Stderr
	cmd.WaitDelay = time.Second
	if err := cmd.Start(); err != nil {
		t.Fatalf("start the exec entry in %s: %v", cgroup, err)
	}
	t.Cleanup(func() { _ = in.Close(); _ = cmd.Process.Kill(); _ = cmd.Wait() })
	return cmd, in, func() string {
		raw, _ := os.ReadFile(path)
		return string(raw)
	}
}

// buildSharedHelper compiles testdata/<name>.c with the host's cc.
func buildSharedHelper(t *testing.T, name string) string {
	t.Helper()
	cc, err := exec.LookPath("cc")
	if err != nil {
		t.Fatal(err)
	}
	helper := filepath.Join(t.TempDir(), name)
	if out, err := exec.CommandContext(t.Context(), cc, "-O2", "-Wall", "-Werror", "-o", helper, "testdata/"+name+".c").CombinedOutput(); err != nil {
		t.Fatalf("compile %s: %v\n%s", name, err, out)
	}
	return helper
}

// startSharedOutside starts argv outside every route cgroup (another
// container's process) and returns its pid.
func startSharedOutside(t *testing.T, argv ...string) int {
	t.Helper()
	cmd := exec.Command(argv[0], argv[1:]...)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	return cmd.Process.Pid
}

// TestSharedNodeClassChangeEntryAttached: an Audit route's exec entry
// forks (an untracked parent: unevaluated births) and joins the
// container's mount namespace (setns CLONE_NEWNS into the init's, which the
// route stamped at its first publication), as runc's stages do, then keeps
// a child alive. While it lives the census counts it untracked, sticky stays 0 and
// the Audit -> Strict publish is refused (tainted, last-good kept). After
// it exits the route is eligible and the switch commits. On an object
// without the untracked rule sticky is nonzero at the first census.
func TestSharedNodeClassChangeEntryAttached(t *testing.T) {
	seq := buildSharedHelper(t, "setns_seq")
	const shell = `/bin/sh -c '/bin/sleep 600 & echo up; read x; kill $!; wait'`
	for _, c := range []struct{ name, join string }{
		// runc's nsexec: the nsfs file of the init's namespace.
		{"nsfs", `nsenter --mount=/proc/$INIT/ns/mnt `},
		// crun 1.31: every namespace with nstype 0, the mount one first;
		// the user namespace is the caller's own (EINVAL, 22).
		{"crun", seq + sharedCrunJoins + ` -- `},
	} {
		t.Run(c.name, func(t *testing.T) { sharedEntryAttached(t, c.join+shell) })
	}
}

// sharedCrunJoins is what crun 1.31 runs for a crictl exec (setns_seq
// operations), in its order.
const sharedCrunJoins = ` 0:/proc/$INIT/ns/mnt 0:/proc/$INIT/ns/net 0:/proc/$INIT/ns/ipc 0:/proc/$INIT/ns/pid 0:/proc/$INIT/ns/uts 0:/proc/$INIT/ns/cgroup 0:/proc/$INIT/ns/time '0:/proc/self/ns/user!22'`

func sharedEntryAttached(t *testing.T, script string) {
	e := sharedClassChangeStart(t)
	cgroup := e.cgroup("entry")
	init := startSharedPipeInit(t, cgroup, "ig15-g019-m4-entry-init")
	s := e.bind(init)
	if _, err := s.Publish(e.ctx, sharedClassChangePolicy("entry", fullpolicy.Audit)); err != nil {
		t.Fatalf("publish Audit (adoption): %v", err)
	}
	slot := s.Inspect().RouteSlot
	sharedM4RequireAdopted(t, e.gc, slot)
	before, err := s.ClassChangeEligibility(e.ctx)
	if err != nil || !before.Eligible || before.Census.Untracked != 0 || before.Census.Sticky != 0 {
		t.Fatalf("eligibility before the entry: %+v %v", before, err)
	}

	entry, in, out := startSharedEntry(t, cgroup, init, script, false)
	var eligibility SharedClassChangeEligibility
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		eligibility, err = s.ClassChangeEligibility(e.ctx)
		if err != nil {
			t.Fatalf("eligibility with the entry alive: %v", err)
		}
		if strings.Contains(out(), "up") && eligibility.Census.Untracked >= 2 || time.Now().After(deadline) {
			break
		}
	}
	// sh execs the joiner, which execs sh (ENTRY execs); that sh forks
	// sleep: 2 untracked tasks.
	if eligibility.Eligible || eligibility.Census.Untracked < 2 || eligibility.Census.Sticky != 0 {
		t.Fatalf("eligibility with the entry alive (want >= 2 untracked: sh, sleep; sticky 0): %+v", eligibility)
	}
	last := mustRoute(t, e.pub, slot)
	_, err = s.Publish(e.ctx, sharedClassChangePolicy("entry", fullpolicy.Enforce))
	var tainted *SharedClassChangeTaintedError
	if !errors.Is(err, ErrSharedClassChangeTainted) || !errors.As(err, &tainted) || tainted.Census.Untracked == 0 || tainted.Census.Sticky != 0 {
		t.Fatalf("Audit -> Strict with the entry alive: %v", err)
	}
	if have := mustRoute(t, e.pub, slot); have != last {
		t.Fatalf("route after the refusal %+v, last-good %+v", have, last)
	}

	// The entry exits.
	_ = in.Close()
	if err := entry.Wait(); err != nil {
		t.Fatalf("entry exit: %v (output %q)", err, out())
	}
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		eligibility, err = s.ClassChangeEligibility(e.ctx)
		if err == nil && eligibility.Eligible {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("eligibility after the entry exited: %+v %v", eligibility, err)
		}
	}
	if eligibility.Census.Untracked != 0 || eligibility.Census.Sticky != 0 || eligibility.Census.TaintSequence == before.Census.TaintSequence {
		t.Fatalf("census after the entry exited (want the sequence moved, sticky 0): %+v before %+v", eligibility.Census, before.Census)
	}
	state, err := s.Publish(e.ctx, sharedClassChangePolicy("entry", fullpolicy.Enforce))
	if err != nil || state.Class != sharedClassStrict || state.Incarnation != last.Incarnation {
		t.Fatalf("Audit -> Strict after the entry exited: %+v %v", state, err)
	}
	if got := init.smoke(t, e.ctx); got != "r0=0 r1000=126" {
		t.Fatalf("Strict verdicts after the switch: %q", got)
	}
	t.Logf("ENTRY slot %d census before %+v after %+v", slot, before.Census, eligibility.Census)
}

// TestSharedNodeClassChangeEntryStickyAttached: what the untracked rule
// leaves sticky. Each case runs on its own Audit route; once the task that
// did it is gone, the census must still report sticky and the route stays
// ineligible:
//   - an exec entry's mount, unshare(CLONE_NEWNS) and chroot (root barrier
//     operations other than setns);
//   - an exec entry's setns into the host mount namespace or another
//     container's (not the route's: it could hand a foreign fd to a
//     tracked task), and into a user namespace, also with nstype 0;
//   - a setns(pidfd, CLONE_NEWNS) into the container's own mount namespace:
//     the target of a pidfd is not proven;
//   - a compat setns into the host mount namespace with nstype 0, right
//     after a 64-bit one into the container's own by the same task: the
//     stash of the first must not serve the second;
//   - a tracked task's setns into its own mount namespace, and with nstype
//     0 into a network one;
//   - a tracked task's unevaluated birth (a fork past the route's TASK
//     quota: the target constructs no TASK).
func TestSharedNodeClassChangeEntryStickyAttached(t *testing.T) {
	seq := buildSharedHelper(t, "setns_seq")
	var e *sharedM4Env
	entry := func(script string) func(t *testing.T, cgroup string, init *sharedPipeInit) {
		return func(t *testing.T, cgroup string, init *sharedPipeInit) {
			cmd, _, out := startSharedEntry(t, cgroup, init, `echo $$ > "$CG/cgroup.procs" && `+script, true)
			if err := cmd.Wait(); err != nil {
				t.Fatalf("entry %q: %v (output %q)", script, err, out())
			}
		}
	}
	tracked := func(line string) func(t *testing.T, cgroup string, init *sharedPipeInit) {
		return func(t *testing.T, _ string, init *sharedPipeInit) {
			if out, code, err := init.run(e.ctx, line); err != nil || code != 0 {
				t.Fatalf("tracked %q: %q %d %v", line, out, code, err)
			}
		}
	}
	for _, c := range []struct {
		name string
		do   func(t *testing.T, cgroup string, init *sharedPipeInit)
	}{
		{"entry-mount", entry(`mount -t tmpfs none /mnt`)},
		{"entry-unshare", entry(`unshare -m /bin/true`)},
		{"entry-chroot", entry(`chroot / /bin/true`)},
		{"entry-setns-host", entry(`nsenter --mount=/proc/1/ns/mnt /bin/true`)},
		{"entry-setns-other", func(t *testing.T, cgroup string, init *sharedPipeInit) {
			other := startSharedOutside(t, "unshare", "-m", "--propagation", "private", "/bin/sleep", "600")
			waitSharedNamespaceChange(t, other, "mnt")
			entry(fmt.Sprintf(`nsenter --mount=/proc/%d/ns/mnt /bin/true`, other))(t, cgroup, init)
		}},
		{"entry-setns-userns", func(t *testing.T, cgroup string, init *sharedPipeInit) {
			other := startSharedOutside(t, "unshare", "-U", "--map-root-user", "/bin/sleep", "600")
			waitSharedNamespaceChange(t, other, "user")
			entry(fmt.Sprintf(`nsenter --user=/proc/%d/ns/user /bin/true`, other))(t, cgroup, init)
		}},
		{"entry-setns0-host", entry(seq + ` 0:/proc/1/ns/mnt -- /bin/true`)},
		{"entry-setns0-own-then-host", entry(seq + ` 0:/proc/$INIT/ns/mnt 0:/proc/1/ns/mnt -- /bin/true`)},
		{"entry-setns0-userns", func(t *testing.T, cgroup string, init *sharedPipeInit) {
			other := startSharedOutside(t, "unshare", "-U", "--map-root-user", "/bin/sleep", "600")
			waitSharedNamespaceChange(t, other, "user")
			entry(fmt.Sprintf(seq+` 0:/proc/%d/ns/user -- /bin/true`, other))(t, cgroup, init)
		}},
		{"entry-setns-pidfd", entry(seq + ` p0x20000:$INIT -- /bin/true`)},
		{"entry-setns-compat", entry(seq + ` 0:/proc/$INIT/ns/mnt c0:/proc/1/ns/mnt -- /bin/true`)},
		{"tracked-setns", tracked(`nsenter --mount=/proc/self/ns/mnt /bin/true`)},
		{"tracked-setns0-net", tracked(seq + ` 0:/proc/self/ns/net -- /bin/true`)},
		// bash: dash exits on a refused fork. 1024 sleeps exceed the TASK
		// quota of every profile; the ones past it are unevaluated.
		{"tracked-birth", tracked(`pids=; for i in $(seq 1024); do /bin/sleep 600 & pids="$pids $!"; done; kill $pids; wait; true`)},
	} {
		t.Run(c.name, func(t *testing.T) {
			// A node per case: the M4 profile has 2 bindings.
			e = sharedClassChangeStart(t)
			cgroup := e.cgroup("sticky-" + c.name)
			init := startSharedPipeInitShell(t, cgroup, "ig15-g019-m4-sticky-init", "/bin/bash")
			s := e.bind(init)
			if _, err := s.Publish(e.ctx, sharedClassChangePolicy("sticky-"+c.name, fullpolicy.Audit)); err != nil {
				t.Fatalf("publish Audit (adoption): %v", err)
			}
			slot := s.Inspect().RouteSlot
			sharedM4RequireAdopted(t, e.gc, slot)
			before, err := s.ClassChangeEligibility(e.ctx)
			if err != nil || !before.Eligible || before.Census.Sticky != 0 {
				t.Fatalf("eligibility before %s: %+v %v", c.name, before, err)
			}
			c.do(t, cgroup, init)
			// Only the init is left: nothing live blocks, sticky does.
			var eligibility SharedClassChangeEligibility
			for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(50 * time.Millisecond) {
				eligibility, err = s.ClassChangeEligibility(e.ctx)
				if err == nil && eligibility.Census.Untracked == 0 && eligibility.Census.Tainted == 0 || time.Now().After(deadline) {
					break
				}
			}
			if err != nil || eligibility.Eligible || eligibility.Census.Sticky == 0 || eligibility.Census.Untracked != 0 {
				t.Fatalf("eligibility after %s (want sticky, nothing live): %+v %v", c.name, eligibility, err)
			}
			if _, err := s.Publish(e.ctx, sharedClassChangePolicy("sticky-"+c.name, fullpolicy.Enforce)); !errors.Is(err, ErrSharedClassChangeTainted) {
				t.Fatalf("Audit -> Strict after %s: %v", c.name, err)
			}
			procs, _ := os.ReadFile(filepath.Join(cgroup, "cgroup.procs"))
			t.Logf("STICKY %s census %+v procs %q", c.name, eligibility.Census, strconv.Quote(strings.TrimSpace(string(procs))))
		})
	}
}

// TestSharedNodeClassChangeEntrySetnsRaceAttached: the fd-table race of an
// untracked setns (testdata/setns_race.c). An exec entry calls
// setns(5, CLONE_NEWNS), then setns(5, 0) in a second run, with the host
// mount namespace at fd 5 while a
// sibling sharing its fd table swaps fd 5 to the container's namespace and
// unshares the table. Every round that joined the host namespace must
// leave sticky history: two bumps, one per capability check of
// mntns_install. A judge that read the fd table at the capability check
// could count some of them as the container's own setns. The sticky delta
// is taken against a 0-round run of the same helper (its own exec).
// IG_SETNS_RACE_ROUNDS overrides the 20000 rounds.
func TestSharedNodeClassChangeEntrySetnsRaceAttached(t *testing.T) {
	helper := buildSharedHelper(t, "setns_race")
	rounds := "20000"
	if r := os.Getenv("IG_SETNS_RACE_ROUNDS"); r != "" {
		rounds = r
	}
	e := sharedClassChangeStart(t)
	cgroup := e.cgroup("setns-race")
	init := startSharedPipeInit(t, cgroup, "ig15-g019-m4-setns-race-init")
	s := e.bind(init)
	if _, err := s.Publish(e.ctx, sharedClassChangePolicy("setns-race", fullpolicy.Audit)); err != nil {
		t.Fatalf("publish Audit (adoption): %v", err)
	}
	sharedM4RequireAdopted(t, e.gc, s.Inspect().RouteSlot)
	run := func(n, nstype string) (uint64, string) {
		t.Helper()
		before, err := s.ClassChangeEligibility(e.ctx)
		if err != nil {
			t.Fatal(err)
		}
		cmd, _, out := startSharedEntry(t, cgroup, init, `echo $$ > "$CG/cgroup.procs" && exec `+helper+` /proc/1/ns/mnt /proc/$INIT/ns/mnt `+n+` `+nstype, true)
		if err := cmd.Wait(); err != nil {
			t.Fatalf("setns_race %s: %v (output %q)", n, err, out())
		}
		after, err := s.ClassChangeEligibility(e.ctx)
		if err != nil {
			t.Fatal(err)
		}
		return after.Census.Sticky - before.Census.Sticky, strings.TrimSpace(out())
	}
	for _, nstype := range []string{"0x20000", "0"} {
		base, out := run("0", nstype)
		if out != "rounds=0 host=0" {
			t.Fatalf("0 rounds: %q", out)
		}
		delta, out := run(rounds, nstype)
		var n, host uint64
		if _, err := fmt.Sscanf(out, "rounds=%d host=%d", &n, &host); err != nil || host == 0 {
			t.Fatalf("setns_race output %q (no round joined the host namespace): %v", out, err)
		}
		judged := (delta - base) / 2
		t.Logf("SETNS RACE nstype %s %s: sticky delta %d (exec baseline %d), host-namespace rounds judged sticky %d, missed %d", nstype, out, delta, base, judged, int64(host)-int64(judged))
		if delta-base != 2*host {
			t.Fatalf("%d of %d rounds that joined the host namespace left no sticky history (sticky delta %d, baseline %d)", int64(host)-int64(judged), host, delta, base)
		}
	}
}

// TestSharedNodeStrictSetnsTypeZeroAttached: the setns target changes K3
// only. Under Strict a setns with nstype 0 is denied (EPERM, 1) whatever
// its namespace, and one that names the network type is allowed, as before.
func TestSharedNodeStrictSetnsTypeZeroAttached(t *testing.T) {
	seq := buildSharedHelper(t, "setns_seq")
	e := sharedM4Start(t)
	init := startSharedPipeInit(t, e.cgroup("strict-setns"), "ig15-g019-m4-strict-setns-init")
	s := e.bind(init)
	if _, err := s.Publish(e.ctx, SharedBindingPolicy{Source: sharedM4Policy("strict-setns", "1", fullpolicy.Enforce, fullpolicy.Deny), Container: "strict-setns"}); err != nil {
		t.Fatalf("publish Strict: %v", err)
	}
	line := seq + ` '0:/proc/self/ns/net!1' '0:/proc/self/ns/mnt!1' '0x20000:/proc/self/ns/mnt!1' 0x40000000:/proc/self/ns/net -- /bin/true`
	if out, code, err := init.run(e.ctx, line); err != nil || code != 0 {
		t.Fatalf("setns under Strict: %q %d %v", out, code, err)
	}
}

// waitSharedNamespaceChange waits until pid's ns (mnt, user) differs from
// this process's: unshare has run.
func waitSharedNamespaceChange(t *testing.T, pid int, ns string) {
	t.Helper()
	self, err := os.Readlink("/proc/self/ns/" + ns)
	if err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if have, err := os.Readlink(fmt.Sprintf("/proc/%d/ns/%s", pid, ns)); err == nil && have != self {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("pid %d never left this %s namespace", pid, ns)
		}
	}
}

// TestSharedNodeCanaryCommandAttached: a node whose attach canary is
// /bin/true (SharedNodeConfig.CanaryCommand) starts. /bin/true never joins
// a mount namespace, so the canary must not wait for the setns target
// stash; the barrier's start check proves that the stash program ran
// (proveSharedSetnsStash). sharedM4StartWith fails the test when StartNode
// refuses.
func TestSharedNodeCanaryCommandAttached(t *testing.T) {
	_ = sharedM4StartWith(t, func(c *SharedNodeConfig) { c.CanaryCommand = []string{"/bin/true"} })
}

// TestSharedNodeSetnsStashProofAttached: the start check credits only the
// probe thread's own setns, not another task's. The real probe passes;
// then a probe whose own setns fails (EPERM, or the EINVAL a real probe
// returns too) while another thread makes a real setns that grows the
// program's run count must still fail the check: with the probe's error, or
// for EINVAL because the probe thread has no entry.
func TestSharedNodeSetnsStashProofAttached(t *testing.T) {
	e := sharedM4Start(t)
	value, _ := e.gc.GetVar(operators.NativeAttachmentPrefix + sharedSetnsStashProgram)
	receipt, _ := value.(*operators.NativeAttachment)
	receipts := map[string]*operators.NativeAttachment{sharedSetnsStashProgram: receipt}
	if err := proveSharedSetnsStash(e.gc, receipts); err != nil {
		t.Fatalf("the real probe: %v", err)
	}
	value, _ = e.gc.GetVar(operators.MapPrefix + sharedSetnsStashMap)
	stashes, _ := value.(*ebpf.Map)
	for _, c := range []struct{ probe, want error }{
		{unix.EPERM, unix.EPERM},
		{unix.EINVAL, ebpf.ErrKeyNotExist},
	} {
		before, err := sharedProgramStats(ebpf.ProgramID(receipt.ProgramID))
		if err != nil {
			t.Fatal(err)
		}
		err = proveSharedSetnsStashWith(stashes, receipts, func(fd, nstype int) error {
			// The probe thread is locked; this goroutine runs on another:
			// a real setns here grows the run count without the probe's.
			done := make(chan error)
			go func() { done <- unix.Setns(fd, nstype) }()
			if other := <-done; !errors.Is(other, unix.EINVAL) {
				t.Errorf("the other thread's setns: %v", other)
			}
			return c.probe
		})
		after, statsErr := sharedProgramStats(ebpf.ProgramID(receipt.ProgramID))
		if statsErr != nil || after.RunCount <= before.RunCount {
			t.Fatalf("premise: run count %d -> %d (%v), want it to grow", before.RunCount, after.RunCount, statsErr)
		}
		if !errors.Is(err, c.want) {
			t.Fatalf("probe failed with %v while another thread ran the program: %v, want %v", c.probe, err, c.want)
		}
	}
}

// TestSharedNodeClassChangeEntryTokenAttached (#83 round 7): the commit
// token closes the window between the deciding census reply and the
// publish. A misread host setns has exactly the effect of an untracked
// setns into the route's own mount namespace: the barrier moves the taint
// sequence, sticky stays 0. Outside the window, an entry that runs
// setns_once with the init's nsfs moves the sequence further than the same
// entry with "-" (no setns; its birth, exec and exit move it too), sticky
// 0. Run between the census reply and the publish (injected through the
// miss reader, which census() calls after the reply), the setns entry
// makes the kernel commit refuse on the token: Kernel tainted, last-good
// Audit kept. Any untracked task in that window moves the sequence; this
// test pins that the setns does, whatever the target judged.
func TestSharedNodeClassChangeEntryTokenAttached(t *testing.T) {
	once := buildSharedHelper(t, "setns_once")
	e := sharedClassChangeStart(t)
	cgroup := e.cgroup("token")
	init := startSharedPipeInit(t, cgroup, "ig15-g019-m4-token-init")
	s := e.bind(init)
	if _, err := s.Publish(e.ctx, sharedClassChangePolicy("token", fullpolicy.Audit)); err != nil {
		t.Fatalf("publish Audit (adoption): %v", err)
	}
	slot := s.Inspect().RouteSlot
	sharedM4RequireAdopted(t, e.gc, slot)
	setns, control := `exec `+once+` /proc/$INIT/ns/mnt`, `exec `+once+` -`
	run := func(script string) {
		entry, in, out := startSharedEntry(t, cgroup, init, script, false)
		_ = in.Close()
		if err := entry.Wait(); err != nil {
			t.Errorf("entry %q: %v (output %q)", script, err, out())
		}
	}
	census := func(step string) SharedClassChangeCensus {
		t.Helper()
		for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(50 * time.Millisecond) {
			el, err := s.ClassChangeEligibility(e.ctx)
			if err == nil && el.Eligible {
				return el.Census
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s: eligibility %+v %v", step, el, err)
			}
		}
	}
	// The premise, outside the window: the setns entry moves the
	// sequence by more than the control entry, sticky 0.
	c0 := census("start")
	run(control)
	c1 := census("after the control entry")
	run(setns)
	c2 := census("after the setns entry")
	if c2.TaintSequence-c1.TaintSequence <= c1.TaintSequence-c0.TaintSequence || c2.Sticky != 0 {
		t.Fatalf("premise: sequence %d -> %d (control) -> %d (setns), sticky %d; want the setns to move it further, sticky 0", c0.TaintSequence, c1.TaintSequence, c2.TaintSequence, c2.Sticky)
	}

	publisher, err := e.node.livePublisher(false)
	if err != nil {
		t.Fatal(err)
	}
	live, _ := publisher.(*sharedLiveProductPublisher)
	var cmd *productCommander
	if live != nil {
		cmd, _ = live.cmd.(*productCommander)
	}
	if cmd == nil || cmd.k3Misses == nil {
		t.Fatalf("live publisher %T has no setns stash recursion reader", publisher)
	}
	real := cmd.k3Misses
	defer func() { cmd.k3Misses = real }()
	// revise runs two censuses for Audit -> Strict: the pre-check, then
	// the deciding one right before the publish. Inject after the second.
	inject := func(script string) {
		calls := 0
		cmd.k3Misses = func() (uint64, error) {
			misses, err := real()
			if calls++; calls == 2 {
				run(script)
			}
			return misses, err
		}
	}

	last := mustRoute(t, e.pub, slot)
	inject(setns)
	_, err = s.Publish(e.ctx, sharedClassChangePolicy("token", fullpolicy.Enforce))
	var tainted *SharedClassChangeTaintedError
	if !errors.As(err, &tainted) || !tainted.Kernel || tainted.Census.Sticky != 0 {
		t.Fatalf("Audit -> Strict with an own-namespace setns after the census: %v, want the kernel's token refusal", err)
	}
	if have := mustRoute(t, e.pub, slot); have != last {
		t.Fatalf("route after the token refusal %+v, last-good %+v", have, last)
	}
	cmd.k3Misses = real
	census("after the refusal")
	state, err := s.Publish(e.ctx, sharedClassChangePolicy("token", fullpolicy.Enforce))
	if err != nil || state.Class != sharedClassStrict {
		t.Fatalf("Audit -> Strict with nothing in the window: %+v %v", state, err)
	}
	t.Logf("TOKEN sequence %d -> %d (control) -> %d (setns); setns in the window: kernel refused (token), last-good kept; then committed", c0.TaintSequence, c1.TaintSequence, c2.TaintSequence)
}
