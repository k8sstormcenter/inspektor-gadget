# Shared exec enforcement engine

This package is the shared CO-RE exec enforcement engine: one node-wide
`NodeEnforcer` per node, started with `StartNode`, that loads one product
object per profile (`g19pkg64/128/256/512`, one CO-RE object for every
kernel), binds up to two containers and publishes their compiled policies.
`New()` is the data operator (`enforce-exec-owner`) that claims the shared
node's host gadget; every other gadget gets no instance from it.

Every kernel is admitted the same way, on probes run at start and while the
node runs (see [Shared engine: supported kernels](#shared-engine-supported-kernels)).

## Shared-node implementation status and API contracts

`NodeEnforcer.Ready` depends on how the node was started:

- **Product node** (`WithSharedNodeHost`, a build without the
  `enforce_exec_shared_qualification` tag): `StartNode` admits every amd64
  and arm64 kernel that passes the product kernel gate (`SharedProductKernel`: bpf
  LSM, ftrace on, no livepatch, readable identity), with a product object of
  this release (see
  [Shared engine: supported kernels](#shared-engine-supported-kernels)), and
  refuses everything else with `ErrSharedNativeUnavailable` and the reason.
  Startup also verifies the root barrier (see [Root barrier](#root-barrier));
  a failure there is NotReady and the node does not start.
  `Ready` returns nil, also with zero bindings, unless an attach receipt, the
  product reaper, a witness (credit at exit, exec capsule, birth park, facts),
  a fail-closed NotReady or Unknown, stopped health, a refused Strict namespace
  (the agent is outside the initial pid/time namespaces) or a kernel control
  re-read at each call (ftrace off, livepatch) fails it; every such error wraps
  `ErrSharedNodeNotReady`. The same NotReady inputs also gate product startup:
  a product node whose agent is outside the initial pid/time namespaces does
  not start at all (no Strict and no Audit bindings), rather than starting
  NotReady. `NodeEnforcer.Degraded` reports the Degraded inputs
  (fail-closed Degraded window, image ledger, refused adoption, revision
  reports, verdict loss, overlay layout, recursion misses of the K3 setns
  target stash); they never fail `Ready`. A binding is
  protected only if node `Ready` is nil and
  `SharedBindingStatus.Protected(committedGeneration)` is nil: not removed, no
  `Fault`, `Attached`, `RoutePublished` and not `WithdrawPending`, the
  committed `Generation`, and no refused adoption.
- **Qualification node** (`WithSharedNodeQualification`, tag only) and every
  other node: `Ready` **never reports Ready**. It returns a startup error when
  the host is absent, mismatched, incomplete or closing/closed, and otherwise
  returns `ErrSharedNativeUnavailable`. On the protocol-only path, routing,
  union evaluator adaptation, qualified history publication and required
  attachment receipts are not integrated, and protocol preparation and Go tests
  do not establish protected workloads.

The two start paths are mutually exclusive: a qualification build refuses
`WithSharedNodeHost`, and a product build ignores the qualification seam.
In the product, commit and withdrawal are `SEC("syscall")` commands run by the
agent's admin thread and authenticated by profile, admin nonce, node cookie and
sequence: `opaque_real_route_publish` commits and `opaque_real_route_withdraw`
withdraws (`fullruntime/bpf/opaque_real_owner_product_publisher.h`).
`se_publication_arm` (the `cgroup_kn_lock_live` fexit) is
`gadget_program_disabled` there
(`fullruntime/bpf/opaque_real_owner_child_candidate.programs.yaml`); it is the
commit/withdrawal producer only on the protocol (qualification) path, where a
syscall receipt is not a producer. `se_arm_frame` is per-CPU scratch, not
epoch authority. Shared exec
reads `se_epoch_bank` through the kernel-owned `se_epoch_index`. `SE_ARM_BIND`
reserves that index on an earlier barrier; commit only accepts an index that
already names the cell. The unread `se_accepted_epochs` hash is not that
catalogue.

- Private shared-object preparation uploads compiler-owned content only. It
  grants no root, snapshot or image qualification.
- `fullpolicy.CompileSharedPolicyCompact` and
  `fullpolicy.NewSharedSnapshotCompact` provide scalar/compact diagnostics, not
  memory admission or activation guarantees. The Limited compiler and private
  worker have conditional logical accounting, but complete producing-artifact
  qualification remains unavailable; see the scope below.
- The private operation context deliberately has `context.Cause(op) == op.Err()`;
  it does not propagate a custom parent cause. Providers must not retain it beyond
  the synchronous, joined operation. Joining retires logical ownership, not
  allocator/GC or scheduler resources.

### Product predicate admission (G020)

The product evaluator produces only some of the facts a `fullpolicy.Rule` can
test. A predicate whose fact is missing would evaluate UNKNOWN on every exec
(Strict denies, Audit reports unknown), so the product path refuses it at
admission. `BindingSession.Publish` (`SharedBindingPolicy.compile`) checks
every rule and exception against one table, `SharedProductFactSupport`
(`shared_product_facts.go`), before compiling anything. It refuses the first
unsupported predicate with `ErrSharedPredicateUnsupported`. The wrapped
`*SharedPredicateUnsupportedError` names the policy, the rule index (and the
exception index, if the predicate is in one) and the predicate kind.

| Predicate (kind) | Kernel fact | Product support |
|---|---|---|
| `Actor.Role` (`actor.role`) | roles from the exact exec history (`se_exec_fill_roles_preclassified`) | supported |
| `Actor.UID` (`actor.uid`) | effective UID (`cred->euid`) | supported |
| `Actor.Container` (`actor.container`) | binding container name, staged in the snapshot metadata | supported |
| `Actor.Path` (`actor.path`) | actor path (UNKNOWN when deleted, not UTF-8, longer than 255 bytes or not under the binding root) | supported |
| `Target.Path` (`target.path`) | target path, per pass (same UNKNOWN rules; a memfd target is UNKNOWN with its own reason) | supported |
| `Actor.Ancestor` (`actor.ancestor`) | up to 16 ancestor paths, complete at the binding's init or the workload's edge | supported |
| `Target.FSType` (`target.fsType`) | filesystem class | supported |
| `Target.Argv.StdinIsPipe` (`target.stdinIsPipe`) | stdin is a pipe | supported |
| `Actor.FromImage` / `Target.FromImage` (`actor.fromImage` / `target.fromImage`) | image origin (`actor_image`/`target_image`) from the binding's sealed image index: 1 the file is backed by an indexed read-only lower layer of the container's own overlay; 0 not from the image (an upper or copied-up file, another filesystem, a foreign overlay); -1 UNKNOWN (no index, backing file failing the pointer-chain check, writable layer, memfd, overlay layout unavailable, any read fault). A FromImage policy is refused at publish without a sealed index | supported |
| `Target.Argv.Contains` / `Prefix` (`target.argv`) | argv | **refused for the PoC**: the stock-kernel product evaluator has no authoritative argv fact (documented limitation, follow-up issue) |

`FromImage` is layer classification, not content authentication. The
classifier (`full/shared_image_classify.h`) validates the overlay pointer chain
from the exec file to its backing real file; no digest, fs-verity or IMA check
runs, so someone who can modify a lower layer on the host defeats it:

| Level | Name | What it proves | Product |
|---|---|---|---|
| L1 | Pathname match | the resolved path matches a pattern | `Actor.Path`, `Target.Path` |
| L2 | Layer classification | the file is backed by an indexed read-only lower layer of the container's own overlay, not the writable layer | `FromImage` |
| L3 | Authenticated image provenance | the file's content matches a digest tied to the image (fs-verity, IMA or a verified layer) | not offered |

The header comment's "authenticated backing real file" means this pointer-chain
check (L2), not L3.

`Target.SetRole` is an effect, not a predicate, and is admitted. The table is
the only switch: the work that adds a fact producer changes its entry to
supported. `TestSharedProductFactProducerPins` fails when an entry is
supported but no producer source pin exists for it.

### Verdict events (G020, event ABI 1)

Every product object emits one event per evaluated exec pass (the first
pass and each `#!`/binfmt_misc interpreter pass), and one per fail-closed
fault, on the `verdict` datasource (ring `opaque_real_verdict_events`,
`SharedProfile.VerdictRing`, annotation `enforce-exec-shared-verdict-ring`;
image annotation `enforce-exec-shared-event-abi: "1"`). The layout is
`full/shared_verdict_event.h`: the legacy `enforce_exec_full` event byte for
byte up to `error`, then `exec_class`, `scope`, `exec_id`, `pass`,
`uncertain`, `facts_unknown`, `uncertain_deny` (u32, in the former padding
at offset 356: the struct stays 376 bytes, event ABI "1"), `task_cookie`
and `load_epoch`.

- **Correlation contract.** Consumers key an exec on `(load_epoch,
  task_cookie, exec_id)`, unique per node: `load_epoch` is the random
  nonzero epoch the agent sets per collection load (`task_cookie` restarts
  on every load), `task_cookie` is the
  exec'ing TASK's identity cookie (a node-wide sequence), `exec_id` that
  TASK's exec sequence, equal on every pass of one exec (`pass` 0, 1, ...).
  `exec_id` alone is NOT unique (each new task starts at 1). `host_pid` is
  informational only (pids are reused). `generation` and `scope` name the
  route publication (`SharedCompiled.Generation`); bit i of `matched_rules`
  is `SharedCompiled.Program.Rules[i]`. A fault event carries the exec's
  identity when its receipt is still present, 0 otherwise. An owned exec
  pass that never reaches a policy program (ENTRY, a failed open or reader
  begin, a pending or terminal fault, a failed transfer) emits its one fault
  event from the `bprm_check_security` program; it usually has no receipt,
  so the program takes `generation` and `scope` from the pass's route claim
  instead: the consumer routes it like any other event (SUB-10297). It carries
  the exec file's path when known (best effort, for the report only:
  `bpf_path_d_path` of `bprm->file`, absolute, at most 255 bytes, not
  anchored or walked to the root like the pass facts; a deleted file keeps
  the " (deleted)" suffix), else `path_result` -1. A fork refusal emits no
  event.
- **Verdict.** `deny && mode == 2` is exactly the LSM denial. `error` is
  0..4: an Audit UNKNOWN fact is `error 0` with `uncertain 1`.
  `deny` then reports what the known facts decided (often the fallback
  allow), so an Audit UNKNOWN on a deny rule would look like a plain allow:
  `uncertain_deny 1` says a deny could not be decided because of an UNKNOWN
  fact (an Audit deny rule whose match was UNKNOWN, or the Audit deny
  fallback reached only because an Audit allow rule's match was UNKNOWN;
  the evaluator's `FE_AUDIT_GLOBAL_SUPPRESS`). It is 1 only with
  `uncertain 1` and `error 0`, and 0 on every fail-closed and fault event.
  A Strict
  UNKNOWN fact (`error 2`) or role conflict (`error 3`) reports the class
  verdict `deny 1 mode 2`. Faults (user decision D1): Strict `deny 1 mode 2
  error 1`, Audit `deny 1 mode 1 error 1`, `pass` 4294967295, every
  `facts_unknown` bit. A fault whose pass was ENTRY (a task with no TASK, a
  runtime entry refused by design) has `error 4` (`SE_VERDICT_ERROR_ENTRY`)
  instead of 1 (SUB-10297). A prior LSM denial emits nothing.
- **Delivery never decides a verdict.** The verdict is computed before the
  event is reserved; a full ring loses the event (`KernelEventCounters`
  `Lost`), which labels the node Degraded only (D2), never NotReady.

### Conditional shared-worker qualification

The private worker covers only a **never-staged, generation-zero binding**. It
uses one joined operation for object compilation, union compilation and staging;
it does not establish accepted history, general reload or activation.

On the exact reviewed Go 1.27.3 Linux/amd64 source/tool/profile pins, the
[conditional composition](../fullpolicy/qualification/worker_composition.go)
derives these logical operation-owned terms:

| Term | Bytes |
|---|---:|
| Bootstrap `B` | 536 |
| Project phase maximum | 1,310,800 |
| Selected dependency maximum | 1,454 |
| Combined tail `T` | 1,312,254 |

The fixed reservation would be `B + T = 1,312,790`; object and union compiler
debits remain cumulative and separate. Package/library startup owners, including
the carrier and warmed type caches, are not charged again per operation. These
terms are not an allocator, stack, RSS or complete node-resource bound.

**Complete worker evidence remains unavailable.** `deriveWorkerTail` still
refuses, so the conditional calculation cannot issue a positive PREBUILD or
carrier. Both producer phases generate fresh lowering and typed-Go sentinel
checks bound to the selected snapshot, exports, profile/tools and runner
identity. The typed check does not certify arbitrary unsafe or assembly writes;
opaque-input disposition and final published-consumer/release provenance remain
separate requirements. Diagnostic checks against older published consumer pins
do not qualify the unpublished shared-runtime changes.

The [qualification tooling](../fullpolicy/qualification/README.md) keeps runner
source linkage `UNPROVEN` and native activation `NOT_QUALIFIED`. Approved
signed-image digest verification remains the external release/deployment trust
requirement; these tools do not establish it, and hashes alone are not
authentication. No positive descriptor or Ready state follows from these local
tools or their tests.

## Shared engine: supported kernels

### Statement

The shared engine (product node) admits every amd64 and arm64 kernel the
same way,
on its probes (`SharedProductKernel`, re-run by `StartNode` and at image
instantiation): `bpf` in the active LSM list, `ftrace_enabled=1`, no
livepatch (`TAINT_LIVEPATCH` clear), and a readable identity (a
lowercase-hex vmlinux BTF sha256, a non-empty release, a lowercase-hex GNU
build-id). On arm64 the release must also be 6.0 or newer (check
`min-release`): arm64 BPF trampolines, which BPF LSM needs, start at 6.0.
The kernel BTF must have `bool proc_ns_file(const struct file *)`, the
target of the K3 setns stash's fexit (check `trace-target`; exec product
only, `AdmitKernel` does not run it). Anything else is refused. No kernel build list takes part in the
admission: the node reads the identity of every kernel (the BTF sha256 of
`/sys/kernel/btf/vmlinux`, the GNU build-id from `/sys/kernel/notes` and the
release from `uname -r`), refuses one it cannot read, and reports it (status
and logs); it never matches it against a list.

What is proved on every admitted kernel, at start and while it runs:

- the product object's own load checks every type, field, kfunc and attach
  target it uses (CO-RE relocation and the verifier);
- `FMODE_BACKING` and the overlay `private_data` layout are probed live; a
  failed `FMODE_BACKING` probe refuses (FromImage facts are unavailable and
  the node is Degraded); it is never cached;
- the startup canary proves every attached program runs;
- the live witness latches NotReady when an exec or fork reaches its
  tracepoint without its LSM hook's mark, or when ftrace goes off.

What is not proved: hook ordering and verdict semantics across the exec
paths (see [What the probes cannot prove](#what-the-probes-cannot-prove)).
There is no startup deny self-test: a test binding would hold one of the
node's two route slots until teardown.

Ftrace and livepatch are re-read at every `Ready` (`CheckKernelRuntime`).
Ftrace is detected, not guarded: `sysctl kernel.ftrace_enabled=0` is
accepted while the node runs, and `Ready` reports NotReady ("ftrace is not
enabled") at its next call. With ftrace off the BPF trampolines stop, so a
Strict deny can become an allow; treat a NotReady node as unprotected. Only
root can change the sysctl.

**D1 (LSM-only exec outcome).** The image carries no failure-frame
`attach_to` target; the exec frame is `lsm/bprm_creds_for_exec` ..
`lsm/bprm_committed_creds` (success) or `tp_btf/sys_exit` (failure) on every
kernel, and an `attach_to` override on any probe is refused. The loaded
eBPF object's sha256 (recorded by the eBPF operator for native owners,
`operators.NativeProgramDigestKey`) must be one of this release's product
objects of the running architecture (`sharedProductObjects`,
`testdata/shared_product_objects.tsv`), on every kernel of it alike (an
object of the other architecture is refused); a rebuilt object with another digest is refused. Every
other kernel or image is refused at agent start (`StartNode`) with an error
that wraps `ErrSharedNativeUnavailable` and names the reason.

**Qualification builds.** A build with the `enforce_exec_shared_qualification`
tag admits the qualified candidate (`WithSharedNodeQualification`) on the
same checks (`verifySharedCandidateKernel`). There,
`IG_ENFORCE_EXEC_SKIP_LSM_LIST_GATE=1` skips only the LSM-list check, so the
canary negative test shows that the startup canary alone refuses a kernel
without the bpf LSM. A shared node that is neither a product nor a
qualification node is refused at instantiation.

**Kernel witness and startup canary (stage 1, `shared_kernel_witness.go`).**
StartNode makes every attached program prove it runs (the canary forks, execs
and exits; a silent program refuses the start), then requires the
`ftrace_enabled` weak ksym to have resolved, then judges the `d1_witness`
cells. Live, the node latches NotReady until restart when the syscall exit
reads `kernel.ftrace_enabled == 0`, or when an exec or fork reaches its
tracepoint (`sched_process_exec`, `sched_process_fork`) without the mark its
LSM hook (`bprm_committed_creds`, `task_alloc`) leaves in the task's own BPF
task storage. A mark dies with its task, so no number of io_uring workers or
zombies can exhaust anything. **Start refusals and retry:** an exec or fork in
flight while the links attach reaches its tracepoint unmarked; StartNode
refuses with `ErrSharedKernelWitness` wrapping
`ErrSharedKernelWitnessRetryable`, and the agent retries StartNode with
backoff (a fresh load counts from zero; `StartNodeRetrying` bounds the
attempts and doubles the wait up to a cap). A refusal with ftrace seen off, the
ksym unresolved or a failed mark creation is not retryable for this boot.
The canary is also public as `RunAttachCanary(ctx, receipts, canaryCmd)` for
programs outside this engine (node-agent's privilege, network and file
sections run it with their own child). A silent program is
`ErrAttachCanarySilent` (`*AttachCanarySilentError` names the programs); any
other canary failure says nothing about the hooks and is not marked.

**Witness memory (DaemonSet sizing).** A mark lives in BPF task storage,
allocated with `GFP_ATOMIC` from the BPF memory allocator and charged to the
agent's memory cgroup. On a 6.12 kernel an element is `sizeof(struct
bpf_local_storage_elem)` (128 bytes, cache-line aligned) plus the 16-byte mark,
taken from the 192-byte size class; a task's first task-storage element also
allocates its `struct bpf_local_storage` (about 176 bytes, 192-byte class),
shared with the engine's other task-storage maps. So each live task that forked
(its own fork mark) and exec'd (its exec mark) since the agent loaded holds at
most 2 x 192 + 192 = 576 bytes, freed with the task: about 58 MB per 100,000
live tasks in the worst case. Size the node-agent DaemonSet memory limit with
headroom for `576 B * max_live_tasks` above the agent's baseline (for example,
about 58 MiB for 100,000 live tasks). A creation that fails (memory limit) is
counted in cell [10] and latches the node NotReady (`ErrSharedKernelWitness`);
it refuses with `-ENOMEM` only when the task is in a Strict-bound cgroup, so
Audit, unbound, and host tasks are never blocked.

**One syscall-exit program.** `real_owner_capsule_terminal`
(`tp_btf/sys_exit`) carries the ftrace witness and, for exec syscalls only
(amd64: x86_64, ia32 and x32 `execve`/`execveat`; arm64: arm64 and AArch32
`execve`/`execveat`), the failure terminal and the
capsule terminal (there were two `sys_exit` programs). Every syscall of every
task on the node still pays for the syscall-tracepoint slow path that any
`sys_exit` program enables.

**One CO-RE object per profile.** The product objects are not built per
kernel: per-kernel builds had identical instructions after CO-RE relocation
and differed only in unrelocated placeholders and in the BTF/DWARF copied
from each kernel's `vmlinux.h`. `sharedProductObjects` (`kernel_matrix.go`,
`testdata/shared_product_objects.tsv`) pins four sha256 per architecture
and release (`g19pkg64/128/256/512` for amd64 and for arm64), for every
kernel of that architecture. The overlay `private_data`
layout is derived from the overlay BTF shape and relocated by the object
(`struct ovl_file___se_image`), and `FMODE_BACKING`, a preprocessor constant
that BTF does not carry and that changed inside the 6.12 stable series, is
probed live (`kernel_probe.go`) on every kernel: a failed probe refuses.
Every path refuses a kernel without the bpf LSM, with ftrace off, or
livepatched. The objects are built with `ENFORCE_EXEC_D1_LSM_ONLY`: there are
no failure-frame symbols to resolve.

After ftrace has been disabled, even briefly, the node can stay Degraded until
the agent restarts. While ftrace was off the `lsm/task_free` trampolines did
not run, so frees were missed; a later exit at a reused task address then finds
an earlier lifetime's tombstone and credit at exit counts it stale
(`REAL_OWNER_EXIT_STALE` in `bpf/opaque_real_owner_child_candidate.bpf.c`).
`ExitCredit` (`exit_credit.go`) treats any stale tombstone as a fault, and
`sharedLiveExitCredit.check` (`shared_host.go`) keeps that fault until the
node stops: `Ready` stays NotReady ("shared candidate credit at exit
degraded", `stale=N`) and `StopNode` reports the same error after a complete
teardown. This is expected and fail closed (task tracking is incomplete after
an ftrace-off window); recovery is to restart the node-agent. It does not
always happen: it needs an address freed in the window to be reused before
the node stops.

**Rebuilding the pinned objects.** `bpf/build-product.sh`
rebuilds the four product objects of one architecture
(`ENFORCE_EXEC_PRODUCT_ARCH=amd64`, the default, or `arm64`;
`g19pkg64/128/256/512`; one CO-RE object per profile for every kernel) with the exact flag set of the
qualification build plus `ENFORCE_EXEC_D1_LSM_ONLY` (at neutral paths, see
below), and `--check` compares
each sha256 with that architecture's rows of
`testdata/shared_product_objects.tsv`. The BPF bytecode does not depend on
the build host, so both architectures are built on the same (amd64) runner.
Build it in the pinned Debian trixie container: the CI job
`test-enforce-exec-product-objects` does, for both architectures, and
`make enforce-exec-product-objects` runs the same image and scripts with
docker (objects in `enforce-exec-product-objects/amd64` and `/arm64`).
After an intended change of the object bytes, `make enforce-exec-product-pins`
(`bpf/rotate-product-pins.sh`) rotates every pin: it builds both
architectures twice in the pinned image and requires identical bytes,
replaces the object pins in the testdata, the Go tables and the image table
under "Product images", regenerates
`shared_product_manifest.go` (`internal/genproductmanifest`, which requires
the same map and program name sets on both architectures), then the
manifest and index pins, and checks the images again. `bpf/install-product-toolchain.sh` installs every
package from one snapshot.debian.org timestamp, and checks the packages
that decide the bytes against `bpf/product-toolchain-debs.sha256`:
`clang-21` `1:21.1.8-3~bpo13+2` (its version string is in the object) and
its libraries, and `libbpf-dev`/`libbpf1` `1:1.5.0-3` (the headers).
`build-product.sh` refuses another Clang or libbpf-dev version. The one
CO-RE `vmlinux.h` of each architecture (a `bpftool btf dump` of a 6.18
kernel BTF of that architecture; only its types are used, every access is
relocated at load) is committed xz-compressed as
`testdata/core-vmlinux/vmlinux.h.xz` (amd64) and `vmlinux-arm64.h.xz`
(arm64, AL2023 6.18); the decompressed sha256 is checked.

**Neutral build paths (pinset p1).** The objects carry, in DWARF and BTF,
the absolute paths of the build (the BTF line text and FWD type order depend
on them). The script therefore always compiles at fixed real directories it
creates in the container, `/src/inspektor-gadget` (a copy of the BPF sources)
and `/src/btf/6.18` (amd64) or `/src/btf/6.18-arm64` (the header directory
name is part of the object bytes), never at the checkout path, and refuses an object
that embeds `/home/`, `/root/` or the checkout path. The objects are
byte-identical from any checkout path (measured for stage 1: the pinned
toolchain image and the CI image with `install-product-toolchain.sh`, at two
checkout paths, built the same four sha256). Prefix maps are not used: a
measured `-fdebug-prefix-map` build changed the FWD order of the objects.

### Product images

The two pinned objects of each profile (amd64 and arm64) are packaged into
one product gadget image per profile, built in the default build by
`BuildSharedProductImage` (`shared_product_oci.go`): an index holding
exactly two manifests, `linux/amd64` then `linux/arm64`, each with the
merged product metadata as config (`candidate/gadget.yaml`, the packaged
attach declaration, the geometry annotations and the event ABI; stage 1 has
no failure-frame attach target) and that architecture's object as its one
layer. Nothing time- or host-dependent is written (no annotations, no
timestamps, the platforms are fixed), so the digests are a function of the
objects and this source; a manifest is built exactly as a single-platform
one, so an unchanged object keeps its manifest digest. The images are
**never pushed to a registry**: the node-agent image build rebuilds them from
source into its `tracers.tar` and must reproduce the pinned digests. The same
image runs on every kernel the product gate admits, each pulling the
manifest of its architecture.

| Profile | Image (local reference) | Arch | Manifest digest | Index digest |
|---|---|---|---|---|
| `g19pkg64` | `enforce-exec-shared:g19pkg64` | `amd64` | `sha256:01f5d7dee78155d9a5c2a303297a42dea66c4eec9fa6f36f2953756f7c6da718` | `sha256:ac0a44c89e501c81d2f8f43fa5894104402f71ae0740423eba1a8f149ff45bc2` |
| `g19pkg64` | `enforce-exec-shared:g19pkg64` | `arm64` | `sha256:2ec5761b045b769c84a12d4731ee3e9d016a314d6623309809fb55075bd8a5f6` | `sha256:ac0a44c89e501c81d2f8f43fa5894104402f71ae0740423eba1a8f149ff45bc2` |
| `g19pkg128` | `enforce-exec-shared:g19pkg128` | `amd64` | `sha256:df0f092d05fcf6c53ed8eb9d0cd6be00eda77a350ff16e375e2e3155c0466b4f` | `sha256:df8bf9f466b9a336ab88f3ae8d53bc9d84221979f4f1cc3ddfb7d0864141e4e1` |
| `g19pkg128` | `enforce-exec-shared:g19pkg128` | `arm64` | `sha256:c1246e013cea1d89a9d6475bc78c9e18bbb48ff07b9908fb8992934c4ceb6a0b` | `sha256:df8bf9f466b9a336ab88f3ae8d53bc9d84221979f4f1cc3ddfb7d0864141e4e1` |
| `g19pkg256` | `enforce-exec-shared:g19pkg256` | `amd64` | `sha256:a86e00c844fedabce1643a5a9cf2fedc63fadbca9f39e2931a4fff82cb306a14` | `sha256:cf596db9a9113c83d3f8c32e73a4c09a236681ba2a3022ddefcbf29b4c120217` |
| `g19pkg256` | `enforce-exec-shared:g19pkg256` | `arm64` | `sha256:1b50c5defc4da4ffbc988f3b0698bd2b49308d6845a7ad217478d660538657d0` | `sha256:cf596db9a9113c83d3f8c32e73a4c09a236681ba2a3022ddefcbf29b4c120217` |
| `g19pkg512` | `enforce-exec-shared:g19pkg512` | `amd64` | `sha256:e4b93e462a1766a080c9674d0205ced6cbe450c13688195a50ac368d91ff794a` | `sha256:2603abbaae5a4646048e8c25e0e663674a8790770b98148bdf889c7d5cc68b37` |
| `g19pkg512` | `enforce-exec-shared:g19pkg512` | `arm64` | `sha256:84b20fe6c0287aa52b0e9dc5bd1ad6b4ac469914ee86082952d1758313fe61f4` | `sha256:2603abbaae5a4646048e8c25e0e663674a8790770b98148bdf889c7d5cc68b37` |

The reference (tag) is not part of any digest.

- **Pins.** `testdata/shared_product_images.tsv` (profile, image, arch,
  object sha256, manifest and index digest; one row per profile and
  architecture) mirrors `sharedProductImagePins`
  (`TestSharedProductImagePinsMatchTestdata`). `SharedProductImagePins()`
  exports them, one per profile in profile order (`g19pkg64`, `128`, `256`,
  `512`), each with its `Platforms` (arch, object sha256 and manifest
  digest, amd64 then arm64), its `IndexDigest` and the objects'
  `SharedProfile`. Its geometry is compiled into
  the object and annotated on the image (the geometry the qualification ran
  with, `TestSharedProductImageProfileMatchesQualification`). Its budget
  fields are host-side runtime limits, not in the object or the digests; the
  values are the qualification sizes: CompileBytes 8 MiB, TelemetryBytes
  4096, CandidateBytes 1 MiB, RolloutBytes 4096, PossibleCPUs 64 (see
  "Geometry limits" for the 64-CPU host limit). node-agent compiles in
  `g19pkg128`.
- **Names.** `enforce-exec-shared:<profile>`, tagged in a layout under its
  normalized name (`ghcr.io/inspektor-gadget/gadget/enforce-exec-shared:...`,
  like any short gadget name). The manifest-digest check is node-agent's,
  not IG's: the agent resolves the name in `tracers.tar` and pins the
  manifest digest of the architecture it checks, so a re-wrapped index (`ig image export`) is harmless. IG
  has no manifest or index check at run time; its runtime binding of an
  image is the loaded object's sha256 (one of this release's product
  objects of the running architecture), the probe targets (no `attach_to` override) and the geometry
  annotations.
- **Build.** `make enforce-exec-product-images` rebuilds the objects of both
  architectures in the pinned container, then runs `cmd/productimages` on
  the host (`-objects DIR` with `DIR/amd64` and `DIR/arm64`): it writes the
  OCI layout `enforce-exec-product-objects/layout` and
  `product-images.json`, prints one OK/FAIL line per image with the built
  (and, on FAIL, the pinned) digests, and fails unless every digest equals
  the pins. The CI job `test-enforce-exec-product-objects` runs the same
  steps and uploads the layout, the JSON and the check output
  (`check.log`) as the artifact `enforce-exec-product-images`.
- **The digest check is not optional.** `BuildSharedProductImage` itself
  compares the built manifest digests and the index digest with the pin and returns an
  error wrapping `ErrSharedProductImageMismatch` (with both digests) on any
  difference. So the drift check applies to whoever builds the images: IG CI
  and node-agent's image build alike. The digests depend on this source (the
  metadata, the packaging, the emitter switch, the profile) and on the
  modules that encode the metadata (viper, yaml.v3, oras, image-spec) **as
  resolved by the building module**: node-agent's go.mod may select other
  versions than IG's, and IG's `replace` directives (for example
  `github.com/cilium/ebpf => github.com/matthyx/ebpf`) are not inherited by
  a module that imports IG. A build that resolves differently fails instead
  of shipping other digests. A change that is intended needs new pins (read
  the built digests from the FAIL lines or `product-images.json`) and a
  requalification.

The job only builds: loading the objects on a kernel is the manual
product-load run (`test/product-load`: build a bundle on a workstation, run
its guest script as root on any machine, judge the results).

### Exported kernel check (other enforcement sections)

The product kernel gate is exported for other BPF LSM sections
(`kernel_identity.go`, `kernel_matrix.go`), so they do not keep a copy of it:

- `SharedProductKernel() (KernelIdentity, error)`: the shared engine's
  product kernel gate on the running kernel, in order: architecture amd64 or
  arm64 (`KernelIdentity.Arch` is the running one), a
  readable lowercase-hex BTF digest, a non-empty release (6.0 or newer on
  arm64), a lowercase-hex build-id, then `bpf` in the active LSM list, `ftrace_enabled=1` and no
  livepatch. It returns the running identity (for status reporting). A
  refusal wraps both the `*KernelCheckError` (`errors.As`) and
  `ErrSharedNativeUnavailable`. `StartNode` and the product image admission
  run the same gate.
- `AdmitKernel() (KernelIdentity, error)`: the same checks except `trace-target`
  (the functions only the exec product attaches to), for the other
  BPF LSM sections; a refusal is a bare `*KernelCheckError` (it does not
  wrap `ErrSharedNativeUnavailable`). Every kernel is admitted the same way.
- `CheckKernelRuntime() error`: re-reads ftrace and the livepatch taint.
  Call it at every status computation; it is never cached.

Every failure is a `*KernelCheckError` whose `Check` names the failed check
(`arch`, `btf`, `release`, `min-release`, `build-id`, `bpf-lsm`,
`trace-target`, `ftrace`, `livepatch`) and whose message gives the reason. A read failure is a failed check, never
a pass. If `AdmitKernel` fails, the section must not load. If
`CheckKernelRuntime` fails, the section is NotReady and counts as
unprotected: ftrace off stops BPF trampolines, so it is detected, not
guarded.

### Load ordering on arm64 (`SE_SMP_MB`)

The rule: a lockless read bracket over kernel or shared map memory (read a
sequence or generation, read the fields, re-read it) needs its loads in
program order, and so does a writer that publishes fields under a scope or
serial word. x86 (TSO) keeps loads in order and stores in order, so a
compiler barrier is enough there. arm64 may satisfy a later load before an
earlier one, and BPF has no load-acquire before ~6.15 (these objects load on
6.12), so `SE_SMP_MB()` (`full/se_order.h`) is a fetching atomic on a per-CPU
word: BPF_FETCH atomics are fully ordered (the arm64 JIT emits `ldsetal`,
checked on Graviton 6.12 and 6.18), and the per-CPU word shares no cache
line. On x86 it is a compiler barrier. It is 0 when ordered and -1 when the
per-CPU word cannot be looked up; every site then treats its fact as
UNKNOWN or fails its operation, never as a pass. A new lockless bracket must
use it at both ends; a missing fence is an arm64-only bug that x86 testing
cannot find.

Every site:

| Site | Bracket | On a failed fence |
|---|---|---|
| `exec_map_cover` (`full/shared_exec_map.h`) | snapshot record fields read before the serial/phase re-check | cover inconsistent: retried or UNKNOWN |
| `full_stdin_pipe`, twice (`full/stdio.h`, `FULL_STDIN_FENCE`) | `files->count` read, then the fd table, then the re-check | stdin fact UNKNOWN |
| `real_owner_reach_step`, twice (`opaque_real_owner_child_candidate.bpf.c`) | `d_parent` read between the opening and closing `d_seq` reads | path fact UNKNOWN |
| `real_owner_mount_event`, twice | the walk's reads between the two mount namespace `event` reads | path fact UNKNOWN |
| `real_owner_fs_seq`, twice | `fs->seq` opening and closing reads | odd count: every path fact UNKNOWN |
| `real_owner_prepare_image`, four times | the image snapshot copy between its serial checks (two), and the root-anchor copy between its scope checks (two, pairing with the publisher) | `image->known` or `anchor->known` 0 (UNKNOWN) |
| `opaque_real_adopt_finish`, twice (`opaque_real_owner_product_publisher.h`) | writer: `scope = 0`, the anchor fields, then the new scope | adoption fails (`OPAQUE_REAL_CMD_INVARIANT`), anchor stays UNKNOWN |

The exec restart fence (`../restartfence`) has the same rule for its
`fence_state` / `fence_owner` pair (`arm_owner` and the exec check); it
re-reads the state with a fully ordered atomic on the disagreeing path
only, see its README.

### What the probes cannot prove

CO-RE relocates field offsets and the verifier accepts or refuses the
object, but neither can verify:

- hook semantics and ordering across the exec paths;
- exec-path behaviour changed by distribution backports under the same
  version string.

The costs are asymmetric: if a kernel changed hook semantics or ordering,
Strict either fails closed node-wide (an exec outage) or silently misses an
exec path while reporting Ready. The startup canary and the live witness
reduce that risk (an unattached or silent hook refuses the start or latches
NotReady) but do not remove it: they prove the hooks run, not that the
verdicts are right. The product-load run (`test/product-load`) checks the
verdicts (Strict 126, Audit 0) on a given kernel.

### Support window

The rule, not a calendar date: every kernel that passes the product gate is
admitted. A livepatch, a missing bpf LSM, ftrace off or an unreadable
identity is refused on every build. A failed `FMODE_BACKING` probe does not
refuse the node: image-origin facts are then unavailable (the node reports
image facts Degraded and `fromImage` policies are refused), while exec
allow and deny by path keep working.

### Operational facts and unproven items

- An agent crash or restart leaves enforcement **off until the agent is
  restarted**: the in-kernel state dies with the agent's BPF objects. The gap
  is reported as Ready False. Enforcement is off between agent processes during
  a restart. A graceful stop reports `AgentStopping`.
- Out-of-tree or unsigned module taints are allowed: only the livepatch bit
  is gated.
- **Unproven:** SELinux enforcing; lockdown modes other than none; other BPF
  users beyond the synthetic coexistence tests; arm64 beyond the kernels its
  product-load ran on (AWS Graviton, AL2023 6.12 and 6.18, GREEN); an EKS
  Graviton node group (pending).
- Argv predicates are refused (D1). The AT_EXECVE_CHECK and RETIRING residuals
  (D3/D4) and the migration-out residual (`MigrationOutUnenforced`) apply.

### Geometry limits

The geometry is fixed when the object is built; changing it needs a new
product object, new pins and a new qualification.

- **At most 64 possible CPUs per host** (hard limit). `SharedProfile.Validate`
  refuses `PossibleCPUs` above 64, and the shared node refuses a host whose
  possible CPU count (`ebpf.PossibleCPU`) is above 64 or above the profile's
  `PossibleCPUs` when the image is instantiated
  (`checkSharedPossibleCPUs`). The refusal is reported as
  `ErrSharedNativeUnavailable` ("actual possible CPUs N exceed shared
  profile (limit L, hard limit 64)"): the node is not started (fail closed),
  so there is **no shared enforcement** on such hosts (for example 96- or
  192-vCPU instances). The product profiles set `PossibleCPUs` to 64.

- **2 bindings per node** in every product object (`SE_PROFILE_BINDINGS=2`):
  at most two enforced containers per node. A third `Bind` is refused with
  `ErrSharedBindingCapacity`. A removed binding still counts until its route
  is recycled (its TASK credits returned), so a slot can be busy for a short
  time after `Remove`. On a live node, a binding removed before its first
  publication frees its route slot without withdrawing the cgroup, except after
  an unknown or unreadable first-publish outcome (slot stays latched or
  faulted), a pre-commit `AdoptionRefusedIdentity` refusal (withdrawn with no
  poller, slot held until teardown), or a failed pin close (its `n.scopes`
  entry stays retained and counts toward binding capacity until teardown; a
  concurrent `Bind` can also briefly see `ErrSharedBindingCapacity` while pins
  close); non-live nodes keep their physical scopes until teardown.
- **TASK and WORK per binding**: `g19pkg64` 64 / 8, `g19pkg128` 128 / 32,
  `g19pkg256` 256 / 32, `g19pkg512` 512 / 16. node-agent uses
  `g19pkg128`. WORK bounds concurrent evaluations: 32 WORK give a burst of
  15 concurrent births without a fail-closed refusal
  (`ConcurrentBirthCapacity`).
- **A TASK is one task, so threads count.** Adoption adopts every thread
  in `cgroup.threads`; a container with more threads than the TASK quota at
  its first `Publish` is refused at adoption (`AdoptionIdentity`). After
  adoption, a fork or thread creation past the quota fails closed: under
  Strict the clone fails with `EPERM`, under Audit the new task runs
  unevaluated. So a Strict container at its TASK quota cannot start another
  thread or process.

How the host sees it:

- binding capacity: `Bind` returns `ErrSharedBindingCapacity`; report it as
  the container's NotReady reason.
- TASK capacity: there is **no per-binding reason**. Each refused (Strict) or
  unevaluated (Audit) birth is counted in the node's fail-closed rate witness
  (`quota-limit`), which `FailClosedHealth` turns into Degraded on any count
  in 60 s and NotReady above 0.1 % over 5 min, node-wide. A per-binding
  TASK-capacity reason would need a per-account witness; it is not
  implemented.

### Host contract: binding, mode and withdrawal

Every host must follow these rules; the node enforces them by refusal.

- **Bind and publish before the workload starts.** Adoption refuses any fork
  or exec of the cgroup while it runs, and each attempt fails the adoption
  (`AdoptionCloneRefused`). Bind and publish while the container's init has
  not yet forked or exec'd its workload (for example from the runtime's
  create hook), not after the container started.
- **A refused adoption.** Strict (`ErrSharedAdoptionRefused`, `Audit`
  false): the host must fail the container start or report the binding
  unprotected (NotReady). Audit: the start must not fail, but the route is
  withdrawn, so that container has no audit coverage for its lifetime; there
  is no retry.
- **Withdrawal is terminal per cgroup.** `Remove` withdraws the route too.
  A withdrawn cgroup is never bound or published again on this node: `Bind`
  and `Publish` return `ErrSharedBindingWithdrawn`. Report it as a terminal
  reason; coverage needs a new container (a new cgroup).
- **The mode is fixed per binding, unless a live switch is asked for and
  advertised.** A revision that changes Audit to Strict or back is refused
  with `ErrSharedClassChange`, unless it sets
  `SharedBindingPolicy.AllowClassChange` on a node whose image advertises
  the switch (`NodeEnforcer.SupportsClassChange`; "Live mode switch: Go
  API" below). The pinned product images advertise it
  (`SupportsClassChange` true). An older product image without the
  annotation keeps the refusal: changing the mode there needs a new
  container.
- **Strict needs the host pid and time namespaces.** Unless the agent runs
  in the initial pid and time namespaces, Strict publication is refused and
  product `Ready` reports NotReady ("strict publication refused").

### Root barrier

The shared candidate's D1 objects (the product objects included) carry the
root barrier of `gadgets/common/root_barrier.h`
(kubescape/inspektor-gadget#26). It stops a covered task from changing its
root or its mount tree: `chroot`, `pivot_root`, a new user namespace, a clone
or `unshare` with `CLONE_NEWNS`, `setns` into a mount or user namespace (or
with type 0), `mount`, `move_mount`, `umount` and the new mount API.

Newer kernels have more ways to create a mount namespace. The barrier judges
each one, and under Audit each one leaves sticky history:

- `unshare(UNSHARE_EMPTY_MNTNS)` (Linux 7.1) counts as `CLONE_NEWNS`. The same
  value is `CLONE_PARENT_SETTID` in clone and clone3, which stays allowed.
- `clone3(CLONE_EMPTY_MNTNS)` (Linux 7.1): the kernel adds `CLONE_NEWNS`
  before `task_alloc`.
- `open_tree(OPEN_TREE_NAMESPACE)` (Linux 7.0): the `CAP_SYS_ADMIN` check of
  `open_tree`.
- `fsmount(FSMOUNT_NAMESPACE)` (Linux 7.1): the `CAP_SYS_ADMIN` check of
  `fsmount`.

An older kernel refuses the first three with `EINVAL` before any hook runs, so
there is no denial, event or history. `fsmount` checks `CAP_SYS_ADMIN` before
its flags there, so the barrier judges it as any `fsmount`. `TestEmptyMntns` in
`gadgets/common/rootbarrier/kerneltest` pins all four.

The hooks that decide by syscall number (`capable`, for `unshare`, `setns`
and the new mount API) read it as the kernel does, with
`root_barrier_syscall_nr` returning the low 32 bits (`(int)orig_ax` on
x86_64, `syscallno` on arm64). x86_64 dispatches on the low 32 bits of the
number, so a call made with a bit in 32..63 set runs the same syscall; the
barrier judges it the same, denying it for a covered task and counting it as
an Audit fault. The x32 bit (30) and the compat handling are unchanged: an
ia32 or x32 `CAP_SYS_ADMIN` syscall is judged `ROOT_BARRIER_COMPAT`.
`TestSyscallNumberHighBits` in `gadgets/common/rootbarrier/kerneltest` pins
this for `setns`, `unshare` and `fsopen`, under Strict and under Audit, with
and without the high bit.

- **Who is covered.** The barrier reads the exec verdict's own route state:
  a task is covered when its cgroup has an ACTIVE **Strict** route (an
  adopting or latched one included). An Audit route, no route, or a route
  that is withdrawn or being prepared covers nothing: Audit never blocks. A
  route invariant fault (a locator outside the route slots, a route with no
  valid class) is a Strict barrier fault: denied and counted. The route is
  per exact cgroup, like the exec verdict
  ([Scope, runtime helpers and operator consent](#scope-runtime-helpers-and-operator-consent)).
- **Programs.** Seven `rb_*` programs are in the pinned attach set
  (`sharedCandidateAttachSet`, 16 trampoline links in all, with the
  `proc_ns_file` fexit of the K3 setns target). The barrier's
  `task_alloc` body runs inline in `opaque_real_owner_child_source_candidate`,
  right after the previous verdict check and before the birth claim: a
  denied clone takes no birth claim, TASK or WORK (only the D1 witness mark,
  created before the check, which the kernel frees with the task).
- **Start check.** After the kernel gate admitted the kernel and every attach
  receipt is present, a product node runs `rootbarrier.Verify`: BPF LSM
  active, ftrace enabled, each hook signature, a live LSM link for each
  barrier program (the inline `task_alloc` body matched by its program ID),
  then a self-test that sees real operations denied. A failure is NotReady
  (`ErrSharedNodeNotReady`): the node does not start. The attach canary does
  not wait for the seven `rb_*` programs (their hooks do not fire during a
  fork, exec and exit); the self-test proves each of them ran. Nor does it
  wait for the `proc_ns_file` fexit (so a `CanaryCommand` such
  as `/bin/true` still starts the node): after the self-test the start
  check makes one setns into the agent's own mount namespace on a thread
  that exits after it, which the kernel refuses inside `mntns_install`
  (the thread shares its fs), and requires that the program noted that
  namespace in the thread's own entry of `real_owner_ns_stashes`
  (`proveSharedSetnsStash`): this kernel's setns reaches
  `proc_ns_file` (a kernel built with LTO could inline it). Before Linux
  6.9 a pidfd cannot name a thread, so the check there is only that the
  program's run count grew, which another task's call can also cause. The product
  kernel gate refuses a kernel whose BTF has no
  `bool proc_ns_file(const struct file *)` (`KernelCheckTraceTarget`): the
  product object cannot load there, and the gate says why before any load.
  It is a function of `fs/nsfs.c`, present on AL2023 6.1, 6.12 and 6.18
  for x86_64 and aarch64. After start,
  each `rb_*` link is an attach receipt, checked on every `Ready`, and the
  ftrace and livepatch re-read at every `Ready` covers the barrier too.
  The start check adds preconditions to a product node: the agent needs
  `CAP_SYS_ADMIN` and `CAP_SYS_CHROOT` (the self-test runs real `chroot`,
  `mount` and namespace operations on one of its own threads), user
  namespaces enabled (`CONFIG_USER_NS`, `user.max_user_namespaces` > 0: the
  self-test creates one and needs it denied by the barrier), BPF LSM,
  `kernel.ftrace_enabled=1` (`CONFIG_FUNCTION_TRACER`) and the
  `userns_create` hook (Linux 6.1 and later; the kernel gate does not probe
  it, but without it `rb_userns` cannot attach and the node does not start).
  A qualification node
  attaches the barrier but does not run the start check: it never reports
  Ready.
- **Faults.** The barrier's fault counter (`root_barrier_faults`) is a
  fail-closed class of its own, like ADMISSION: never part of Total, its rate
  per exec plus birth attempt (see
  [Shared-node live health](#shared-node-live-health-fail-closed-rate-witness-and-accepted-g019-residuals)).
  Denials are counted in `root_barrier_counters` only: they are not exec
  verdict events.
- **Container start.** The barrier must not judge the runtime's own root
  setup (`pivot_root`, its mounts, masked and read-only paths), which runs
  in the container cgroup. That holds when the host publishes the route
  after that setup: for example from Inspektor Gadget's container hook
  (`containercollection.WithContainerFanotifyEbpf`), which fires when `runc
  create` has written its pid file, while the container init waits to exec
  the workload. Measured with runc 1.4.3 and containerd 2.3.7: the last root
  or mount call of the init came about 1.2 ms before that hook. A host that
  publishes earlier, from an OCI `createRuntime` or `createContainer` hook
  (they run before `pivot_root`), would see the container setup denied and
  every Strict container fail to start.
- **Runtime exec helpers (limit).** runc 1.2 and later start the `runc exec`
  helper (`kubectl exec`, `crictl exec`) inside the container cgroup with
  `CLONE_INTO_CGROUP`, before it joins the container's namespaces. In a
  Strict cgroup the barrier then denies its `setns` into the mount namespace
  and the exec fails, when the exec policy allows the helper's own exec in
  that cgroup. When the exec policy denies the helper's exec (a default
  deny), runc retries without `CLONE_INTO_CGROUP`, joins the namespaces
  outside the cgroup, and the session that it starts in the cgroup is
  covered. Measured with runc 1.4.3 and the barrier header covering one
  cgroup.
- **Not a replacement for the workload seccomp contract.** The barrier
  covers only tasks of a Strict binding in its exact cgroup: never an Audit
  binding, nor a task outside that cgroup. A host that requires the workload
  seccomp contract keeps it.

### Executable-mapping gate

The exec verdict runs at `bprm_check_security`, so it sees only the program
that starts. Code can also run through a mapping, with no exec: the dynamic
loader started by hand (`ld.so /tmp/x`), `LD_PRELOAD`, `dlopen`. The product
objects carry a gate for this (`full/shared_exec_map.h`): `em_mmap_file`
(`lsm/mmap_file`, a new mapping with `PROT_EXEC`) and `em_file_mprotect`
(`lsm/file_mprotect`, an `mprotect` that adds `PROT_EXEC`).

- **Switch.** `SharedBindingPolicy.ExecMap` (`Judge`, `DenyAnonymous`), off
  by default. The publisher writes it into the binding's snapshot metadata
  (`se_snapshot_metadata.exec_map_flags`), so the gate, the image handle and
  the policy change in one publish. The publisher refuses `Judge` with
  `ErrSharedImageIndexUnavailable` when the binding has no sealed image set;
  the caller decides whether to publish the policy without the gate. BPF
  refuses the metadata when `JUDGE` has no handle or an option has no
  `JUDGE`.
- **Rule.** The gate judges the mapped file by its image provenance
  (`se_image_classify`) and reads no path. From the image: allowed. Not from
  the image, or UNKNOWN (a read fault, a snapshot record that moved twice
  during the lookup): Strict denies (`EACCES`), Audit allows and reports. A
  policy publish that moves the record during a lookup is retried once
  against the new ACTIVE record, so a publish does not break a mapping that
  both records allow. The flags are trusted only from a record read whole:
  a record that moved before it was read is never taken as "gate off". When
  it moves again during the retry, whether the gate is on is not known, so
  Strict denies that one mapping (UNKNOWN), also for a binding without the
  gate. For `file_mprotect` on overlayfs, `vma->vm_file` is the
  backing file; the gate checks that the outer path it was opened for is on
  the container's own overlay, then runs the classifier's layer checks.
- **Anonymous memory** is allowed and counted, and judged as "not from the
  image" only under `DenyAnonymous`: a `MAP_ANONYMOUS` mapping (a JIT), a file
  on a kernel-internal shmem or hugetlbfs mount (memfd, `MAP_SHARED |
  MAP_ANONYMOUS`, SysV shm including `shmat` with `SHM_EXEC`, a hugetlb
  memfd: classifier premise P12), and `/dev/zero`. A JIT that maps its code
  twice (one RW view, one RX view of a memfd or of shared memory) runs. A
  written private file mapping made executable is the same class: its
  written pages hold the workload's own bytes. A file on a tmpfs that
  userspace mounted (`/dev/shm`, POSIX `shm_open`) is a file: not from the
  image. `DenyAnonymous` is not W^X: a writable and executable private
  mapping of an image file, an `mprotect` that adds `PROT_WRITE` to an
  executable mapping, `brk` under `READ_IMPLIES_EXEC` and writes through
  `/proc/self/mem` are not judged. With `DenyAnonymous`, an image library
  with text relocations is denied (its written mapping is the anonymous
  class).
- **Program-file exemption.** When the policy can allow a program that is
  not from the image (an allow default, or an allow rule without a target
  `FromImage: true`), the publisher sets `EXE_EXEMPT`: a mapping of the
  program file that the exec verdict allowed for this process is allowed,
  in both hooks (so text relocations of that program work). The file is the
  engine's own record, written at `bprm_committed_creds` on the thread group
  leader (`exec_map_exe`), never `mm->exe_file`, which userspace can change
  (`PR_SET_MM_EXE_FILE`, `PR_SET_MM_MAP`). A child made by fork without exec
  has no record of its own and gets no exemption. The record is the file's
  `{dev, ino}`: a program that a path rule allows on a writable mount can be
  rewritten after it started and then mapped under the exemption. Allow a
  non-image program by path only on a read-only mount.
- **Coverage.** The same as the root barrier: the ACTIVE route of the task's
  exact cgroup, Strict enforces, Audit reports. The gate takes no claim: it
  reads the route's ACTIVE snapshot record under the route lock, classifies,
  and checks under the lock that the same record is still ACTIVE. That is
  enough because `active_serial` is never reused in one slot incarnation,
  and an ACTIVE record holds its image reference.
- **Verdicts.** One event per denied (Strict) or would-deny (Audit) mapping
  on its own ring, `exec_map_events`, the `execmap` datasource
  (`SharedExecMapDataSource`): the hook, the file's dev and inode, the
  reason, the class, the route generation, and a path at `mmap` (information
  only, never an input of the verdict). A `dlopen` loop in Audit therefore
  never pushes out exec verdicts; a full ring counts `exec_map_event_counters`
  LOST, and the verdict never depends on delivery. Counters per binding slot
  and per CPU: `exec_map_counters`.
- **Fail closed.** A route invariant fault in a covered cgroup denies every
  executable mapping there, in Audit too, with or without the gate: the
  class is not known, as for the root barrier. So one route fault breaks
  every dynamic exec, `dlopen` and JIT in that cgroup. `exec_map_faults`
  counts these faults and Strict UNKNOWN results, by the class `em_refuse`
  decides: an Audit UNKNOWN that the K3 re-check denies because its route
  turned Strict is a Strict UNKNOWN (an Audit UNKNOWN that stays Audit
  denies nothing: it is counted and reported, never a fault). It is a fail-closed
  class of its own (`FailClosedExecMap`, `SharedFailClosedHealth.ExecMap`), like the
  barrier: outside Total, Degraded on a fault in the last 60 s, NotReady
  above 0.1 % over 5 min.
- **Self-test.** At start, after the root barrier's check and before the
  attach canary, `verifySharedExecMap` names one agent thread in
  `exec_map_probe` (a random thread name). For that thread only, the gate
  judges an uncovered mapping as Strict with no image index. Both programs
  must refuse a file mapping (the agent's own binary) and mark the probe
  entry; anonymous memory and a memfd mapped `PROT_EXEC` must stay allowed.
  A failure is NotReady. The entry only adds denials, to one agent thread.
  The attach canary still does not wait for `em_file_mprotect` (a fork,
  exec and exit need not call it); the self-test proves it.
- **What it gives.** It stops the loader, `LD_PRELOAD` and `dlopen` from
  mapping a file that is not from the image, in a Strict binding. Code that
  the workload copies or writes into memory itself is the anonymous class.
  It does not stop image code from running other image code: the loader
  started by hand on an image program (`ld.so /usr/bin/id`) maps only image
  files. An exec deny rule for the loader's path closes that case, with no
  kernel change: node-agent adds it itself (`node-agent-loader-deny` on
  `/**/ld-*.so*`) to every exec section that denies by path or by default.
  An image interpreter that maps an image program's segments itself stays
  open.
- **Known limits.** Libraries that a device hook bind-mounts from the host
  (the NVIDIA container toolkit's `libcuda.so`, `libnvidia-ml.so`) and native
  code installed at run time (`pip install` of a native wheel, a native addon
  in a writable `node_modules`, a Java library that unpacks a `.so` to
  `/tmp`) are not from the image: Strict denies them, Audit reports them.
  So is a POSIX shared memory file (`shm_open`, a file on the `/dev/shm`
  tmpfs): its path is visible and writable by other processes, so it stays a
  file, not anonymous memory. JITs that map code twice use a memfd, which is
  anonymous memory.

### Future work (not implemented)

1. **Startup self-test:** load, probe execs, check hook firing and ordering,
   then enable.
   - Pro: broad coverage.
   - Cons: proves only the exercised paths (races, binfmt_misc, ptrace and rare
     paths stay unproven); needs a test cgroup on production nodes; adds startup
     latency; a false pass is a silent bypass; a test binding would hold one
     of the node's two route slots.
2. **Audit-first, promoted to Strict after a clean period.**
   - Pro: no outage risk; reuses the fail-closed witness thresholds.
   - Cons: missed hooks look clean; the clean period is arbitrary; no protection
     meanwhile; promotion needs an operator.
3. **Targeted BTF matching** of the functions and types the object depends on,
   instead of the whole-vmlinux hash.
   - Pro: survives unrelated backports.
   - Cons: types do not prove semantics or call order; the dependency set must
     be complete and maintained; a gap is a silent bypass.
4. **Kernel-family suite runs** (kubescape/inspektor-gadget#27): run the
   product-load suite per kernel family.
   - Pro: proves verdicts on the kernels that ran.
   - Cons: needs a pipeline that tracks vendor updates.

## Fail-closed accounting, capacity, adoption and publication

The opaque verdict candidate fails closed when a bounded TASK or WORK quota
(`SE_PROFILE_TASK_QUOTA`, `SE_PROFILE_SCRATCH_QUOTA`), the deferred storage, or
the source/target handoff is exhausted: Strict refuses the birth or exec and
Audit leaves the child unevaluated. Building with
`ENFORCE_EXEC_POOL_OPAQUE_FAIL_CLOSED_RATE_CANDIDATE` adds the
`opaque_real_fail_closed_rates` counters (quota LIMIT, source refusal, missing
target, evaluation WORK refusal, storage quarantine, other constructor
failure, and since G019 M0: first-exec qualification fault, pending-receipt
quarantine, birth-target parent open failure, and a reserved gap-refusal
class), and `FailClosedRate` maps two snapshots to a degraded verdict for a
threshold. Its eleventh counter reports WORK start retry-bound exhaustions
(`SE_PROFILE_WORK_RETRIES`, default min(16, WORK quota)),
a subset of those refusals. A live product node polls these counters
(`shared_fail_closed_health.go`, see the fail-closed runtime section below);
a qualification node's `Ready` stays unavailable; on a product node a
fail-closed NotReady or Unknown fails `Ready` (`ErrSharedNodeNotReady`) and a
Degraded window is reported by `NodeEnforcer.Degraded`.

The G019 M0 classes count the outcomes G025 excluded:

- qualification fault: an owned exec refused because `real_owner_birth_qualify`
  faulted at `bprm_check_security` (the same fault at `task_alloc` is a source
  refusal);
- pending-receipt quarantine: an owned exec refused while a prior terminal
  receipt is pending (`real_owner_reader_begin_core` result `& 8`,
  `real_owner_reader_quarantine_pending`);
- `real_owner_child_open_parent` failure in `real_owner_child_finish`;
- gap refusal: interpreter continuation refusals only (see Class [9]
  below). Since G019 gap 4 (review H1) a #! script or binfmt_misc interpreter pass of an
  owned exec is continued (`ENFORCE_EXEC_POOL_OPAQUE_INTERP_CONTINUATION_CANDIDATE`,
  every product object): it is evaluated for its own file under the exec's
  frozen original class, and its role proposal accumulates into the same
  exec transaction that the terminal commits once. A refused continuation
  (receipt or failure frames, reader classification or recovery, the
  suspended terminal WORK, exec_binprm depth beyond 5, the WORK rebind, or
  a missing continuation/prepare graph entry) counts here, with its reason
  in `opaque_real_interp_stats`; Strict denies, Audit allows and
  quarantines. A later pass that carries a terminal fault (first-exec
  qualification or terminal drain) is refused before any continuation
  with the same verdict and cleanup, counted once as QUALIFY `[6]` or
  PENDING `[7]` like a first pass, never also here. Before gap 4 that exec was refused as a pending receipt
  (`[7]`); a real pending receipt still is. Residual by construction: an
  `AT_EXECVE_CHECK` (6.14 and later) runs no `bprm_check` and is never evaluated (user
  decision D4, a documented residual: the flag only asks whether the file
  could be executed, nothing runs; `execveat(AT_EXECVE_CHECK)` returns what
  the kernel says, 0 for an executable file even when a Strict policy
  denies it, with no event and no counter; the real exec of the same file
  is evaluated and denied as usual: EPERM and one decision event. A kernel
  without the flag (`linux_binprm` has no `is_check`) rejects it with
  `EINVAL`. Live:
  `TestSharedNodeExecveCheckAttached`); a
  binfmt_misc `F` (fix-binary) interpreter, opened at registration and
  possibly outside the container's mount namespace, is evaluated like any
  file, and a path that does not resolve for the policy denies under Strict.
  Every pass is evaluated with its own target facts: path, filesystem
  class, stdin and image origin are collected per pass
  (`full/shared_pass_facts.h`; image origin `full/shared_image_classify.h`), so "allowed script, denied interpreter" is
  expressible. Which predicates the product admits is listed in
  [Product predicate admission](#product-predicate-admission-g020).

The live verdict test checks each class against an exact test-only witness
(`opaque_real_exec_exclusions` for the G019 M0 classes). Remaining exclusion:
an exec of a task that carries no TASK (born before the binding, or a birth
already counted as refused or unconstructed) fails the exec reader's parent
open and is not counted a second time. A zero rate is therefore evidence for
managed, TASK-carrying births and execs only.

First-exec qualification (`real_owner_birth_qualify`, the birth receipts and
their issue, stamp, observe and retire path) is built with
`ENFORCE_EXEC_POOL_OPAQUE_REAL_POLICY_VERDICT_CANDIDATE`;
`ENFORCE_EXEC_POOL_OPAQUE_SUCCESSFUL_BIRTH_DIAGNOSTIC` only adds test-only
witness counters and the `task_kill` signal-0 diagnostic.

The final-free physical-reuse fix (`se_of_withdraw_directory` in
`lsm/task_free`) is part of every build of the candidate's final-free program,
not of the rate witness: the object refuses to compile without it.

User-approved G025 capacity thresholds:

- **128/16 is the qualified default profile for the opaque candidate build**
  (TASK/WORK quota per binding, two bindings; WORK start retries
  min(16, WORK quota)). 64/8 and 256/32 are qualified alternatives; 256/32 has
  no stack headroom. The candidate source has no default: the build passes
  every value as `-D` flags, all with `-DSE_PROFILE_BINDINGS=2`:
  - 64/8: `-DSE_PROFILE_TASKS=128 -DSE_PROFILE_TASK_QUOTA=64
    -DSE_PROFILE_SCRATCH=16 -DSE_PROFILE_SCRATCH_QUOTA=8
    -DSE_PROFILE_WORK_RETRIES=8`
  - 128/16 (default): `-DSE_PROFILE_TASKS=256 -DSE_PROFILE_TASK_QUOTA=128
    -DSE_PROFILE_SCRATCH=32 -DSE_PROFILE_SCRATCH_QUOTA=16`
    (`SE_PROFILE_WORK_RETRIES` defaults to 16)
  - 256/32: `-DSE_PROFILE_TASKS=512 -DSE_PROFILE_TASK_QUOTA=256
    -DSE_PROFILE_SCRATCH=64 -DSE_PROFILE_SCRATCH_QUOTA=32
    -DSE_PROFILE_WORK_RETRIES=16`

  The in-repo product shared build profile is separate: the product object
  (`g19pkg128`, `candidate/gadget.yaml`) is **128/32** (G019 burst gate,
  user decision: 8 burst streams zero-gated). `(W − 1) / 2 ≥ 8` needs
  `W ≥ 17` and the verdict source requires a power-of-two WORK quota, so 32
  (capacity 15) is the smallest; it costs 32 more WORK slots per node
  (`se_opaque_work_payload` 19,456 B each: about +614 KiB of map values),
  no stack and at most +15 static instructions per root.
- **Steady-state gate** (test reaper at 2 ms): 0 Strict fail-closed refusals
  and 0 Audit unevaluated children at a sustained 400 births/s per node,
  3 streams, at least 10,000 paced births per kernel and class, at
  128/16. 800/s and 1600/s are exploratory ceiling points only.
- **Burst gate** (G019/G020, product reaper; user decision "gate at
  capacity"). The burst capacity of a binding is
  `ConcurrentBirthCapacity(W, syncReturn)` concurrent births for a
  per-binding WORK quota `W` (`fail_closed_rate.go`); the test computes it
  from the object's WORK quota and the presence of `opaque_real_work_sync`.
  An in-flight child holds at most its birth WORK and its exec evaluation
  WORK at once and the binding's managed parent retains one WORK, so the
  static bound is `(W − 1) / 2`.
  - **With the synchronous WORK return** (option C, below): `(W − 1) / 2`,
    3 at 64/8, 7 at 128/16, **15 at the product's 128/32**, 15 at 256/32
    (8 streams are zero-gated on the product; user decision: gate the
    conservative static bound). A WORK credit is held only from its charge
    until its settling program returns, never waiting for the userspace
    reaper. A child then holds at most one WORK at a time, so the bound per
    forking parent thread is about `W − retained − 1`; it is measured as
    information only (`work_peak`), never gated.
  - **Without it** (`(W − 3) / 2`, option A): 2 at 64/8, 6 at 128/16, 14 at
    256/32. The WORK credits of an exited child come back asynchronously
    through the product reaper and nothing throttles forks meanwhile; the
    capacity reserves one late child. Refusals at 6 streams still happened
    under reaper stalls (G019 chain7: 1 of 48; chain15 fs6x20: 4 of 160 on
    the test kernels at 1-3 ms reap latency), so it is advisory and test only
    (lead decision (b)): the product object requires the synchronous return
    (`#error` + NEG `pkg-without-sync-return`, and product admission refuses
    an image without `opaque_real_work_sync`), and non-sync bursts are
    measured, never zero-gated (the burst gate counts every refusal). Sizing rule (option B):
    `W ≥ 1 + 2 · (concurrent births + λ · D)`, with `λ` the binding's
    birth rate and `D` the reap-latency tail (`λ · D`: births whose credits
    are still in the reaper).
  - At or below capacity: 0 refusals for 1,000 back-to-back births (witness
    `fail_closed=0`, evaluated == births, no reaper `Faulted`), Strict and
    Audit, on the test kernels. With the synchronous return at 3, 6 and 7
    streams, plus: every settled WORK `returned` or `claim-lost`, no
    synchronous slow path (pending, fault, stuck), settled birth WORKs ==
    constructed births and settled evaluation WORKs == completed execs, and
    a WORK peak ≤ retained + 1 + streams + threads. Evidence: 10 runs per
    kernel per class at capacity (40 runs, `ONLY=s7x10 run-g19dec2.sh`;
    `ONLY=s6x10` for objects without the synchronous return).
  - Above capacity (8 streams; 32 streams designed to overflow, with
    `IG_OPAQUE_REAL_VERDICT_EXPECT_REFUSALS=1`, which requires at least one
    refusal): a measured over-capacity run, not a zero gate. It passes only
    if every unevaluated birth (user-space births minus the evaluator's own
    count) is exactly one counted witness class, Strict user-space refusals
    equal the witness total, every class equals its test-only witness (a
    self-consistency check: those witnesses sit at the same BPF sites),
    `Degraded` is set whenever a refusal was counted, no reaper fault, and
    the accounts drain back to the baseline afterwards.
  - Attribution: every burst line prints the round period, the slowest reap
    (`reap_max`), the exact WORK high-water of the binding (`work_peak`, on
    objects built with the test-only
    `ENFORCE_EXEC_POOL_OPAQUE_WORK_HIGH_WATER_DIAGNOSTIC`; never in a
    product object) and the synchronous return's outcomes (`sync=`) next to
    the reaper's `claim-held` count.
- **Synchronous WORK return at settle** (G019 option C,
  `ENFORCE_EXEC_POOL_OPAQUE_WORK_SYNC_RETURN_CANDIDATE`, requires the reap
  events and credit at exit; in the product object). The program that moves
  a WORK to DONE returns it at its own top level
  (`real_owner_work_sync_return`): the `task_alloc` target for the birth WORK
  (owned by the parent, DONE at construction), the `sched_process_exec` and
  `bprm_execve` fexit terminals for the evaluation WORK, and the exit program
  and the `task_free` fallback for a WORK still suspended at death. Returning
  only at exit would hold the birth and evaluation WORKs for the child's
  whole life.
  - The settling call returns its result in the low and the WORK slot + 1 in
    the high 32 bits of R0 (no stack in the 512-byte chains); the
    synchronous return reads the cookie from the charge and visits only a
    meta still DONE/ABORTED under that cookie. It runs the reaper's own
    seven stages unchanged (`bpf_loop`, or `SE_OWK_SYNC_STRAIGHT_LINE` if the
    load spike `run-g19sync-spike.sh` refuses spin locks in its callback):
    every stage before the account return is required, because the account
    bit is the WORK slot and a charge meeting a non-FREE meta faults the
    account.
  - Zero once: with the flag the charge-time payload zero is skipped; the
    return-time zero (stage 3, which every path to `META_FREE` passes) is
    the only one, and the header-is-zero check at charge verifies it.
  - Visit claim (`se_owk_visit_claims`): the synchronous return claims a WORK
    for its whole sequence, tried once; the reap command claims per step and
    answers `SE_OWK_CLAIM_HELD` (6) while it is held, which the reaper treats
    as final for that cookie (as STALE and ALREADY_RETURNED). Every
    synchronous exit other than returned or claim-lost emits a recovery
    `WORK_DONE`, and the reaper resumes a WORK from `CLEANING`,
    `REFUND_PENDING` or `META_FREE` with its cookie (also after a restart). A
    claim still held a second later counts `stuck` once. TASK keeps the
    single-reaper rule.
  - Witness `opaque_real_work_sync` (`work_sync.go`): settled per site, and
    returned / claim-lost / stale (benign) / pending / fault / stuck
    (Degraded: that WORK waits for the reaper).
  - Stack: the deepest chain of every root is unchanged (the `task_alloc`
    target stays 512 at 256/32); the synchronous path is root frame +
    `real_owner_work_sync_return` + its callback (`build-g19pkg.sh`
    SYNCSTACK, ≤ 512 at 64/8, 128/16 and 256/32).
  - Cost (chain11, `run-g19sync-latency.sh`: kernel `bpf_stats` sampled every
    50 ms by `build-g19sync/prog-stats` during the 7-stream, 1000-birth Strict
    burst; mean ns per run, synchronous return on vs off, the high-water
    objects `g19dec2sync128` vs `g19dec2hw128`):

    | Settle program | on | off |
    |---|---|---|
    | `child_exit_candidate` (death) | ≈ 3.8k | 3.7k–3.8k |
    | `child_final_free_candidate` (`task_free`) | 0.7k–1.0k | 0.6k–0.8k |
    | `failure_fexit_probe` (failed exec) | 0.35k–0.39k | 0.34k–0.37k |
    | `reader_success_probe` (exec success) | 47k–51k | 56k–58k |

    No measurable cost. Two caveats:
    - The `task_alloc` target is a tail call of the source; the kernel
      charges its time to the source and never samples it separately, so the
      birth settle is measured as `child_source_candidate` (sampled from the
      next run on; chain11 reported "4 of 5").
    - `reader_success_probe` is dominated by the test-only terminal-race
      rendezvous (`real_owner_terminal_auth_enter`: up to 4096
      `bpf_ktime_get_ns` spins, about 50 µs, on every exec completion), which
      the product object does not have (`build-g19pkg.sh` SPIN). The
      latency runs therefore also measure `g19dec2{sync,hw}ns128`, the same
      objects built with `SE_TERMINAL_RACE_NO_SPIN`.
- **Reuse-aware WORK reserve and reap** (every object, unconditional since
  chain15). A WORK slot can be returned by the reaper and by the synchronous
  return, and reused before a late returner or reserver runs. Reserve treats a
  FREE charge whose `last_returned` is not older than the new cookie as
  `SE_OL_CONTENDED` (retry another slot) instead of faulting the account;
  reap treats an already-FREE charge that was recharged or returned under
  another cookie as `SE_OWK_STALE`; only an exact unexpected shape still
  faults the account (fail-closed).
  - Root cause of the chain15 `burst-nosync-s6` account fault (dec2, a
    non-synchronous object; the product objects already had the reuse-aware
    branches): the reserve cookie-order race in `se_owk_begin`, established
    by elimination plus the post-fix fault-site witness run
    (`run-g19dec2.sh` `ONLY=fs6x20`: `burst-nosync-s6` ×20 on the test kernels,
    0 faults and a zero witness expected; any site that fires is a second
    bug).
  - The IDENT baselines were refreshed once for this change, with evidence
    that every changed object equals the old source built with
    `-DSE_OWK_REUSE_AWARE=1` (all non-debug sections and the canonical BTF
    graph).
  - Fault-site witness (`ENFORCE_EXEC_POOL_OPAQUE_WORK_FAULT_SITE_DIAGNOSTIC`,
    test only; `#error` with `SE_PRODUCT_NO_TEST_RUN`): each of the nine
    account-fault sites ORs its own bit (1..9) into the account's fault word,
    so the attached test's `faulted (fault word …)` names the site. It adds
    no map; `g19dec2fs128` omits the WORK high-water witness to stay within
    the 512-byte stack.
- **Exec capsule store in task local storage** (G019 M4, user decision
  (ii); every object with the source capsule). The capsule that freezes an
  exec's original class (`full/shared_exec_capsule.h`) and its entry marker
  live in `BPF_MAP_TYPE_TASK_STORAGE` on the executing task
  (`se_exec_capsules` 104 B, `se_exec_markers` 16 B, `BPF_F_NO_PREALLOC`),
  no longer in ARRAYs that a loader had to size to `pid_max` (the operator
  never did: every product lookup missed, so Strict denied every exec and
  Audit allowed every exec unevaluated, both uncounted).
  - Storage is created only for an exec that can matter: its cgroup has a
    route-index entry or its task holds a TASK key (at entry and begin), or
    at the exec's first selected admission. Lookups never create; an exec
    that never matters has no storage and costs one failed lookup.
  - A failed create where storage is needed is a capsule fault: the
    admission degrades through the current route and the reader counts it
    as ADMISSION (Strict denies, Audit allows, both counted).
  - Per-task proof: entry, begin, every admission and the terminal of one
    exec run in the executing task, so another thread of the TGID can never
    touch its capsule; a non-FREE capsule at the task's next begin is a
    missed terminal and is retired.
  - Death retire: `real_owner_capsule_free` (its own `lsm/task_free`
    program, lookup only, 32-byte stack; the product task_free chain is
    untouched) retires a capsule still OPEN or FROZEN when its task dies,
    releasing the original-route pin before the kernel frees the storage.
    Counted in `se_exec_capsule_stats` [14] (DEATH_RETIRED, 15 cells).
    Attach it before the capsule terminal and detach it after.
    `CapsuleHealth` reports a death retire as Degraded (also in `Ready` and
    `Inspect`) for 60 s after it is observed (the fail-closed witness's
    Degraded window, `FailClosedRateDegradedWindow`), then it clears. It is
    never benign in steady state: the attach order leaves no window where a
    capsule exists without its terminal, and the final reading is taken before
    detach. In D1, `tp_btf/sys_exit` can be skipped by the tracing recursion
    guard, so a death retire is an expected recovery path when `sys_exit` was
    skipped (the health poller exports `SysExitRecursionMisses` from
    `ProgramStats.RecursionMisses`). It is not sticky: the retire released the
    pin (a failed release is a sticky release fault) and the exec's admission
    was evaluated.
  - Uncovered exec (security review M2): when begin-time coverage is lost
    (the exec did not matter at begin, or the tracing helper's trylock made
    the create miss), the first selected admission freezes uncovered and
    records the original route's identity; a `#!`/binfmt_misc re-check (or
    a migrated admission) re-claims exactly that route and payload
    (`se_route_claim_ident_locked`) instead of faulting. A republish in
    between faults (counted). Test-only object `g19dec2unc128`
    (`ENFORCE_EXEC_POOL_OPAQUE_CAPSULE_UNCOVERED_DIAGNOSTIC`, NEG'd in
    product) and `run-g19dec2.sh ONLY=recheck`.
  - Ownership: a capsule is the current exec's only if that exec opened it
    (consumed its entry marker); a pending marker for the same task/bprm
    marks a matching capsule as an earlier exec's (stale, retired). In
    product objects (`SE_CAP_ENTRY_MARKS_LIVE_CAPSULE`) an exec entry marks
    itself whenever the task's capsule is not FREE, even if the exec does not
    matter yet: after a missed terminal and a missed begin, an exec at a
    reused bprm address that migrates into a selected cgroup retires the
    earlier exec's capsule as stale instead of re-claiming its route by
    identity (review OQ; `stale-ident-reused-bprm`).
  - Host contracts: `testdata/opaque_exec_capsule_contract.c` (the ARRAY
    adapter) and `testdata/opaque_exec_capsule_task_storage_contract.c`
    (storage gating, failed create, migration in, identity re-claim and its
    faults, per-task isolation, death retire, stale retire, stale capsule at
    a reused bprm).
- **Birth park and cross-generation qualification** (G019 gaps 1 and 2,
  product-publisher objects only; `full/shared_birth_receipt.h`, host
  contract `testdata/birth_park_contract.c`):
  - Gap 1: the fork source parks its route claim in per-task storage
    (`se_birth_parks`, 80 B) instead of releasing it; the constructor
    target takes exactly that claim (re-checked under the route lock)
    instead of re-admitting the cgroup. The parked early claim holds its
    record (ACTIVE, then RETIRING once a revision commits past it: gap 3)
    and blocks only the withdrawal and reuse of that record, so a revision
    can no longer leave a straddling child unconstructed (CONSTRUCT): the
    target builds from the claim's own record. A failure before construction abandons the park
    (Strict: deny), `lsm/task_free` (`real_owner_capsule_free`) releases a
    park no target took, and a release failure latches the route.
  - Gap 2: a child born under generation g whose first exec is admitted
    under a later generation of the same route (scope, slot, incarnation,
    class) qualifies (`se_birth_receipt_admits`); a receipt newer than its
    route is a QUALIFY fault. The receipt carries the birth class. Live
    mode switch K2: across generations the class may differ (a
    class-change commit keeps slot and incarnation); the same generation
    with another class is never admitted.
  - Witness `opaque_real_birth_park` [0] parked, [1] taken, [2] abandoned,
    [3] stale, [4] put failed, [5] latched, [6] take failed, [7]
    cross-generation qualified. `BirthParkHealth`, `Ready` and `Inspect`:
    a latched park is a sticky Degraded fault; a stale park or a failed
    take is Degraded for 60 s (`FailClosedRateDegradedWindow`).
- **Live mode switch: kernel contract** (K1, K2, addition B, K3;
  product-publisher objects; host contracts
  `testdata/route_holders_contract.c` (`class-change-*`),
  `testdata/birth_park_contract.c` (`class-change`) and
  `testdata/opaque_exec_capsule_task_storage_contract.c`
  (`frozen-class-change`, `fault-claim-identity`), `testdata/k3_contract.c`
  and `full/test/host/opaque_locator_candidate.c` (the TASK taint word);
  source pins `TestK3SourcePins` and `TestK3ExitTable`). Drain-then-flip: the
  class stays anchor-level and changes only when nothing holds the route.
  - Wire: `opaque_real_route_publish_request` is 528 B. The former
    `reserved` word is `flags`; bit `OPAQUE_REAL_PUBLISH_F_CLASS_CHANGE`
    asks for a class change. The appended `taint_sequence` is K3's census
    token, zero unless the flag is set; K3's commit check compares it with
    the cell's sequence (see K3 below). The entry refuses
    (1) an unknown flag bit, the flag on a first publication, and a token
    without the flag. A syscall program refuses a context shorter than the
    highest offset it reads, so a 520-byte sender fails every publish on
    these objects (fail closed); the Go encoder sends 528 bytes, which the
    520-byte objects still accept. Go and the objects ship together.
  - K1: without the flag a revision to the other class is refused (2)
    exactly as before. With the flag and the same class the request is an
    ordinary revision (no drain), so a retry after a committed flip is not
    an error. With the flag and the other class the revision skips only the
    class refusal (the UID, root role and root epoch refusals stay), and
    its commit additionally requires, under the route lock
    (`se_route_class_change_drained_locked`): the route ACTIVE and not
    adopting, no early claim and no source pin on the route, no reader of
    either record, no RETIRING record, no unresolved source. A route with
    holders is `OPAQUE_REAL_CMD_BUSY` (11): the only code the agent waits
    out (its `RevisionDrainTimeout` loop, then `ErrSharedRevisionDraining`).
    A route not ACTIVE or still adopting, a generation mismatch and every
    other refusal stay 1 and come back at once. The commit copies the new class into the
    anchor; the old record has no holder and is dropped at once. Toward
    Strict the K3 taint check runs next (`real_owner_class_change_tainted_
    locked`; its code is `OPAQUE_REAL_CMD_TAINTED`, 10, not retryable).
  - K2: see gap 2 above; it covers the fork and the first-exec
    qualification (`real_owner_birth_qualify`).
  - Addition B: an exec whose first admission froze its class without a
    pin (a fault first admission, a failed pin, an uncovered first
    admission) holds nothing the commit sees. Every such freeze records its
    route's slot and incarnation in the capsule (`owner.token`, with
    `owner.owned` 0; a fault admission reports them through
    `se_route_admit_impl(..., 1)` in a claim that stays not owned). A later
    pass of that exec whose frozen class is Audit and whose own route (same
    slot and incarnation) is now ACTIVE Strict is a Strict fault (deny),
    not an Audit one. Strict to Audit fails closed as before. The hook
    `SE_CAP_K3_FROZEN_AUDIT_UNDER_STRICT_LOCKED` is where K3 bumps the
    sticky counter.
  - K3 (`full/shared_k3.h`): Audit → Strict commits only on a route with
    no taint the census cannot see. History is judged by the policy in
    force when it ran, as a Strict → Strict revision is today: a
    class-change revision can also change the policy (P1 Audit → P2
    Strict), and K3 records only what P1 would have denied. A live process
    that P1 allowed but P2 denies keeps running, and a mapping made while
    the mapping gate was off is not judged later. State:
    - TASK taint word: `se_pool_task_wire.k3_taint` (offset 960, a union
      with `semantic_extension`), zero at birth, set once and never
      cleared for the TASK's life. Set by the exec terminal of a
      successful exec that Strict refuses: the policy would deny it or
      could not decide it (`known_deny` or `global_unknown`; a
      GLOBAL_SUPPRESS route that sets `global_unknown` over-taints, which
      only refuses more), it matched an Audit rule it could not evaluate
      (`hard_fault` bit `SE_EXEC_AUDIT_UNKNOWN`, set by
      `se_exec_propose_locked`), its transaction faulted (`hard_fault`
      bit `SE_EXEC_HARD_FAULT`), or its passes proposed conflicting roles
      (`conflicts`). Also set by an Audit admission fault of a
      tracked task and by an Audit exec pass that no policy program
      decided (`real_owner_k3_exec_fault`). A child inherits it at
      birth, before its directory publication
      (`se_op_parent_revalidate_held`).
    - Route cell: the ARRAY `se_k3_routes` (one 24-byte
      `struct se_k3_route` per slot: incarnation, taint_sequence, sticky),
      written only under the slot's route lock and reset only at a first
      publication's commit.
    - `taint_sequence` moves at each taint event that leaves a mark the
      census counts: a tainting exec terminal, an ENTRY admission (an
      owned Audit claim of an untracked task), an Audit admission fault,
      an Audit exec pass that no policy program decided.
    - `sticky` also moves at a birth no constructor completed under a
      non-Strict mode: the target failed, the source refused the fork
      before its tail call, or the target was missing (except while the
      route is still adopting: the
      adoption accounts for every task). Its child joins the cgroup only at
      `cgroup_post_fork`, after the bump, so a census in between would not
      see it. An inherited taint has no such gap: the tainted parent runs
      the fork, so it is alive and in the cgroup.
    - `sticky` moves at each Audit event that leaves no task mark: a root
      barrier operation it would deny, a mapping-gate would-deny, a frozen
      Audit exec under a Strict route (addition B), an Audit fault of
      a tracked task whose taint word could not be set, and a tainting
      exec terminal that cannot move the sequence (its commit refused,
      STALE, so no word was set; or no binding after the word was set).
      A terminal with no route has nothing to switch.
    - An Audit decision taken without a held claim (the mapping gate, an
      unevaluated birth, an admission fault) is re-checked under the route
      lock where its bump happens (`se_k3_audit_recheck`); the class read
      last decides, so a route that turned Strict in between denies. The
      mapping gate retries a moved route (`EM_RETRY`, bounded by
      `em_judge`); its last pass (`em_verdict` how bit 2) decides with the
      real reason cell, never UNKNOWN. One mapping counts one judged, one
      cell and at most one event: a pass judged again counts nothing
      (`full/shared_exec_map_judge.h`, host contract
      `testdata/exec_map_judge_contract.c`). A gate invariant fault (no
      cover, an invalid slot, no anchor) never denies an Audit mapping
      (`se_k3_gate_fault`); like a route gone on the last pass, it is
      still emitted and counted as an Audit would-deny, with no bump
      (`se_k3_refuse_class`).
    - Census: `opaque_real_route_census` (syscall.s, read-only) {slot,
      incarnation, cgroup} reads the cell under the route lock first, then
      walks the cgroup's tasks and counts iterated, untracked (no
      `se_opaque_keys` entry), tainted, quarantined and unreadable TASKs
      (unreadable also counts a TASK charged to another route or
      incarnation, a task moved in from another bound cgroup),
      with taint_sequence, sticky and whether the cell is stamped for this
      incarnation (0 ok, 2 no such ACTIVE route, 5 auth, -1 invariant).
      It copies only this incarnation's cell. An ACTIVE route of the
      incarnation with a foreign cell is the invariant fault (-1), never
      history: the first publication stamps the cell (`se_k3_reset_locked`)
      under the route lock in the commit that makes the route ACTIVE, and
      only `se_route_open_locked` (FREE → PREPARING) gives a slot a new
      incarnation. A reply that is not stamped is refused in userspace as
      `ErrSharedClassChangeUnstamped` (history unknown; it does not wrap
      `ErrSharedClassChangeTainted`).
    - Commit (`se_k3_tainted_locked`, Audit → Strict only): refuses (10) a
      missing cell, a cell of another incarnation (also a route adopted by
      objects that predate the cell), sticky != 0, or a taint_sequence
      other than the request's token.
    - Exits. Every exit where a non-Strict mode allows an exec, a fork or
      a mapping that Strict refuses leaves a trace before it returns (Strict
      under the policy in force at that exit, not the policy a later
      revision brings); each
      one that holds no claim re-checks the class under the route lock,
      and a route turned Strict at the same incarnation denies. "Exec
      fault" is `real_owner_k3_exec_fault`: the admission-fault trace
      (`real_owner_k3_admit`) on the route `se_k3_fault_route` picks, as
      for an admission: an exec whose capsule froze traces the route it
      froze on (`owner.token`), never the current cgroup's (a task moved
      into another bound cgroup between passes neither denies nor taints
      that route), and none recorded moves nothing; an exec with no frozen
      capsule (ENTRY, a fault before the first admission froze) traces the
      current cgroup's route, never the route a moved task's TASK is still
      charged to: a tracked task's word and the sequence, an
      unverified TASK sticky, an untracked task the sequence. "Birth" is
      `real_owner_k3_unevaluated_birth`: sticky on the cgroup's Audit
      route, or the sequence when the forking task has no TASK
      (`se_k3_untracked_locked`).
      An untracked task (a runtime exec entry such as `kubectl exec`:
      runc's stages and the command they start) never gains a TASK, and
      neither does any task it forks, so the census counts all of them
      while they are in the route's cgroup. Its unevaluated births and its root barrier setns
      into the container's own mount namespace therefore move the
      sequence, not sticky: a fork's parent is in the cgroup until
      `cgroup_post_fork` links the child, and joining the namespace the
      container's tasks already have gives the joining task no root, mount
      or file it could not reach before, so nothing it hands on (an fd
      passed to a tracked task) outlives it. The container's namespace is
      the first publication's `init_mntns` (which the adoption verifies),
      stamped in the K3 cell (`mntns`). The kind and inum of
      the namespace a setns joins come from the file setns holds:
      `proc_ns_file(file)` tells setns whether that file is a namespace
      file, and its fexit (`real_owner_ns_file`) notes the file's namespace
      (`ns_common` kind and inum) in the task's own storage, or nothing for
      any other file. `real_owner_setns_target` reads it for the barrier
      (`se_k3_ns_note` and `se_k3_ns_target` in `full/shared_k3.h`). The fd
      table is never read: another task sharing it can change the fd after
      setns took its file. Live history (`se_k3_setns_own_locked`) is:
      - the container's own mount namespace, with nstype `CLONE_NEWNS`
        (runc) or 0 (crun);
      - with nstype 0, a network, IPC, UTS, PID, cgroup or time namespace.
        A setns that names one of these types is never judged, under Audit
        or Strict; with nstype 0 the barrier denies it under Strict and
        here it moves the sequence.
      A check reads only what its own setns noted:
      - setns calls `proc_ns_file` before anything that checks a capability,
        and again right before it runs the install operation that does. The
        fexit notes every call, whatever the syscall, so nothing needs to
        clear the note when setns returns: the next setns overwrites it
        first. A compat (32-bit) setns overwrites it too, and its own
        `CAP_SYS_ADMIN` checks never read it: the barrier judges every
        `CAP_SYS_ADMIN` check of a compat syscall as
        `ROOT_BARRIER_COMPAT`, sticky;
      - `nativeattach.Rank` attaches the fexit before the barrier and
        detaches it after;
      - the trampoline still skips a TRACING program, with no fault, when
        it re-enters on the same CPU (a task preempted inside it, under
        `preempt=full` or `voluntary`; AL2023 6.12 and 6.18 build
        `CONFIG_PREEMPT_DYNAMIC` with `PREEMPT_NONE` as the default, so only
        a `preempt=` boot option makes this possible there). A setns whose
        two runs were both skipped reads the note of an earlier one. The
        kernel counts each skip in the program's `recursion_misses`. The
        census reads the count after its reply (`sharedSetnsStashMisses`,
        from the attach receipt) and any
        miss, or a count it cannot read, is `ErrSharedClassChangeUnstamped`
        (history unknown, switch refused). The count only grows, so this
        lasts until the node restarts. `Degraded` then reports
        `ErrSharedSetnsStashMissed`; a count it cannot read is Degraded
        without that error. A workload needs no privilege for it: a setns
        that the kernel refuses runs the program too. A skip precedes the capable check it
        misleads, so a census that reads 0 after its reply saw no misread
        up to that reply. A misread after the reply is caught by the commit
        token: a misread setns is judged as live history, which moves the
        taint sequence under
        the route lock (`se_k3_untracked_locked`, one step per judged
        capable check), and the Audit → Strict commit compares the full
        sequence with the census's token under the same lock, in the
        critical section that commits (`se_k3_tainted_locked`). So no
        window is left (`TestSharedNodeClassChangeEntryTokenAttached`);
      - a storage helper can still fail (the task-storage busy lock). Every
        failure bumps `real_owner_ns_faults`, and a note is read only under
        the fault count it was written under, so one that a failed write
        left behind is never read (a failure anywhere makes the notes of
        calls in flight read 0: sticky, never a wrong target).
      A setns into any other mount namespace (the host's, another
      container's), into a user namespace, through a pidfd, or of a kind
      that is not known stays sticky. The switch
      is refused while such a task lives and allowed after the last one
      exits. Every other root barrier operation (mount, unshare, a
      namespace clone, chroot, pivot_root, a new user namespace) and every
      event of a tracked task stays sticky. `TestK3ExitTable` pins each row's code and checks that this
      table names it.
      Known limits:
      - the census counts the tasks in the route's exact cgroup. A task that
        left it under Audit, or was born outside it (`clone3` with
        `CLONE_INTO_CGROUP`), is not counted, as it is not enforced under
        Strict (gap 5, migration relabel): with no other history the switch
        commits while that task still runs whatever Audit let it run. For an
        exec entry's task that moves to a child or sibling cgroup or is born
        in one, this is new: while its root barrier setns was sticky
        history, the switch was refused
        (`TestSharedNodeClassChangeCgroupLeaveLimitAttached`);
      - a container with its own user namespace (a Kubernetes pod with
        `hostUsers: false`): an exec joins that user namespace first or
        last, which is sticky, with runc and with crun. Audit → Strict is
        refused until the container restarts;
      - a runtime or a tool that joins the mount namespace through a pidfd
        (`nsenter --target` from util-linux 2.40, crun when no namespace of
        the container's config has a path) is sticky: the target of a pidfd
        is not proven. When the container shares the host's user namespace,
        crun's pidfd call fails before any capability check and crun falls
        back to nstype 0, which is live history;
      - a recursion miss of `real_owner_ns_file` refuses Audit → Strict for every
        container of the node until the agent restarts. With `preempt=full`
        or `voluntary` a workload can cause it (a loop of setns into its own
        mount namespace). Enforcement is not affected; the node reports it
        in `NodeEnforcer.Degraded`, with the count.

      | Exit | Why Strict refuses | K3 action |
      |---|---|---|
      | `exec: admission fault` | adopting, reserved or saturated route, or a frozen route's fault: `STRICT_FAULT` | `real_owner_k3_admit`: re-check; word and sequence, sticky if the word cannot be set; a frozen pass with no route moves nothing |
      | `exec: ENTRY` | no TASK: no reader can begin | sequence, while the claim is held |
      | `exec: frozen class mismatch` | an owned claim of another class than the frozen one (begin_core 128) | exec fault |
      | `exec: no policy program` | failed TASK open, failed reader begin, pending or terminal fault, failed transfer (begin_core 64) | exec fault, before the fault event |
      | `exec: policy tail call miss` | the probe's policy tail call missed | exec fault, before the fault event and the abort |
      | `exec: class program failure` | a policy, prepare, stage or finish program failed (`real_owner_policy_failure`, `_event`) | exec fault, before the cleanup |
      | `exec: rule tail call miss` | the rule program's tail call missed | exec fault |
      | `exec: continuation refused` | an interpreter pass refused (`real_owner_continue_refuse`, through `real_owner_policy_failure_global`) | exec fault |
      | `exec: Audit would-deny` | the evaluated policy denies (`known_deny`, `global_unknown`) | terminal: word with the commit, sequence under the route lock |
      | `exec: unknown Audit match` | an Audit rule it could not evaluate (`FE_UNKNOWN` under Strict) | `SE_EXEC_AUDIT_UNKNOWN`, then the terminal |
      | `exec: transaction fault` | a failed or malformed proposal, an enforced role conflict, a tracking fault or a quarantine during the pass | `SE_EXEC_HARD_FAULT`, then the terminal |
      | `exec: role conflict` | two passes of an interpreted exec (or two rules) propose different roles for one policy: under Strict the writes are enforced and the conflict faults | `conflicts`, then the terminal |
      | `exec: terminal commit fault` | a tainting exec whose commit is refused, or whose route or binding is gone after it | sticky |
      | `exec: frozen Audit under Strict` | a later pass of an Audit-frozen exec whose own route is now Strict (addition B; denied) | sticky |
      | `fork: source refusal` | birth admission fault, terminal fault, ENTRY, failed prepare, failed birth receipt or park | birth |
      | `fork: missing target` | the source's tail call missed | birth |
      | `fork: target failure` | the target constructed no TASK | birth |
      | `root barrier` | chroot, pivot_root, user namespace, namespace clone, unshare or setns, mount operations | sticky where the class is read (`real_owner_root_barrier_coverage`), the sequence for a setns by an untracked task into the route's own mount namespace, or with nstype 0 into one that is neither a mount nor a user namespace (`se_k3_setns_own_locked`); a Strict route is covered and denies |
      | `mapping gate` | an executable mapping the gate denies | `em_k3_would_deny`: re-check, sticky; a Strict re-check denies (`se_k3_refuse_class`); a final pass never judges again (the Audit class decides), and both hook exits clamp a positive value to 0, because AL2023 6.12's verifier refuses an LSM exit of 1 that 6.18 proves unreachable |

      A terminal that fails before its commit keeps its receipt: the retry
      commits the taint, and meanwhile the task's next exec (`exec: no
      policy program`, pending) or fork (`fork: source refusal`, terminal
      fault) leaves its own trace. A dead task is not counted.
    - Go side: "Live mode switch: Go API" below. The pinned product
      objects carry `se_k3_routes` and `opaque_real_route_census`, so their
      images advertise the switch and an agent may send the flag.
- **Live mode switch: Go API** (`shared_class_change.go`; tests
  `shared_class_change_test.go`, the wire in
  `TestSharedProductWireMatchesBPF`, and the attached
  `shared_node_class_change_live_attached_test.go`).
  - Capability: the image annotation `enforce-exec-shared-class-change`
    (`SharedClassChangeAnnotation`) is `"1"` exactly when the object
    carries both `se_k3_routes` and `opaque_real_route_census`
    (`sharedImageMetadata` sets it from the object). Admission
    (`sharedClassChangeOf`) refuses an image whose annotation and names
    disagree, or that carries only some of the names. The generated
    product manifest lists both names (the union that admission adds for a
    class-change object is a no-op; `TestSharedProductManifestClassChange`).
    `NodeEnforcer.SupportsClassChange` reports it: true on the pinned
    product images.
  - Request: `SharedBindingPolicy.AllowClassChange`. `Publish` compiles a
    class-changing revision only with the flag on a node that advertises
    the switch (`compileLocked`); otherwise `ErrSharedClassChange`, as
    before. The flag has no effect on a first publication or a same-class
    revision. Strict still needs the host pid and time namespaces.
  - Strict → Audit: the revise sends `OPAQUE_REAL_PUBLISH_F_CLASS_CHANGE`
    with no token. A busy route (`OPAQUE_REAL_CMD_BUSY`, 11: holders on
    the route) is retried with the drain backoff up to the drain timeout
    (`SharedNodeConfig.RevisionDrainTimeout`); after that the
    staged object is discarded, the last-good route stays, and `Publish`
    returns `ErrSharedRevisionDraining` (retryable). A workload can block
    a class change indefinitely by holding its route (an exec kept in
    flight: a ptrace-stopped child, a constant exec stream), by design
    (DESIGN 3.6): every attempt ends with this error and the last-good
    route. IG reports it only through the error and `LastRefusal` (the
    revision status stays clean); the caller must surface it (node-agent
    reports NotReady, `ExecModeSwitchDraining`). Any other refusal
    (`RETRY`: a generation mismatch, a route not ACTIVE or adopting, a
    preflight) comes back at once as `ErrSharedRetryableRefusal`, as
    without a class change; this applies to both directions. No census.
  - Audit → Strict: before anything is staged, `Publish` runs the census
    of the route (`opaque_real_route_census` on the route's slot,
    incarnation and cgroup) and refuses unless it is eligible
    (`SharedClassChangeCensus.Eligible`: cell stamped for this
    incarnation, sticky 0, and no untracked, tainted, quarantined or
    unreadable task; an unreadable TASK counts as tainted). Then it sends
    the flag with the census's taint sequence as the token, so the kernel
    refuses if anything tainted the route after the census. Either
    refusal is `ErrSharedClassChangeTainted`. `errors.As` with
    `*SharedClassChangeTaintedError` gives the slot, the census and
    whether the kernel commit refused (`Kernel`). A census that cannot read
    the route's own cell is not a refusal for history: it is an invariant
    fault or `ErrSharedClassChangeUnstamped`, never
    `ErrSharedClassChangeTainted`. It is not retryable
    while the history lasts: sticky for the container's life, a task
    taint for the task's. Nothing is committed and the last-good Audit
    route stays. A busy route is handled as for Strict → Audit, except
    that each retry first runs the census again (see Eligibility).
  - Census errors: a route that is not ACTIVE for this incarnation and
    cgroup is `ErrSharedRetryableRefusal`; a route slot that is free or
    another cgroup's is `ErrSharedRouteFree`; an image without the switch
    is `ErrSharedNativeUnavailable`. A census error comes before any
    committed publish (a publish the kernel refused, which BPF undid,
    can come before the census that runs again in the retry loop), and
    the staged object, if any, is released, or orphaned (still held)
    and retried by each later stage if its release fails. A revision's
    error wraps `ErrSharedRevisionNotCommitted` only when the census had
    read the route ACTIVE for the binding's cgroup and then failed (the
    command, its context, its code or its reply), the admin thread is
    still running, and the route read again after the failure is the
    same ACTIVE route (incarnation, cgroup, generation): that route is
    still in force. A free, foreign or not-ACTIVE route is returned without it.
    The post-reply setns stash recursion miss read (`ErrSharedClassChangeUnstamped`
    for a miss count, a read error or no reader) runs after the census reply,
    so no publish was sent; it is returned through the same ACTIVE-route check,
    so on a route still ACTIVE it too wraps `ErrSharedRevisionNotCommitted`
    rather than reading as an unknown outcome that stays pending until restart.
  - Eligibility: `BindingSession.ClassChangeEligibility` runs the same
    census on the binding's published route and returns it, its verdict
    and the route's last class-change refusal (`ErrSharedClassChangeTainted`
    or `ErrSharedRevisionDraining`, cleared by any committed revision of
    the route (no switch is then pending), a new route on the slot or its
    recycle;
    kept per slot and route scope, so a recycled slot never reports the
    previous binding's). It is advisory and read-only, for node-agent to
    read before it prepares a switch. The census that decides is the one
    `Publish` runs right before the commit and whose token the commit
    carries: a census must be read before the publish that carries its
    token, never reused for a later one. After each busy wait `Publish`
    counts the route again, refuses if it is no longer eligible (a task
    moved into the cgroup is unreadable or untracked), and sends the new
    token. Known limit: a task that moves into the cgroup between the last
    census and the commit is not caught. A migration moves neither the
    taint sequence nor sticky (no K3 event fires on a cgroup attach), so
    the commit's token still matches. The window is one census and one
    publish command long: `Publish` counts the route a last time after
    staging and encoding, right before each publish (the first census, before
    staging, is only a pre-check). A task that moves in during the window is
    in the same position as one that moves in right after the commit, which
    Strict allows and judges from then on (an untracked task fails closed;
    its history happened in another container, not under this route's
    Audit). A cgroup-attach trace was assessed and not built: it fires after
    the move (so it does not close the window), `clone3` with
    `CLONE_INTO_CGROUP` bypasses it, and it costs a global lock and path
    formatting on every migration on the node.
  - Published route: after a class change the route keeps its slot,
    scope and incarnation and carries the new class
    (`checkPublishedRoute`).
  - Attached tests (`enforce_exec_shared_qualification` tag, M4
    environment, an object with K1-K3 such as a `g19pkg128` built from this
    branch in `IG_SHARED_M4_OBJECT`; isolated exact-kernel VM only):
    `TestSharedNodeClassChangeLiveAttached` (Strict → Audit → Strict on a
    running container, with a census of the real cgroup),
    `TestSharedNodeClassChangeTaintedAttached` (a live process that ran a
    would-deny exec under Audit refuses Audit → Strict,
    `ErrSharedClassChangeTainted`; once it is killed and reaped the route
    is eligible again and the switch commits: K3 counts live tasks only)
    and
    `TestSharedNodeClassChangeDrainAttached` (an exec held in its exec
    refuses Strict → Audit with `ErrSharedRevisionDraining`, last-good
    kept; once released, the same publish commits). On an object
    without the switch they fail: the node does not advertise it.
- **Per-record route holders** (G019 gap 3, product-publisher objects only;
  host contract `testdata/route_holders_contract.c`):
  - The route anchor keeps its holder totals (`early_claims`,
    `source_pins`) and mirrors them per snapshot record
    (`struct se_route_rec rec[2]`: serial, generation, holders, phase; anchor
    112 → 176 B). Every claim, pinned re-claim, release, transfer and pin
    updates the total and its own record.
  - A revision commits while the previous record still has holders: the
    commit requires only the candidate record free of holders; the previous
    record turns RETIRING and keeps its holders, which validate, read and
    release against it. Fresh claims always stamp the ACTIVE record and the
    identity (non-pinned) re-claim requires it, so a RETIRING record's holder
    set only shrinks. Readers may release on RETIRING; a claim bound to a
    RETIRING record transfers to a reader of it. The birth constructor
    builds from the RETIRING record of its claim's identity.
  - Drop: `real_owner_snapshot_drop` checks, under the route lock, no early
    claim, source pin or reader on the record before its ticket is released
    (1: holders remain, retryable). The revision drops the old record right
    after its commit (best effort); `opaque_real_route_drop_retired`
    {slot, scope, generation} drops it later (0 dropped, 1 holders remain,
    -1 invariant). No timeout ever clears a holder count.
  - Agent: a revision whose candidate record is still RETIRING with holders
    drops it as soon as they are gone, retrying with a 1 ms → 250 ms
    backoff up to `RevisionDrainTimeout` (`SharedNodeConfig`, default 10 s,
    at most 60 s); on timeout the staged object is discarded, the refusal is
    retryable (`ErrSharedRevisionDraining`) and the binding is Degraded
    `RevisionDrainTimeout` with the record's early claims, pins and readers
    (`Inspect().Revision`, `Ready`; never NotReady), cleared by the next
    committed revision. A stage refused retryably (every spare object held
    by a RETIRING record) past the timeout is Degraded
    `RevisionObjectStarved`. Both reports, and the starvation window, also
    end when the slot is recycled or gets a new first publication: the
    slot's next binding never inherits them. Stale objects drop their
    RETIRING record first.
  - Residual (accepted, fail-safe): an exec blocked indefinitely between
    passes or inside exec (a fanotify permission event, a FUSE-backed file,
    a ptrace stop) keeps its claim, pin or reader on the RETIRING record,
    so that record and its object stay held. The slot's next revision that
    needs the record waits `RevisionDrainTimeout`, is refused retryably
    (`ErrSharedRevisionDraining`) and the binding is Degraded
    `RevisionDrainTimeout` while the last good revision stays enforced. It
    never allows: the held exec is still judged under the record it holds,
    and no timeout clears a holder. User decision D3: this RETIRING-holder
    residual is accepted and documented, not closed: an exec blocked
    forever keeps the old record, so every later revision of that slot
    times out (Degraded `RevisionDrainTimeout`, retryable refusal), the
    last good revision stays enforced, and nothing ever allows. No policy
    kills or quarantines the holder.
  - Sizing (user decision D3): policy objects > bindings stays the
    admission floor (one spare for make-before-break; the product control
    refuses objects <= bindings). A held RETIRING record keeps its object,
    so with `Bindings + 1` objects one long-held record (a traced or
    stopped exec) starves every other binding's revision until it drains
    (`RevisionObjectStarved`). The PoC default product profile is therefore
    `2 × Bindings` objects: `-DSE_PROFILE_SLOTS_256=4` for the two bindings
    in the product build (compile-pkg; was 3) and
    `enforce-exec-shared-slots-256: "4"` in `candidate/gadget.yaml`. A held
    record then only affects its own slot (the residual above); the other
    binding keeps revising (`TestProductCommanderNotStarvedAtDefault`).
    Cost: one more 256-cell policy object per node, one 80-byte
    `se_objects` entry and 256 288-byte `se_arena` cells: +74,836 bytes of
    map keys and values (g19pkg128: 2,375,132 -> 2,449,968), independent of
    the TASK/WORK profile; every program of every product object still
    loads under the verifier budget.
  - Open point (to verify on the VM): a reader of the RETIRING record
    evaluates under its own snapshot while the accepted-epoch catalogue may
    already carry the next generation's root epoch (the catalogue invariant
    of `se_exec_reader_authority_locked` assumed a held reader blocks the
    commit).
- **Credit at exit** (G019, `ENFORCE_EXEC_POOL_OPAQUE_EXIT_CREDIT_CANDIDATE`,
  requires the reap events): the exact death settlement runs in
  `tp_btf/sched_process_exit` instead of `lsm/task_free`, so the TASK
  credit no longer waits ~160 ms for the RCU-deferred free. The tombstone
  HASH `se_exit_tombstones` (`SE_PROFILE_EXIT_TOMBSTONES` entries) carries
  the exact identity to `task_free`.
  - Sizing rule: the tombstone table is sized for the **exit burst** (exit
    rate × exit-to-free latency), never by TASK count. Every product profile
    uses 8192 entries whatever its TASK quota: the measured live-tombstone
    peak of the G019 burst (1000 births), steady (400/s) and churn runs is
    824 node-wide (an older build without exit-time birth-receipt retirement
    held about 4.3k), far below the 75 % high mark (6144), and each of two
    bindings owns 4096. The 32 × `SE_PROFILE_TASKS` default when the macro is
    unset exists only so the pre-existing qualification objects stay
    byte-identical. The Go profile carries the same value
    (`SharedProfile.ExitTombstones`, annotation
    `enforce-exec-shared-exit-tombstones`), and qualified admission pins the
    map size to it exactly. A refused tombstone insert (overflow, stale) or
  exit withdrawal takes the slow path: `task_free` settles or resumes as
  before, never earlier. A free-time resume that is refused again leaves the
  withdrawal and the tombstone to the reaper. The witness
  `opaque_real_exit_credit` (`exit_credit.go`) counts every path; any slow
  path or fault is Degraded. `TASK_FREED` wakeups are counted, never reaped.
  - Lifetime: a tombstone an earlier lifetime at the same address left
    behind (failed delete, missed `task_free`) is never trusted. At exit any
    tombstone at the key is an earlier lifetime's (the exit fires once per
    task). At free the tombstone is this lifetime's only if its stored
    `start_time` matches and the directory names no other charge at the key:
    `start_time` alone can repeat, since a non-leader exec (`de_thread`)
    takes the leader's `start_time`, `start_boottime` and pid. A stale one is
    finished as its own free would have (counted `stale`, Degraded) and the
    task at hand takes its normal path. `task_free` consumes a tombstone even
    when the image gate was disarmed after the exit. Link order: attach the
    exit program after `lsm/task_free` and detach it before (the operator
    detaches in exact reverse of `nativeattach.Rank`), so no tombstone is
    created without its consumer. A `FREED` or
    `RESERVED` tombstone whose delete failed at an address never reused
    again is not swept (bounded by the counted `tomb-fault`s; no credit).
  - Reaper: a visit of a DEAD charge whose death lease is still held (an
    exit or free between withdrawal stages, a `DIR_PENDING` exit awaiting
    its free) is PENDING, never a reap fault: `se_or_task_visit` reads
    `active_leases` in the same lock section as its stage snapshot (every
    build, credit at exit or not), and every reaper directory stage needs
    the lease released. A held lease that stays held with no tombstone of
    its own accounting for it (`DIR_PENDING`/`FREE_PENDING`), still found so
    1 s after a visit first found it, counts `held-stuck` once (Degraded), so
    an endless "not yet" cannot hide a lost holder. A directory stage whose
    exact recheck fails (`CORRUPT`) is a fault only if `directory_state` is
    still the snapshot that selected it; a state another visit already
    moved on is PENDING. A reap fault quarantines only that exact charge
    (`ReaperStats.Faulted`, `Degraded()`, `Reaper.Faults`): its slot stays
    charged (fail-closed) until it carries another cookie, and every other
    charge is still reaped; only infrastructure errors (ringbuf, map read,
    reap command run, malformed wakeup) stop the node Reaper. A
    `FREE_PENDING` tombstone is retired only once its lease is released, by
    the reap visit that wins its `FREE_PENDING -> RETIRING` CAS and
    re-checks its exact identity, so concurrent reapers never delete a later
    lifetime's tombstone. A free that cannot rebuild the exit's exact lease
    or release it counts `lease-fault` and leaves it held: the slot stays
    charged (fail-closed, Degraded). Every TASK refund goes through
    `se_or_task_visit` (`se_oc_refund_step` has no other caller; the
    recovery commands `se_rm_*`/`se_command` touch no opaque TASK charge),
    so this pre-step guards every refund path.
  - Accounting: a zombie holds no TASK credit; the quota bounds live tasks,
    the tombstones bound exited-but-unfreed ones. Each binding may hold an
    equal share (`SE_EXIT_TOMBSTONE_ENTRIES / SE_PROFILE_BINDINGS`,
    `opaque_real_exit_accounts`), so one workload keeping its children as
    zombies overflows only its own binding to the slow path (counted
    `account-overflow`, Degraded node-wide: the witness is per node). The
    shares sum to the map size, so the map itself does not fill.
  - Health: `ExitCreditCheck` maps two witness snapshots, the read error and
    the capacity to Healthy, Degraded (a non-benign slow path, a fault, a
    stale tombstone, or the tombstones at 75 % of the map: `live` crossed it
    within the window (`high-crossed`, counted per upward crossing, so a
    repeat peak below the lifetime high-water is seen), the high-water gauge
    rose to it, or `live` is at it now; a peak of an earlier window does not
    degrade later ones) or Unknown
    (unreadable witness, unknown capacity, counter reset: NotReady). A
    `CONTENDED` exit settlement (`unsettled`: the task never owned the
    charge) is a slow path but benign; `LIMIT`/`CORRUPT`/`STALE`
    (`unsettled-fault`) are faults. Wiring it into node health is M6.
  - Birth receipts: `opaque_birth_receipts` is retired at exit too (an exited
    task never execs again and its address cannot be reused before its
    free), so the receipts are bounded by live tasks, not by tasks awaiting
    the RCU-deferred free; under the burst they were the remaining
    bottleneck. Exit retirements are not failed births; `task_free` and
    `free_task` stay the retirement for failed births and for exits before
    the exit link was attached.

Runtime reporting rule for a future `Ready` gate built on the witness
(`FailClosedRateDegradedWindow`, `FailClosedRateNotReadyWindow` and their
thresholds in `fail_closed_rate.go`):

- **Degraded** on any fail-closed refusal (Strict) or unevaluated child
  (Audit) within 60 s.
- **NotReady** when the fail-closed rate is above 0.1% over 5 min.
- An unreadable or missing witness, or a counter that moved backwards, is
  **unknown**, never a zero rate.
- Product-publisher objects (G019 M4) have a 13-cell witness:
  - cell 11 is **ENTRY**: an exec or a fork on an OWNED route by a task
    that has no TASK at all, such as a runtime exec entry (`kubectl exec`)
    or a migration into the cgroup. It is reported apart, like the WORK
    retry subset, and is never added to Total: such a task is refused by
    design (Strict denies, Audit leaves it unevaluated), which is not an
    enforcement fault of a managed task (SUB-10297). A failed open while a
    TASK exists stays class 8 (open-parent, exec) or class 1 (source
    refusal, fork) and counts in Total. A managed task never reaches ENTRY
    by losing its TASK in an agent restart: the new node's route is OWNED
    only after a root-task adoption that gives every task of the cgroup a
    TASK, and that adoption refuses a cgroup with any task outside the
    init's process (`AdoptionIdentity`), so such a route never becomes
    OWNED (`TestSharedNodeRestartLineageAttached`).
  - cell 12 is **ADMISSION**: every exec admission fault of the exec reader
    (a latched, adopting or reserved route, a degraded exec-capsule
    admission, a frozen-class mismatch). Strict and invariant faults deny,
    Audit faults allow, and each is counted as one exec attempt and one
    ADMISSION. It is outside Total, but an ADMISSION rate above the
    threshold degrades the node. (Before this cell such faults were
    uncounted: an Audit route could allow execs unevaluated and invisibly.)
    A fork's admission fault counts ADMISSION too: at the task_alloc source
    (one birth attempt [0] plus ADMISSION), or at the constructor target's
    re-admission (ADMISSION against the birth attempt the source counted;
    a non-fault target re-admission stays CONSTRUCT). One class per attempt.
  - `opaque_real_attempts` counts OWNED birth claims [0] and exec admissions
    [1] (OWNED or ADMISSION faults); their sum is the shared denominator
    (`FailClosedProductRate`).
  - Other objects keep 11 cells (`FailClosedRateCells`).

Root-task adoption (G019 M4, product publisher): a first publication marks
the route as adopting, adopts the cgroup's tasks (`cgroup.threads`, init
leader first), then finishes. Any failure quarantines every adopted entry
and fails the container start with `ErrSharedAdoptionRefused`. Each reason
is counted and reported with the container identity:

- `AdoptionIdentity`: the init identity, its tasks or the cgroup do not
  match.
- `AdoptionTaskRefused`: a present task was refused.
- `AdoptionThreadExited`: an adopted thread exited mid-adoption.
- `AdoptionCloneRefused`: a fork or clone was refused while adopting, for
  example a Go init creating threads.
- `AdoptionRootNotNamespaceRoot`: at the finish, the init's fs root is not
  the root of its mount namespace (it chrooted before the finish), or that
  could not be proven (a failed read). See
  [the root rule](#accepted-residuals-root-anchor-and-mounts).
- `AdoptionUserNamespaceNotHost`: at the finish, the init's credentials are
  not in the initial user namespace (`real_cred->user_ns->ns.inum` is not
  `PROC_USER_INIT_INO`), or that could not be read. This refuses
  `hostUsers: false` pods, and an init that entered a user namespace of its
  own before the finish.
- `AdoptionFinishRefused`: finish refused the adoption for any other reason.
- `AdoptionAuthentication`: a product command failed authentication.
- `AdoptionDeadline`: the start deadline expired.
- `AdoptionReleaseStuck` (added to the refused slot's report, counted once
  per release): the refused route's release (withdraw, then recycle) did
  not complete within 30 retries of one step (contended, unclean, or a
  command error: all retried), or ended on another, non-retryable code. The
  report names the step, its last code, error and attempts (refreshed on
  every later failure, also of the next step); the node is
  **Degraded**; the slot stays occupied (fail-closed) and a contended step
  keeps retrying (IG #51).
- `AdoptionQuarantineIncomplete`: the quarantine still missed entries after
  3 attempts. **Degraded**, with the marked and missed counts. The route then
  stays latched until node teardown and is never withdrawn, in Strict or
  Audit. A latched Audit route claims `AUDIT_FAULT`, which allows the exec
  and counts it.

A quarantine entry whose TASK is already gone has nothing left to mark and
does not make the quarantine incomplete. Only an entry that is found but
cannot be marked does.

The refusal error (`ErrSharedAdoptionRefused`) carries `Audit`. A Strict
refusal must fail the container start or report the binding unprotected
(NotReady). An Audit refusal must not fail the start: Audit
never blocks a workload.

A first publication whose outcome is unknown (a lost reply or a failed
undo, and a route read back that is not this node's) latches the slot until
node teardown (`PublishUnconfirmed`, Degraded). Its error
(`ErrSharedPublishUnknown`) carries the slot, the cgroup and the route
scope the commander minted for the request. That scope is unconfirmed: a
caller may use it only to tombstone the latched route's late events after
unbinding, never to attribute an event. The binding still fails as before.

A revision (an update of a published route) that ends in a lost reply or a
failed undo (`-1`) is decided by reading the route back. The admin thread
joins every accepted command, so nothing is still running at that point.
Two cases need no read-back, for a first publication too. A reply the
program returned stands even when the caller's context ended while it ran:
the code decides, as for a reply in time. A publish that never reached the
kernel (the admin thread did not accept it, or skipped it because the
context had ended) is not committed: its staged object is released, and a
revision's error wraps `ErrSharedRevisionNotCommitted`. That error is
sufficient, not necessary: it proves the previous route is still in force,
but its absence only means "not proven". A revision stopped by the end of
the caller's context before its publish (the wait for the slot or for another
stage, a stage command), or after a publish the kernel refused (the drain or
wait after `RETRY` or `BUSY`), wraps it too, if the admin thread still runs
and the route then reads back as the binding's ACTIVE route, at the
generation read before the stage. It does not wrap it when the slot's earlier
revision is still undecided. A first publication never wraps it: there is no
previous route. A stage that failed or was refused for another reason
committed nothing either, and returns without it. In every other case the
read-back decides:

- **Committed**: the route is ACTIVE with this node's scope and cgroup, at
  generation expected+1, and the ACTIVE record's ticket names the staged
  object and its generation. The commander records it exactly as a
  confirmed revision and returns OK, and `Publish` returns the route the
  read-back verified (no second read that could fail after the commit was
  recorded). Without the binding map (only unit
  fixtures; the live product always wires it), the generation alone
  decides. That is enough because the kernel commits a revision only while
  the binding's generation equals the request's `generation_expected`, the
  account lock serializes the slot's revisions, and the scope is the one
  this commander minted.
- **Not committed**: the route is ACTIVE, same scope and cgroup, still at
  the expected generation. The staged object is released, and the error
  wraps `ErrSharedRevisionNotCommitted` with the cause. The last-good route
  stays authoritative.
- **Undecidable**: the read fails, or the route matches neither case. The
  staged object is not released, because it may be live. The error is
  `ErrSharedPublishUnknown`, with the slot, the cgroup, the scope, and the
  route's class before the request and the requested class (`From`, `To`).
  An update's unknown outcome comes only from this case. The caller latches
  the binding terminally withdrawn, as for an unknown first publication: no
  further `Publish`. The slot is reported Degraded through its revision
  report (`PublishUnconfirmed`) and counted in the `PublishUnconfirmed`
  counter, but unlike a first publication its route stays withdrawable and
  recyclable. The report is kept apart from the slot's other revision
  reports (`RevisionObjectStarved`, `RevisionDrainTimeout`), so they never
  replace or clear it. It ends only when the route is withdrawn (the
  withdraw command returned OK with nothing pending) or recycled. Resolving
  the held object does not end it, because the binding still records the
  route before the revision. A read-back is retried up to three times
  before an outcome counts as undecidable, so one failed map read does not
  latch the binding. The held object may be the live route's, so until the
  slot is withdrawn it does not count as freeable: another slot's stage
  that finds no free object is refused terminally, as when every object is
  held by a live route. Once the slot is withdrawn, its recycle frees the
  object next, and such a stage is refused retryably. The route keeps
  whatever the kernel committed (the old or the new policy, so either
  class) until it is withdrawn and recycled.
  The held object is resolved by the slot's next withdraw (or revise),
  which reads the route back again and records or releases it. The slot's
  recycle releases it in every case: the kernel refuses to release an
  object that is still pinned.

Every other refusal of a revision (`RETRY`, `BUSY`, `TAINTED`, a drain
timeout, a census refusal) is a reply with no error, so BPF undid it, and
its staged object is released at once.

A stage that fails (a refused command, or a context that ended during
BEGIN, a WRITE or FINALIZE) frees its object at once with a context of
its own, bounded by a short timeout, so the caller's ended context never
leaves it held. The object's phase decides how: a LOADING one is aborted,
and one whose FINALIZE ran before the context ended is READY, which ABORT
refuses, so it is retired and reclaimed. A BEGIN the kernel refused leaves
the object FREE, and nothing is held. A cleanup that fails never changes
what a stage's or a publication's error is (`errors.Is`): it is added as
text at most, so it cannot make a terminal error retryable. Stages run one
at a time, a failed one's cleanup included; a stage waits for another one
only until its own context ends. The image index does the same for its BEGIN: the
set is tracked by its scope from BEGIN on, so a BEGIN whose call failed
after the kernel ran it is found and discarded at once. Cleanup is
detached from the caller's context only for what that call created: the
discard of a failed build or publication (BEGIN, the ledger reservation,
the keys, the publish) runs with a context of its own, bounded by the same
timeout. A set or an object left by an earlier operation (a build's
earlier set, a recycle's set, an earlier revision's object) is discarded
only until the caller's context ends, at most that timeout. If a set's discard fails, the set stays tracked with a fault, the
slot's next build discards it first, and health reports it (Degraded)
until it is released. A retry ticker of the publisher (every 30 s, stopped
and joined by its Close) retries the discard of every faulted set, each
bounded by the same timeout, so a one-time failure heals without a new
build. A stage never does, so one slot's cleanup cannot use up the
deadline of another slot's publication; health only reads. A set a
snapshot record references is a publication's: it is kept and not
faulted. A discard derives the keys already deleted from the kernel's
present count, never from a local tally, so a DELETE that ran in part
before its deadline (or whose read-back failed) resumes where the kernel
stopped. Health also reports any image descriptor in use that no ledger
entry accounts for.

**One writer per slot.** A first publication, a revision and a recycle of
a slot each hold the slot's lock from start to end, so they never overlap
and one slot's image set has one writer at a time. Each waits for the lock
only until its own context ends, and then returns that error without
sending a command. The retry of a faulted set never waits: it skips a slot
whose lock is held and tries again at the next tick, but while it runs an
operation on that slot waits for it.

If freeing the object of a failed stage itself fails, it is kept as an orphan and
each later stage retries its release first: a LOADING orphan is aborted, a
READY one retired and reclaimed. The stage's error names the held object, and
the counters of `NodeEnforcer.AdoptionReport` carry the number of orphans
held now (`PolicyObjectsOrphaned`; not Degraded, because an object still
pinned after a recycle is an orphan too, until its pins drain). No policy object stays held for the
node's life.

Refused adoptions are reported in three places, until the slot is recycled:
`SharedBindingStatus.Adoption`, `NodeEnforcer.AdoptionReport` (the slots and
per-node counters by reason, `AdoptionStuck` included) and `Ready`
(Degraded).

`Remove` never withdraws a slot whose adoption was refused: a withdrawn route
allows every remaining task. It reports withdraw pending, and only the
slot's poller releases it. The release frees the slot and its binding
capacity at once, also while the refused session is still bound: a host
that keeps the binding until its container ends does not hold one of the
node's two slots for the container's whole life.

A normal `Remove` withdraws the route, then recycles it in the background,
retrying while TASK credits are still held, and frees the slot for reuse.
On a live node, a binding removed before its first publication frees its route
slot without withdrawing the cgroup, except after an unknown or unreadable
first-publish outcome (latched/faulted until teardown), a pre-commit
`AdoptionRefusedIdentity` refusal (withdrawn with no poller, held until
teardown), or a failed pin close (the `n.scopes` entry stays retained and
counts toward capacity until teardown; a concurrent `Bind` can briefly hit
`ErrSharedBindingCapacity` while pins close); non-live nodes retain their
physical scopes until teardown.
A refused recycle keeps the slot reserved and is a sticky node fault.

Strict publication is refused unless the agent runs in the initial pid and
time namespaces (design 13.8).

After a complete quarantine, Strict keeps the route latched until the cgroup
is empty. After 30 s it reports `AdoptionStuck` (Degraded); once the cgroup
is empty the route is withdrawn and recycled. Audit withdraws at once. A
withdrawn cgroup is never bound or published again on the node.

Migrate-in residual (known limit): the empty poll and the withdrawal are not
atomic. A task that migrates into the cgroup between them runs under the
WITHDRAWN route, which allows it unevaluated; a withdrawal cannot be undone
from userspace. The poller therefore re-reads the cgroup after the
withdrawal, bounded: 3 reads over 250 ms (at 0, 125 and 250 ms), then once
more immediately before every recycle attempt (a contended recycle retries
each second). The first non-empty (or unreadable, not gone) read is
reported `MigratedAfterRelease` (Degraded, counted once per release) in
`AdoptionReport` and `Ready`, kept until node teardown (the slot itself is
still recycled and may be reused). Residual, precisely: a task that
migrates in after the withdrawal and leaves again before the next read is
never seen (it ran unevaluated); a task that migrates in after the last
read before the successful recycle is not detected either, and it then
runs under a free (UNSELECTED) slot, unevaluated, like any task in an
unbound cgroup. Such a cgroup is never bound or published again on this
node. Audit is not checked: it withdraws with its tasks present by design.
Live: `TestSharedNodeM4MigratedAfterReleaseAttached` migrates a task in
(a privileged `cgroup.procs` write) the moment the route is seen
withdrawn, after the empty poll, and requires the report, Degraded `Ready`
and the sticky report after the recycle.

Product publication takes a compiled policy (`SharedBindingPolicy.Source`
and `Container`, compiled by `CompileKernelWithRoleEpochs`):

- one policy per binding;
- `init_role` is the compiled root role, never a default, and a policy
  without a root role is refused before any command runs.

The BPF side of the product publisher (`bpf/opaque_real_owner_product_publisher.h`,
`ENFORCE_EXEC_POOL_OPAQUE_PRODUCT_PUBLISHER_CANDIDATE`, product objects and
the `g19pkgpub128` twin only; every other object is byte-identical without
it):

- Commands: `opaque_real_policy_stage`, `opaque_real_route_publish`,
  `_withdraw`, `_recycle`, and `opaque_real_adopt_verify`, `_task`,
  `_finish`, `_quarantine`. Each authenticates (the profile, the caller's
  `se_admin` nonce, the node cookie and a strictly increasing sequence,
  consumed once in `opaque_real_cmd_receipt`) before it changes anything;
  a refusal is code 5 and changes nothing.
- G019 limits: one policy object and one policy UID per snapshot (a
  revision to a different UID is refused, code 2, not retryable); the
  staged object's own policy prefix must carry the request's UID, init
  role and class and a zero root epoch. Multiple policies per binding are
  M8.
- A committed revision drops the previous (RETIRING) record at once, best
  effort, so its policy object unpins and `productCommander` can release it
  (revision deadlock fix: with `Bindings + 1` objects the old object used to
  stay pinned until that slot's next revision, which could never be
  staged). A record with reader claims is never dropped: the drop and the
  `RELEASE` ticket command both refuse it. A refused drop leaves the old
  object stale; stages then refuse retryably until the slot's next
  revision start, withdraw or recycle drops it again.
- Every failed publication undoes its steps in reverse (cgroup locator,
  epoch index, candidate snapshot, route open); the test-only
  `ENFORCE_EXEC_POOL_OPAQUE_PUBLISH_FAULT_DIAGNOSTIC` injects a failure at
  three points for the VM tests.
- A cgroup that was any binding's last published cgroup is refused (code 4).
  `last_cgroup` survives withdraw and recycle; only the slot's next
  successful first publication overwrites it.
- Recycle is idempotent (a FREE route only repeats the cleanup). Code 6
  means the route is FREE but its cleanup could not run: the slot's next
  first publication is refused until a retried recycle cleans it.
- The adopted set (`opaque_real_adopted`) is shared by the bindings and
  capped at the TASK quota per slot; every TASK that may exist after a
  charge attempt is recorded, so quarantine covers it.

## Verification

**Fork transaction next to another task_alloc program.**
`TestSharedNodeTaskAllocCompositionAttached` (qualification build,
`-tags enforce_exec_shared_qualification`, VM only, the environment of
`TestSharedNodeFailClosedInjectAttached`: `IG_SHARED_M4_OBJECT` set to the
product object, `IG_SHARED_M4_CGROUP_ROOT`, `IG_SHARED_M4_HANDLER_SYMBOL`
and `IG_SHARED_FC_HELPER`) attaches a second `lsm/task_alloc` program that
denies forks of the bound cgroup, in both attach orders, for a Strict and an
Audit binding. It requires the denied fork to fail with `EPERM`, TASK/WORK
credits back at the post-adoption baseline, no early claim on the route,
every birth park taken or abandoned, no fail-closed count, the fail-closed
witness Healthy, and the next fork of the same parent to succeed. The
product source must run before the denier in exactly one of the two orders
(read from `opaque_real_attempts[0]`, which counts every owned birth claim
whatever the class), and in that order the target must have taken the
parked claim, i.e. constructed the child TASK that the cleanup must
release. It is a manual VM test: CI has no BPF LSM runners.

## Attach capacity and readiness

The capacity is the per-trampoline link limit: **38 links per hook** on
x86_64 (`BPF_MAX_TRAMP_LINKS`; the limit hit is `E2BIG` from the link count,
not the trampoline image size), measured with no-op fillers on LSM,
fentry/fexit and mixed trampolines,
shared by fentry, fexit, fmod_ret and LSM programs on the same trampoline (an
LSM hook `X` uses the trampoline of `bpf_lsm_X`). The 38 is shared with every
other BPF consumer on the node (a stock VM already had one `file_open`
link).

* **K/R policy.** Each enforcement family may use at most `K` links per hook
  and must leave `R` free for third parties. `R` defaults to **8**
  (`nativeattach.DefaultReservePerHook`; `operators.NativeAttachReserveKey`
  overrides it), so at most 30 per hook are usable by enforcement families
  together. `K` is the family's own need per hook, derived from its packaged
  attach set, and must be **at most 8** (`nativeattach.MaxFamilyLinksPerHook`).
  The exec candidate needs at most **3** on any hook: bprm_execve 3, and 1
  each on task_free, task_alloc, security_bprm_creds_for_exec and
  bprm_check_security. The shared candidate's D1 objects also take one link
  on each of the seven root barrier hooks (path_chroot, sb_pivotroot,
  userns_create, capable, sb_mount, move_mount, sb_umount; see
  [Root barrier](#root-barrier)) and on mmap_file and file_mprotect (the
  [executable-mapping gate](#executable-mapping-gate)), so `K` is 1
  there. The link limit of those trampolines was not measured; it is the same
  `BPF_MAX_TRAMP_LINKS`, shared with every other BPF LSM user of the hook
  (for example another security agent on `capable` or `sb_mount`).
* **Packaged attach set.** The candidate's ELF has 13 programs on
  bprm_check_security; 11 are tail-call targets and must never be attached.
  `bpf/opaque_real_owner_child_candidate.programs.yaml` is the gadget.yaml
  `programs:` block that marks every trampoline program outside the steady
  state `attach_to: gadget_program_disabled` (tail-call targets, the two
  bootstrap programs, two diagnostics). The eBPF operator skips those programs
  and leaves them out of `K`. `TestCandidateAttachSetDeclaration` and
  `TestCandidateAttachSetObjects` (with `IG_ENFORCE_EXEC_CANDIDATE_OBJECTS`)
  derive the attach set from that block plus the object and pin it.
  The shared-node qualification path (Phase A, `shared_host.go`) pinned the
  steady state at **16 links** (before D1; the D1 attach set is 13
  trampoline links and 5 probe links, `sharedCandidateAttachSet` and
  `sharedCandidateProbeSet`): 8 trampoline links
  (`sharedCandidateAttachSet`: 2 on task_free (the product release and the
  exec capsule's death retire), task_alloc, 3 on bprm_execve,
  creds_for_exec, bprm_check_security) and 8 probe links that take no
  trampoline slot (`sharedCandidateProbeSet`: the credit-at-exit
  `tp_btf/sched_process_exit`, the four exec failure-frame kprobes, the
  `free_task` birth kprobe, the `sched_process_fork` raw_tp and the
  `sched_process_exec` tp_btf). It also pins one enabled syscall command,
  `opaque_real_reap` (`sharedCandidateCommandSet`), which is never attached:
  `startLiveCandidate` borrows it and runs the product reaper (`NewReaper`)
  over it with BPF_PROG_TEST_RUN. Every other syscall program stays
  disabled.
* **Product object and diagnostic twins (G019 section 8).** The same
  source builds both. Their enabled set is identical (the 16 links and the
  one command above); they differ in what is compiled in:

  | | Product object | Diagnostic twin (M3, qualified loader) |
  |---|---|---|
  | Build | no `REAL_RECOVERY`, `PRCTL_ARM`, `REAL_LIVE_BOOTSTRAP`; `REAP_EVENTS`, `EXIT_CREDIT`, `-DSE_PRODUCT_NO_TEST_RUN=1` | recovery, live bootstrap (route migration, reload), `REAP_EVENTS`, `EXIT_CREDIT`, `-DSE_PRODUCT_NO_POOL_REAPER=1` |
  | TC (SchedCLS) programs | none | bootstrap, seed, reap, recovery (`se_rm_*`, `se_command`) and TEST_RUN probes: loaded, all disabled |
  | `se_rm_*` programs and maps | not compiled | TC, disabled |
  | Pool reaper (`se_pool_reaper_*`, `se_pool_reap_*`) | not compiled | not compiled |
  | `se_command` | protocol-only `syscall` (`full/shared_control.h`), disabled | TC, disabled |
  | `se_publication_arm` | `fexit/cgroup_kn_lock_live`, disabled | `lsm/task_prctl`, disabled |
  | TEST_RUN probes (`terminal_race_complete`, `work_completion_probe`, `work_retry_probe`) and their gate/selector maps | not compiled (`SE_PRODUCT_NO_TEST_RUN`) | TC, disabled |
  | Terminal-race rendezvous (`opaque_real_terminal_race_witness`, the bounded `bpf_ktime` spin in every WORK completion) | not compiled (`SE_TERMINAL_RACE_RENDEZVOUS` needs `!SE_PRODUCT_NO_TEST_RUN`); only the retain tail-call target stays | compiled |
  | Synchronous WORK return (`ENFORCE_EXEC_POOL_OPAQUE_WORK_SYNC_RETURN_CANDIDATE`: `se_owk_visit_claims`, `opaque_real_work_sync`) | compiled | the burst twins (`g19dec2sync128`, `g19pkgm3sync128`) only; the recovery/OFF identity objects stay without it |
  | Reaper | product reaper: `opaque_real_reap` + `opaque_real_reap_events` (the visit helpers are built for `REAP_EVENTS` without recovery) | the same |
  | Metadata | `candidate/gadget.yaml` + `bpf/…programs.yaml` | + `candidate/gadget.diagnostic.yaml` + `bpf/…programs.diagnostic.yaml` |

  `SE_PRODUCT_NO_TEST_RUN` refuses to compile with recovery, PRCTL_ARM,
  live bootstrap, the abort injector, the deferred storage witness, the
  pending-receipt diagnostic or the fail-closed injectors, and without the
  reap events; reap events without recovery are refused outside the
  product object, and without credit at exit (its `held-stuck` witness is
  the only counter of a death lease left held on a DEAD charge, which the
  reaper otherwise sees as PENDING forever). Reap-event profiles without
  credit at exit (the `off` objects) are recovery builds for qualification
  only, never a product. `TestOpaqueRealVerdictCandidateCompileGuards` pins those
  guards and classifies every TC entrypoint of the source;
  `IG_ENFORCE_EXEC_PRODUCT_OBJECTS` runs `TestCandidateAttachSetObjects`
  and `TestSharedCandidateMergedMetadataObjects` on product objects (no
  SchedCLS program, no `se_rm_*`, no `se_pool_reap*`). The product object
  needs syscall programs that take spin locks (`opaque_real_reap`), so it
  needs kernel ≥ 5.14; stock Rocky 4.18 is not supported by it.
* **Transactional attach.** Every collection admitted by a native resource
  validator (and only those; ordinary gadgets are unchanged) is attached by
  `pkg/operators/ebpf/nativeattach`: in a fixed order (`nativeattach.Rank`:
  task_free first (the release and the exec capsule's death retire), then the
  `sched_process_exit` tp_btf, task_alloc, the `proc_ns_file`
  fexit (the K3 setns target, before the root barrier), movement/cgroup/other hooks, then
  decision hooks: bprm_execve fexit, fentry, creds_for_exec,
  bprm_check_security), all-or-nothing. Stop closes the links in exact
  reverse, so every "attached before" also holds as "detached after": the
  task_free programs detach last, the exit link before task_free (exit credit
  never runs without its task_free consumer), task_alloc before both. Any attach error
  closes this collection's links in reverse order before Start returns, and
  `E2BIG` is a typed `*nativeattach.ErrAttachCapacity{Target, Attached, Err}`
  naming the trampoline. Receipts are published only after every link is
  attached, and a missing receipt fails the transaction.
* **Reserve (hint).** Before attaching, the live links per trampoline are
  counted (`BPF_LINK_GET_NEXT_ID` plus link info). The family refuses with
  `ErrAttachCapacity` unless `K + R` links are free. The hint is not the
  authority; the attach and rollback are.
* **Automatic retry (default).** Every native family retries by default
  (`nativeattach.DefaultRetry`: 500ms doubling to a 30s cap, no attempt
  bound). A capacity refusal does not fail Start: Start blocks, retrying,
  until the family attaches or the gadget context is canceled. While it
  waits the family is NotReady, and each refusal is logged as a typed
  `ErrAttachCapacity` that names the target trampoline. Each attempt re-runs
  the hint and the whole transaction, and a refused attempt leaves no link or
  receipt, so there is never a partial hook set. Errors other than capacity
  (for example a failed link count) are returned at once. A family may
  install its own `nativeattach.Retry` under `operators.NativeAttachRetryKey`
  (`State` then receives every NotReady, Ready and a final non-capacity
  error), or `false` to opt out. `Retry.Budget` bounds the total time from
  the first attempt (0: no time bound).
* **The shared node retries outside the lifecycle lock, a bounded number of
  times.** The in-Start retry above runs inside the gadget's Start, so under
  an instance manager it holds the manager's lifecycle lock across every
  wait. The shared node therefore never retries there: `WithNodeEnforcer`
  sets `operators.NativeAttachRetryKey` to `false`, and admission refuses any
  other value. A capacity refusal fails that `StartGadget` at once (rolled
  back, nothing attached). `StartNode` then joins the host's teardown (the
  `stop` from `Run`), and only after that waits and calls `Run` again with a
  fresh `NodeEnforcer`. So the lock is free during every wait: a stop,
  replace or start on the same manager (for example the stop that frees the
  trampoline links) runs at once, and two attempts never coexist. Each retry
  repeats the full start (image load, collection load and verification),
  bounded by the retry budget. The retry (`sharedNodeAttachRetry`) allows at most 8 attempts, 500 ms doubling to a
  5 s cap, and no wait that would end past 30 s from the first attempt;
  `StartNode` refuses an unbounded retry before running anything. Canceling
  the `StartNode` context ends a wait at once. A failed teardown ends the
  retry, with no further attempt; `AttachState` then receives the refusal
  that the returned error wraps. While `StartNode` retries,
  `SharedNodeConfig.AttachState` (if set) receives every
  `*nativeattach.ErrAttachCapacity` (the host shows the node NotReady with
  it) and then nil once started; `Ready` itself is only reachable after
  `StartNode` returns. When the retry runs out or is canceled during a wait,
  nothing stays attached and `StartNode` returns `ErrSharedNodeNotReady`
  wrapping the last refusal; it never falls open. A cancel during a later
  attempt's `Run` returns that attempt's context error without the earlier
  refusal (still nothing attached). **Host contract:** `Run` may be called
  again for the same gadget ID after its `stop` returned nil. The host must
  not run two `StartNode` calls for the same gadget ID concurrently: `stop`
  targets the gadget ID, so a refused attempt's `stop` could tear down the
  other caller's live gadget. `stop` should be a no-op when its own
  `StartGadget` failed.
* **Link-based programs only.** Rollback closes bpf links only. A native
  family is therefore refused, before anything is attached and without
  retry, if an enabled program would attach without a bpf link or with side
  effects rollback cannot undo (kprobes/uprobes, tracepoints, perf events,
  socket filters, TC, sockmap programs, iterators). Admitted are LSM and
  fentry/fexit/tp_btf links, syscall commands and admitted recovery TEST_RUN
  programs, which covers the exec candidate family.
* **Readiness component.** In the native path each receipt's `Check` also
  verifies, by link ID, that the link still exists and references the same
  program. A missing or replaced link returns `*nativeattach.ErrNotReady`
  naming the target; a stale Ready is never reported. This is a component
  check of the product node's `Ready` (a failed receipt fails it with
  `ErrSharedNodeNotReady`); a qualification node's `Ready` stays unavailable.

## Accepted residuals: root anchor and mounts

<a id="root-anchor-rule-at-the-adoption-finish"></a>
**H1 root anchor and the root rule at the adoption finish.** Every path
fact is anchored to the binding's root, recorded by the kernel at the
adoption finish from the adopted init (its fs root: mount id, inode,
device, and its mount namespace); an exec whose root differs, or whose
`fs_struct` root changes while the pass's paths are read (a sibling thread
or `CLONE_FS` task calling `chroot`), has every path fact UNKNOWN
(`SE_PF_ROOT_MISMATCH`).

The finish records the anchor only if the init's root is the root of its
mount namespace (`real_owner_task_ns_root`): the root dentry is its mount's
root (`fs->root.dentry == fs->root.mnt->mnt_root`), and that mount is on the
stack of mounts on the namespace's absolute root (each mount on the walk is
mounted on its parent's root dentry, up to `mnt_ns->root`, at most 7
parent hops). That is the root a fresh task of the namespace gets
(`setns(2)`). An init that chrooted before the finish, into a subdirectory
or into another mount (an emptyDir, a bind mount), is refused with
`AdoptionRootNotNamespaceRoot` (Strict and Audit); so is a root the rule
cannot read or a deeper stack (fail closed). runc with `pivot_root` gives
one or two hops; the hop assumption is measured only there (see "Runtimes
measured" below): a runtime that stacks more would have its containers
refused, never adopted on a wrong root. Every
field is read once, from one `fs_struct` and one `mnt_namespace` pointer,
under RCU, and the anchor is the pair the rule checked. After the route is
published, the [root barrier](#root-barrier) denies a Strict task's chroot,
so a Strict init cannot leave the checked root between the finish and its
execs. This replaces the earlier accepted residual (a workload that chrooted
before Bind chose its own anchor), which relied on code before Bind being
trusted.

The finish also requires the init to be in the initial user namespace
(`real_owner_task_host_userns`: `real_cred->user_ns->ns.inum ==
PROC_USER_INIT_INO`, read once under RCU; unreadable refuses), else
`AdoptionUserNamespaceNotHost`, Strict and Audit. `unshare(CLONE_NEWUSER)`
alone changes neither the mount namespace nor the root, so the other
adoption checks pass; without this rule such a binding would be committed
for an init the host can no longer attest (every later lease check fails,
so the workload freezes its own policy revisions). After publication the
[root barrier](#root-barrier) denies a Strict task's `userns_create`; an
Audit task may still create one after the finish (not covered). By design
this refuses `hostUsers: false` pods, in Audit as in Strict (they were
adopted before this rule): inside a user namespace of its own a pod can
mount and `pivot_root`, so even its Audit facts would be unreliable.

Still accepted: a root lower on the same stack (a mount shadowed by another
mount on `/`). Building one needs `CAP_SYS_ADMIN`, and entering it needs a
descriptor of the shadowed mount. The rule does not compare the anchor with
the root user space attested (`{mnt_id, dev, ino}`): the namespace is
already the attested one (`init_mntns`), and its root is fixed without
`CAP_SYS_ADMIN`.

**Audit: a chroot after adoption blinds path facts (reported).** The root
barrier covers Strict bindings only. An Audit workload holding
`CAP_SYS_CHROOT` can chroot after adoption: its execs then have every path
fact UNKNOWN (in `facts_unknown`), never blocked. Such an exec is reported
`uncertain` only when a rule evaluates one of those facts; a rule that
reads no path fact (a UID-only rule) leaves `uncertain` unset. Each such pass is
counted node-wide (`SE_PF_ROOT_MISMATCH`, `FactHealth().RootMismatch`) and
per binding (`root_mismatches` in `se_binding_roots`, reported as
`SharedBindingStatus.RootMismatches` once `RootAnchored`; zeroed when the
finish records the anchor). It is a report, never a Fault.

The count is of evaluated exec passes, not execs (a `#!` script or a
binfmt_misc interpreter adds a pass), and at most one per pass. It also
counts every pass whose `fs_struct` sequence count was odd or changed while
its paths were read, with the root intact: any `chroot`, `chdir` or
`fchdir` by the exec'ing task or by a task sharing its `fs_struct` (a
sibling thread, a `CLONE_FS` child) racing the pass. Those passes have every
path fact UNKNOWN too (fail closed), so a nonzero count is not by itself
proof of a chroot: a workload whose threads change directory while another
thread execs can produce it.

**Runtimes measured.** The root rule, the user namespace rule, the
post-adoption probes and the Audit root mismatch report are measured with
runc using `pivot_root`, on Debian 13 (6.12) and Ubuntu 26.04 (7.0)
(`shared_product_anchor_root_attached_test.go`, helper image in
`gadgets/enforce_exec/test/anchor-root`). Not measured yet: crun, runc with
`no_pivot` (`MS_MOVE` then `chroot`), AL2023 and Bottlerocket. A runtime
whose container root breaks the hop assumption has its containers refused
(`AdoptionRootNotNamespaceRoot`), never adopted on a wrong root. Kata
(VM-isolated containers) is out of scope.

**Mount over a path after adoption (accepted residual).** The
anchor detects a root change; it does not prevent a mount. A mount over a
path inside the same root after adoption (for example over `/usr/bin`)
leaves the root's mount, inode, device and mount namespace unchanged, so
the anchor stays valid and path facts describe the mounted content.
Precondition: `CAP_SYS_ADMIN` over the container's mount namespace (a
privileged container, or one granted `CAP_SYS_ADMIN`). A new mount
namespace does not help the workload: it differs from the anchor, so every
path fact of its execs is UNKNOWN. Accepted for now: run enforced
containers without `CAP_SYS_ADMIN`. The [root barrier](#root-barrier) now
denies such a mount to a task of a Strict binding in its exact cgroup. It
does not cover Audit bindings, so this residual stays for them, and it does
not replace the workload seccomp contract.

## Shared-node live health: fail-closed rate witness and accepted G019 residuals

This section supersedes the earlier statements that nothing reads the
fail-closed rate witness at runtime.

**Fail-closed rate witness (G019/G025).** A live qualified node polls
`opaque_real_fail_closed_rates` and `opaque_real_attempts`
(`sharedLiveFailClosed`, `shared_fail_closed_health.go`) every
`SharedNodeConfig.FailClosedPollInterval` (default 5 s, bounded to
[100 ms, 30 s]) into a bounded ring that covers the 5 min window. Each sample
reads the rate cells before the attempts (BPF counts an attempt before its
failure). The runtime reporting rule of `fail_closed_rate.go` is applied
through `FailClosedProductRate`:

| State | Rule | Node health |
|---|---|---|
| Healthy | none of the below | - |
| Degraded (`ErrSharedFailClosedDegraded`) | any fail-closed refusal (Strict), unevaluated child (Audit), ADMISSION fault or root barrier fault within 60 s (threshold 0); clears after a quiet window | `Ready`, `Inspect` (binding `Fault`), qualified operator readiness |
| NotReady (`ErrSharedFailClosedNotReady`) | Total, ADMISSION or root barrier rate above 0.1% over 5 min (over the node's age while it is younger) | as Degraded |
| Unknown (wraps NotReady) | unreadable witness, a counter moving backwards, or counts `FailClosedProductRate` refuses (ENTRY + ADMISSION + Total above the attempts); sticky until node teardown. A poller with no sample for 3 intervals is Unknown while stalled | as Degraded, and the `StopNode` result |

ENTRY [11] and ADMISSION [12] are outside Total; the denominator of Total is
the attempts minus ENTRY minus ADMISSION, and every rate is per attempt.
ENTRY never degrades. The root barrier class (`FailClosedRootBarrier`,
`root_barrier_faults`, both cells) is outside Total too and degrades by its
own rate per attempt; a barrier fault is judged on a root or mount operation,
not on an attempt, so with no attempt in the window each fault counts as a
whole attempt. A gated product object must carry the barrier's fault counter,
or startup is refused. A window's attempts start one sample before its base
sample, so an attempt counted before the base read whose failure lands after
it (a fork's target re-admission) never reads as an inconsistent witness; the
rate is diluted by at most one interval per window. `NodeEnforcer.FailClosedHealth`
reports the state, both window verdicts and the counters since node start.
Only a product object served by its own product publisher is gated (it must
carry the 13-cell witness with `opaque_real_attempts`, or startup is
refused). An object behind a qualification publisher override (the bootstrap
publisher, whose untracked tasks are refused by design) is reported only, and
a legacy 11-cell witness has no denominator: its failures are reported and its
state is Unknown, never a node health input. A refusal rate is never a teardown
failure; only a sticky Unknown is. A qualification node's
`NodeEnforcer.Ready` still returns `ErrSharedNativeUnavailable`.

Class [9] (GAP) counts only the interpreter continuation's refusals (G019
gap 4, H1): `REAL_OWNER_RATE_GAP` is incremented at the one continuation
refusal site (`real_owner_continue_refuse`), with its reason in
`opaque_real_interp_stats`. A later pass refused for a terminal fault before
any continuation counts QUALIFY [6] or PENDING [7], as a first pass does,
never also GAP. Migration relabel (gap 5) is a binding status
(`MigrationOutUnenforced`), never a counted refusal. The G019 gaps 1-3
refusals land in CONSTRUCT [5], QUALIFY [6] and OPEN_PARENT [8], not in
GAP.

**Ancestor membership is node-wide (accepted residual, G020 re-review).** The
ancestor walk ends complete at the workload's edge: the first parent without a
TASK in `se_opaque_keys`. That map holds the TASKs of every binding, so a task
of ANOTHER enforced binding counts as a member and the walk continues through
it; its executable must then be reachable from this binding's anchored root,
else the whole ancestor fact is UNKNOWN. Over-inclusion therefore needs both a
root shared by the two bindings and a cross-binding parent, which only cgroup
migration produces (the migration relabel residual below). Scoping membership
to the pass's binding would need the TASK's lease/open per ancestor (its scope
lives only in the TASK payload), too heavy for the walk.

**Gap 5, migration relabel (accepted residual, D1/U3).** A TASK-carrying task
moved out of a Strict binding's cgroup into an unrouted cgroup is not
enforced there: admission follows the current cgroup and the migration is not
relabelled. Every published Strict binding reports
`SharedBindingStatus.MigrationOutUnenforced` until the gap is closed. The
label is a status, never a `Fault`. The live mode switch has the same scope:
a task that left an Audit route's cgroup is not counted by the class-change
census, so Audit → Strict can commit while it runs (K3, "Known limits").
Admission's refusal of privileged and
cgroup-writable pods (U3) narrows who can migrate.

**Gap 6, reload class (accepted).** A route's execution class is frozen at
its first publication, and in-flight execs carry it (the frozen-class
ADMISSION check). A revision that changes the class (Audit to Strict or
back) is refused, terminal, with `ErrSharedClassChange` (wrapping
`ErrSharedNativeUnavailable`). `BindingSession.Publish` refuses it before
any command. The product publisher also names a kernel-refused revise whose
route holds another class. The binding keeps its last-good route. A class
change needs a new binding. Withdrawal is terminal for the cgroup (D5), so
that means a new container bound with the new class.
`TestSharedNodeClassChangeRefusedAttached` (M4 environment:
`IG_SHARED_M4_OBJECT`, `IG_SHARED_M4_CGROUP_ROOT`,
`IG_SHARED_M4_HANDLER_SYMBOL`) asserts the refusal on the isolated VM. It
checks both the Go path and the kernel path. After each refusal it checks
last-good, that no policy object leaks, that the witness is unchanged, and
that a same-class revision commits. A live switch is the exception: a
revision with `SharedBindingPolicy.AllowClassChange` on a node that
advertises it ("Live mode switch: Go API") sends the class-change flag.
The pinned product images advertise it; an older product image without
the annotation keeps this refusal.
