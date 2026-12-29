# iOS 27 / iPhone18,1 (24A446) offset bring-up

This note records how the iOS 27 offset table in
[`Cyanide/kexploit/offsets.m`](../kexploit/offsets.m) was derived, and
how to verify it on a real device before trusting any write path.

## Why the iOS 26 table cannot be reused

The A19 / A19 Pro kernel is a different `struct thread` layout, not a scaled
version of A18:

| field | iOS 26 (A18/M4) | iOS 27 (A19) |
| --- | --- | --- |
| `off_thread_t_tro` | `0x3f0` | `0x420` |
| `off_thread_ctid` | `0x4b0` | `0x4f8` |
| `off_thread_ast` | `0x414` | `0x43c` |
| `off_thread_mach_exc_info_code` | `0x3a0` | `0x3c8` |
| `off_task_task_exc_guard` | `0x604` | `0x614` |

`task_exc_guard` is the dangerous one: RemoteCall writes it on launchd, so an
inherited `0x604` would corrupt a neighbouring qword instead of the guard
flags. Every value in the new branch therefore comes from disassembly of the
exact kernelcache, not from the older table.

## Derivation method

All values were read out of the fileset kernelcache extracted from the
`iPhone18,1` 27.0.1 (24A446) IPSW:

- raw kernelcache SHA-256
  `349c4692a6a85df0d396681f28d2d48dc04b95c6d60df0f94d84501e3d0c57e3`
- `__TEXT_EXEC` at `0xfffffe000ab44000` (matches the Terminus profile)

For each field the disassembler was pointed at the function that uses it, and
the offset was read from the load/store immediate. Instruction-level evidence
for the highest-risk fields:

```
task_exc_guard = 0x614
  0xfffffe000ac9eacc  ldr  w8,  [x0, #0x614]
  0xfffffe000ac9ead8  tbnz w8,  #0      ; TASK_EXC_GUARD_MP_CORPSE
  0xfffffe000ac9eaec  tbz  w8,  #1      ; TASK_EXC_GUARD_MP_FATAL
  0xfffffe000ac9eb44  tbnz w23, #3      ; TASK_EXC_GUARD_MP_DELIVER

thread_t_tro = 0x420
  0xfffffe000ac4b068  ldr  x1, [x0, #0x420]     ; get_thread_ro
  0xfffffe000ac4b0cc  ldr  x8, [x1]             ; validate tro_owner

thread_ctid = 0x4f8
  0xfffffe000b0f95b4  ldr  w9, [x19, #0x4f8]    ; tpidr_el1 self ctid

thread_ast = 0x43c
  0xfffffe000ac23884  add  x9, x19, #0x43c
  0xfffffe000ac2388c  ldset w10, w9, [x9]       ; AST_GUARD = 0x1000

thread_control_port = 0x458
  0xfffffe000abc8664  str  x17, [x19, #0x458]   ; type-13 thread port

thread_mutex_lck_mtx_data = 0x448
  0xfffffe000abc871c  add  x9, x19, #0x448

thread_mach_exc_os_reason/type/code/subcode = 0x3c0/0x3c4/0x3c8/0x3d0
  0xfffffe000ac23828  str  w25, [x19, #0x3c0]
  0xfffffe000ac2382c  str  w24, [x19, #0x3c4]
  0xfffffe000ac23830  str  x23, [x19, #0x3c8]
  0xfffffe000ac23834  str  x22, [x19, #0x3d0]

thread_size = 0x5e0
  0xfffffe000ac4b22c  add  x0, x0, #0x5e0
```

`proc_ro_p_ucred = 0x28` is pinned by two accessors that read
`proc->p_ro` and then `p_ro->ucred`:

```
  0xfffffe000affd3dc  ldr  x8, [x0, #0x18]
  0xfffffe000affd3e0  ldr  x0, [x8, #0x28]
  0xfffffe000affd54c  ldr  x8, [x0, #0x18]
  0xfffffe000affd550  ldr  x0, [x8, #0x28]
```

Terminus's sibling 24A94425 table uses `+0x30` there; this kernel does not, so
the value was not copied across.

## Fields deliberately left at zero

`off_thread_machine_upcb` and `off_thread_machine_contextdata` are set to `0`
for this build. The A19 kernel reaches the machine state through the
authenticated state pointer instead, and no code path in this app needs the
raw `upcb` value. Writing a guessed offset would be worse than leaving it
unset, because callers guard on `0`.

## Proc discovery on the Terminus path

`proc_self()` originally only knew one way to find our own proc: follow
`rwSocketPcb -> inpcb -> socket -> so_background_thread -> thread_ro`.
`rwSocketPcb` is set by the DarkSword chain
(`kexploit_opa334.m`, `rwSocketPcb = inpListNextPointer`), and **the iOS 27
Terminus path never runs that chain**, so on 27.0.1 the socket walk returns 0
and every proc/task-dependent feature silently degrades.

That gap is now closed with a second, socket-independent route: the profile
pins `allproc`, and `kutils_proc_from_allproc()` walks it for our pid. The
anchor comes straight from the `proc_iterate` code site:

```
0xfffffe000b0f964c  adrp x8, #0xfffffe000b79c000
0xfffffe000b0f9650  ldr  x25, [x8, #0x840]      ; allproc list head
```

so `off_allproc_static = 0xfffffe000b79c840`, relocated at runtime by
`g_kernel_slide`. `proc_self()` tries the socket route first and falls back to
the allproc route, which keeps every existing build working unchanged.

## Read-only self-check

`kexploit_log_offset_profile()` in
[`Cyanide/kexploit/kexploit_opa334.m`](../kexploit/kexploit_opa334.m)
now runs a read-only verification of the table once a KRW session is live. It
never writes and never repairs: a failure is logged and the function returns
non-zero. `kexploit_opa334()` turns that into a hard gate — if the self-check
fails, activation returns `-1` before any write path is reachable, so a wrong
table stops the session instead of corrupting kernel memory.

Checks performed (each printed as `[OFFCHK] PASS` or `[OFFCHK] FAIL`):

1. `proc_self` / `task_self` resolve to kernel pointers (proves the
   `thread_ro` chain and `proc_ro -> task`).
2. `proc->p_pid` reads back this process's pid.
3. `proc->p_name` reads back this process's name.
4. `proc_ro->pr_task` equals the resolved task.
5. `proc_ro->ucred -> cr_label` is a kernel pointer.
6. `task->itk_space` and `task->map` are kernel pointers.
7. The thread list head is reachable and its `t_tro` owner round-trips,
   reported as either the `base` or `embedded-node` convention so a mismatch
   is visible rather than silent.
8. `thread->ctid` is plausible, `thread->ast` and
   `thread->mach_exc_info.exception_type` stay inside their reserved halves.
9. `task->task_exc_guard` reads back as a plausible guard bitmask (the check
   that would have caught an inherited `0x604`).
10. `proc_find(getpid())` returns the same proc as the `thread_ro` chain,
    which validates `allproc` and `proc_pid_hash_link`.

## On-device verification procedure

1. Install the build and open SemiJB27.
2. Tap activate. Terminus resolves KASLR and brings up the ANE primitive.
3. `offsets_init()` then fills the table and the self-check runs. Read the log:
   every line must be `[OFFCHK] PASS` and the summary must read
   `0 failure(s)`.
4. Only after that should any tool that writes kernel memory be used
   (RemoteCall / tweak injection / the 3-App-Limit helper).
5. If any check fails, stop and reboot. The log names the failing field, which
   is the only thing needed to correct the table.

## Remaining risk

The offsets for `inpcb`/`socket`, `vnode`/`mount`/`namecache`, `vm_map`,
`ipc_space` and `arm_saved_state` were carried over from the iOS 26 table
because those structures did not change size between the builds that were
compared, and no A19-specific code site was found that contradicted them.
They are the least-verified part of the table. The self-check covers the
proc/task/thread core; a tool that touches vnode or socket state should be
exercised on a throwaway boot before it is relied on.
