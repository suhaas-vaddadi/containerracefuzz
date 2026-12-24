/* SPDX-License-Identifier: GPL-2.0 */
/*
 * crfuzz_gate: a sched_ext scheduler that tracks each run's process tree
 * (whatever cgroup or namespace it moves to): it counts the tree's runnable,
 * waking, and uninterruptible-I/O tasks (`busy`), holds them all on HOLD_DSQ
 * while the run is gated, names each process by its place in the creation
 * tree, and supports deterministic virtual-clock / timed-wait control.
 */
#include <scx/common.bpf.h>

char _license[] SEC("license") = "GPL";

#define HOLD_DSQ		0x0c4f
#define RUN_DSQ			0x0c50	/* not SCX_DSQ_GLOBAL: until that is empty the kernel never calls dispatch */
#define MAX_RUNS		1024
#define MAX_PROCS		65536
#define MAX_DEPTH		16
#define SCHED_EXT_POLICY	7
#define PF_USER_WORKER		0x4000
#define TIF_SIGPENDING_ARM64	1UL
#define JOBCTL_STOP_PENDING	(1UL << 17)
#define JOBCTL_TRAP_FREEZE	(1UL << 23)
#define NR_READ_ARM64		63
#define NR_FUTEX_ARM64		98
#define NR_CLOCK_GETTIME_ARM64	113
#define NR_GETTIMEOFDAY_ARM64	169
#define NSEC_PER_SEC		1000000000ULL
#define FUTEX_CMD_MASK		(~0x180U)
#define FUTEX_PRIVATE_FLAG	0x80
#define PAGE_OFFSET_BITS	0xfff
#define AT_IGNORE_TAG		1
#define AT_SYSINFO_EHDR_TAG	33
#define WAKE_FUTEX		1
#define WAKE_SIGNAL		2

/*
 * `run.state` packs `busy` (biased by BUSY_BIAS in the low BUSY_BITS bits so a
 * transient negative dip cannot borrow from the epoch) and a monotonic wakeup
 * epoch in the upper bits. Updated with one atomic add so userspace reads both
 * without tearing. Pure TASK_UNINTERRUPTIBLE (0x0002) tasks keep `busy`
 * elevated until they become runnable or exit, preventing disk/journal I/O
 * latency from making a frontier or virtual clock appear quiet mid-syscall.
 */
#define RUN_ABI_VERSION		3
#define BUSY_BITS		24
#define BUSY_BIAS		(1ULL << (BUSY_BITS - 1))
#define EPOCH_STEP		(1ULL << BUSY_BITS)

UEI_DEFINE(uei);

/* Userspace only reads and deletes these: every write is a program's. */
struct run {
	u32 owner;	/* the crfuzz that made it; dead: the run is stale */
	u32 gated;
	u32 escaped;	/* 0=ok, 1=sched/procs, 3=exec/vdso, 4=futex, 5=hrtimer, 6=ringbuf, 7=ejected, 8=clock */
	u32 version;	/* RUN_ABI_VERSION; kept at offset 12 to detect stale daemons */
	u64 state;	/* (epoch << BUSY_BITS) | (BUSY_BIAS + busy) */
	u32 escape_info;/* diagnostic tid/tgid/kind for first escape */
	s32 reads;	/* clock reads that `save_regs` saw enter and `clock_read` not end */
	u64 clock[3];	/* virtual now, in ns: CLK_MONO, CLK_REAL, CLK_CPU */
};

enum { CLK_MONO, CLK_REAL, CLK_CPU };

/* Key: the run's id, from new_run. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_RUNS);
	__type(key, u32);
	__type(value, struct run);
} runs SEC(".maps");

u32 run_seq;

/*
 * A process of a run's tree. Its name is its path from the root: the
 * idx[0]-th process the root forked, that one's idx[1]-th, and so on.
 * depth > MAX_DEPTH: too deep to name.
 */
struct proc {
	u32 run;
	u32 kids;	/* processes it has forked */
	u32 depth;
	u32 idx[MAX_DEPTH];
	u32 tasks;	/* not yet freed */
};

/*
 * Key: tgid. Membership is per process, so threads the kernel makes without
 * a fork event (io_uring workers) are in.
 */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_PROCS);
	__type(key, u32);
	__type(value, struct proc);
} procs SEC(".maps");

/* A task's user pc, stack and frame pointers at its latest syscall. */
struct user_regs {
	u64 pc;
	u64 sp;
	u64 fp;
	u32 tgid;
	u32 pad;
};

/* Key tid. Never cleaned: LRU evicts dead tids. */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 16384);
	__type(key, u32);
	__type(value, struct user_regs);
} sys_regs SEC(".maps");

/* What the syscall programs are run on. */
struct run_arg {
	u32 run;
	u32 on;
};

/* Per-run wake ringbuf (futex wakes & caught signals to virtual sleepers). */
struct wake_event {
	u32 kind;	/* WAKE_FUTEX or WAKE_SIGNAL */
	u32 tgid;
	u32 tid;
	u32 nr;		/* nr_wake or signal number */
	u64 uaddr;
	u32 bitset;
	u32 pad;
};

struct wake_rb_inner {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 64 * 1024);
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH_OF_MAPS);
	__uint(max_entries, MAX_RUNS);
	__type(key, u32);
	__array(values, struct wake_rb_inner);
} wake_rbs SEC(".maps");

struct run_tid_key {
	u32 run;
	u32 tid;
};

/*
 * A futex that processes share has another address in each: tgid 0 and the offset
 * in its page. Waking a wait on another futex with the same one is allowed.
 */
struct futex_watch_key {
	u32 run;
	u32 tgid;
	u64 uaddr;
};

/* Tasks in a timed wait on a futex that processes share: also one outside the tree may wake them. */
s32 shared_waiters;

struct futex_watch_val {
	u32 waiters;
	u32 wake_seq;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_PROCS);
	__type(key, struct futex_watch_key);
	__type(value, struct futex_watch_val);
} watched_futex SEC(".maps");

struct futex_entry {
	u64 uaddr;
	u32 tgid;
	u32 start_seq;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_PROCS);
	__type(key, struct run_tid_key);
	__type(value, struct futex_entry);
} futex_entry_seq SEC(".maps");

struct vsleep_key {
	u32 run;
	u32 tgid;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_PROCS);
	__type(key, struct vsleep_key);
	__type(value, u32);
} vsleep_tgid SEC(".maps");

/* Key: tid currently holding `busy` elevated in runs[val].state while off its runqueue. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_PROCS);
	__type(key, u32);
	__type(value, u32);
} unint_tasks SEC(".maps");

struct clock_arg {
	u32 run;
	u32 pad;
	u64 clock[3];
};

struct vsleep_arg {
	u32 run;
	u32 tgid;
	s32 delta;
	u32 tid;
};

static void mark_escaped(struct run *r, u32 code, u32 info)
{
	if (r && !r->escaped) {
		r->escaped = code;
		r->escape_info = info;
	}
}

static __always_inline struct futex_watch_key watch_key(u32 run, u32 tgid, u64 uaddr, u32 op)
{
	bool shared = !(op & FUTEX_PRIVATE_FLAG);

	return (struct futex_watch_key) {
		.run = run,
		.tgid = shared ? 0 : tgid,
		.uaddr = shared ? uaddr & PAGE_OFFSET_BITS : uaddr,
	};
}

static struct run *run_of(struct task_struct *p)
{
	u32 tgid = p->tgid;
	struct proc *pr = bpf_map_lookup_elem(&procs, &tgid);

	return pr ? bpf_map_lookup_elem(&runs, &pr->run) : NULL;
}

static void busy(struct task_struct *p, s64 by)
{
	struct run *r = run_of(p);

	if (r)
		__sync_fetch_and_add(&r->state,
				     by > 0 ? EPOCH_STEP + (u64)by : (u64)by);
}

static bool clear_unint(u32 tid, bool dec_busy)
{
	u32 *runp = bpf_map_lookup_elem(&unint_tasks, &tid);

	if (!runp)
		return false;
	u32 run = *runp;

	if (bpf_map_delete_elem(&unint_tasks, &tid) != 0)
		return false;
	if (dec_busy) {
		struct run *r = bpf_map_lookup_elem(&runs, &run);

		if (r)
			__sync_fetch_and_add(&r->state, (u64)-1);
	}
	return true;
}

static void drop_futex_entry(u32 run, u32 tid)
{
	struct run_tid_key fsk = { .run = run, .tid = tid };
	struct futex_entry *fe = bpf_map_lookup_elem(&futex_entry_seq, &fsk);

	if (!fe)
		return;
	struct futex_watch_key oldk = {
		.run = run,
		.tgid = fe->tgid,
		.uaddr = fe->uaddr,
	};

	/* Tie every waiter decrement 1-to-1 to winning deletion of futex_entry_seq. */
	if (bpf_map_delete_elem(&futex_entry_seq, &fsk) == 0) {
		struct futex_watch_val *ows = bpf_map_lookup_elem(&watched_futex, &oldk);

		if (ows)
			__sync_fetch_and_add(&ows->waiters, -1);
		if (!oldk.tgid)
			__sync_fetch_and_add(&shared_waiters, -1);
	}
}

/*
 * `busy` counts a task from the moment something starts to wake it until it
 * is off its runqueue again (and stays elevated across pure TASK_UNINTERRUPTIBLE
 * sleeps so synchronous disk/journal I/O never looks quiet, and while a change of
 * class, priority or affinity re-enqueues a running task). runnable/quiescent
 * alone would miss a wakeup in flight: sched_waking fires in the waker,
 * sched_wakeup once the wakee is on its runqueue, covering that gap.
 */
void BPF_STRUCT_OPS(crfuzz_gate_runnable, struct task_struct *p, u64 enq_flags)
{
	struct run *r = run_of(p);

	if (clear_unint(p->pid, false)) {
		/* Task already kept busy +1 while in unint_tasks: advance epoch only. */
		if (r)
			__sync_fetch_and_add(&r->state, EPOCH_STEP);
		return;
	}
	if (r)
		__sync_fetch_and_add(&r->state, EPOCH_STEP + 1);
}

void BPF_STRUCT_OPS(crfuzz_gate_quiescent, struct task_struct *p, u64 deq_flags)
{
	u32 tgid = p->tgid;
	struct proc *pr = bpf_map_lookup_elem(&procs, &tgid);
	struct run *r = pr ? bpf_map_lookup_elem(&runs, &pr->run) : NULL;
	struct task_struct *t = p;	/* the bitfield macro has a `p` of its own */

	if (!r)
		return;
	/*
	 * Pure TASK_UNINTERRUPTIBLE (0x2): excludes TASK_KILLABLE (0x102, used by
	 * seccomp WAIT_KILLABLE_RECV), TASK_DEAD (0x80), and TASK_IDLE (0x402).
	 * A killable wait for a page of a file is I/O too. TASK_RUNNING (0) is no
	 * sleep: the task is put back at once, or leaves SCHED_EXT (disable).
	 */
	if (p->__state == 0 || p->__state == 0x0002 ||
	    (p->__state == 0x0102 && BPF_CORE_READ_BITFIELD(t, in_iowait))) {
		u32 tid = p->pid;
		u32 run = pr->run;

		if (bpf_map_update_elem(&unint_tasks, &tid, &run, BPF_NOEXIST) == 0)
			return;
		mark_escaped(r, 1, tid);
	}
	__sync_fetch_and_add(&r->state, (u64)-1);
}

void BPF_STRUCT_OPS(crfuzz_gate_disable, struct task_struct *p)
{
	clear_unint(p->pid, true);
}

SEC("tp_btf/sched_waking")
int BPF_PROG(waking, struct task_struct *p)
{
	busy(p, 1);
	return 0;
}

SEC("tp_btf/sched_wakeup")
int BPF_PROG(woken, struct task_struct *p)
{
	busy(p, -1);
	return 0;
}

/*
 * A process forked in a run's tree joins it, before it first runs, named
 * after its parent. A thread's process is already in.
 */
SEC("tp_btf/sched_process_fork")
int BPF_PROG(forked, struct task_struct *parent, struct task_struct *child)
{
	u32 ptgid = parent->tgid, tgid = child->tgid, depth;
	struct proc *pp, *cp;
	struct run *r;

	pp = bpf_map_lookup_elem(&procs, &ptgid);
	if (!pp)
		return 0;
	if (child->pid != tgid) {
		__sync_fetch_and_add(&pp->tasks, 1);
		return 0;
	}
	/* The parent's run and path, then our own step. */
	if (bpf_map_update_elem(&procs, &tgid, pp, BPF_ANY) ||
	    !(cp = bpf_map_lookup_elem(&procs, &tgid))) {
		/* Table full: the child runs untracked. */
		r = bpf_map_lookup_elem(&runs, &pp->run);
		mark_escaped(r, 1, tgid);
		return 0;
	}
	depth = cp->depth;
	if (depth < MAX_DEPTH)
		cp->idx[depth] = __sync_fetch_and_add(&pp->kids, 1);
	cp->depth = depth + 1;
	cp->kids = 0;
	cp->tasks = 1;
	return 0;
}

/*
 * A task is freed after it last left its CPU, so with its last task's a process
 * is off the count. Its leader alone may be freed while a thread still exits.
 */
/* ponytail: a tgid reused before its old owner's RCU-delayed free loses its entry. */
SEC("tp_btf/sched_process_free")
int BPF_PROG(freed, struct task_struct *p)
{
	u32 tgid = p->tgid;
	struct proc *pr = bpf_map_lookup_elem(&procs, &tgid);

	clear_unint(p->pid, true);
	if (!pr)
		return 0;
	drop_futex_entry(pr->run, p->pid);
	/* The kernel makes io_uring workers without a fork event. */
	if (!(p->flags & PF_USER_WORKER) && __sync_fetch_and_add(&pr->tasks, -1) == 1)
		bpf_map_delete_elem(&procs, &tgid);
	return 0;
}

/*
 * Runs in the trapping task before seccomp notifies (sys_enter fires only
 * after the release). Saves where to start the unwind; on
 * timed futex waits, registers watched_futex before seccomp notifies
 * so concurrent FUTEX_WAKEs bump wake_seq and emit WAKE_FUTEX without loss.
 */
SEC("kprobe/__secure_computing")
int BPF_KPROBE(save_regs)
{
	struct task_struct *p = bpf_get_current_task_btf();
	u32 tgid = p->tgid, tid = p->pid;
	struct proc *pr = bpf_map_lookup_elem(&procs, &tgid);
	struct user_regs u = {};
	struct pt_regs *regs;
	struct run *r;
	u64 nr;

	if (!pr)
		return 0;
	regs = (struct pt_regs *)bpf_task_pt_regs(p);
	nr = BPF_CORE_READ(regs, syscallno);
	/* Half of all syscalls, and never held or parked: nobody asks for their regs. */
	if (nr == NR_READ_ARM64 && p->policy == SCHED_EXT_POLICY)
		return 0;
	if ((nr == NR_CLOCK_GETTIME_ARM64 || nr == NR_GETTIMEOFDAY_ARM64) && p->policy == SCHED_EXT_POLICY) {
		r = bpf_map_lookup_elem(&runs, &pr->run);
		if (r)
			__sync_fetch_and_add(&r->reads, 1);
		return 0;
	}
	/* Clean any abandoned timed-futex entry (e.g. syscall restarted before NOTIF_RECV). */
	drop_futex_entry(pr->run, tid);
	r = bpf_map_lookup_elem(&runs, &pr->run);
	if (!r)
		return 0;
	if (p->policy != SCHED_EXT_POLICY) {
		mark_escaped(r, 1, tid);
		return 0;
	}
	u.pc = PT_REGS_IP_CORE(regs);
	u.sp = PT_REGS_SP_CORE(regs);
	u.fp = PT_REGS_FP_CORE(regs);
	u.tgid = tgid;
	bpf_map_update_elem(&sys_regs, &tid, &u, BPF_ANY);

	if (nr == NR_FUTEX_ARM64) {
		u32 op = (u32)BPF_CORE_READ(regs, regs[1]);
		u32 cmd = op & FUTEX_CMD_MASK;
		u64 timeout = BPF_CORE_READ(regs, regs[3]);

		if ((cmd == 0 || cmd == 9) && timeout != 0) {
			struct run_tid_key fsk = { .run = pr->run, .tid = tid };
			struct futex_watch_key fk = watch_key(pr->run, tgid, BPF_CORE_READ(regs, regs[0]), op);
			struct futex_watch_val *ws;
			struct futex_entry ent;

			ws = bpf_map_lookup_elem(&watched_futex, &fk);
			if (!ws) {
				struct futex_watch_val zero = {};

				bpf_map_update_elem(&watched_futex, &fk, &zero, BPF_NOEXIST);
				ws = bpf_map_lookup_elem(&watched_futex, &fk);
				if (!ws) {
					mark_escaped(r, 4, tid);
					return 0;
				}
			}
			/* Increment waiters BEFORE snapshotting wake_seq so no concurrent wake is missed. */
			__sync_fetch_and_add(&ws->waiters, 1);
			ent.uaddr = fk.uaddr;
			ent.tgid = fk.tgid;
			ent.start_seq = __sync_fetch_and_add(&ws->wake_seq, 0);
			if (!fk.tgid)
				__sync_fetch_and_add(&shared_waiters, 1);
			if (bpf_map_update_elem(&futex_entry_seq, &fsk, &ent, BPF_ANY)) {
				if (!fk.tgid)
					__sync_fetch_and_add(&shared_waiters, -1);
				__sync_fetch_and_add(&ws->waiters, -1);
				mark_escaped(r, 4, tid);
				return 0;
			}
		}
	}
	return 0;
}

/*
 * Strip AT_SYSINFO_EHDR from every exec'd tree process so Go/glibc/musl fall
 * back from vDSO clock_gettime to SVC, where `clock_read` serves virtual time.
 */
SEC("tp_btf/sched_process_exec")
int BPF_PROG(execed, struct task_struct *p, pid_t old_pid, struct linux_binprm *bprm)
{
	u32 tgid = p->tgid;
	struct proc *pr = bpf_map_lookup_elem(&procs, &tgid);
	struct pt_regs *regs;
	struct run *r;
	u64 sp, argc = 0, ptr;
	u64 pair[2] = {};
	u64 ign[2] = { AT_IGNORE_TAG, 0 };
	u32 i;

	if (!pr)
		return 0;
	r = bpf_map_lookup_elem(&runs, &pr->run);
	if (!r)
		return 0;
	regs = (struct pt_regs *)bpf_task_pt_regs(p);
	sp = PT_REGS_SP_CORE(regs);
	/* Another count: not a stack of 64-bit words. */
	if (bpf_probe_read_user(&argc, sizeof(argc), (void *)sp) || argc != bprm->argc) {
		mark_escaped(r, 3, tgid);
		return 0;
	}
	/* Behind argc, the arguments and the variables, each list with its NULL. */
	ptr = sp + 8 * (argc + bprm->envc + 3);
	bpf_for(i, 0, 64) {
		if (bpf_probe_read_user(pair, sizeof(pair), (void *)ptr)) {
			mark_escaped(r, 3, tgid);
			return 0;
		}
		if (pair[0] == 0)
			return 0;
		if (pair[0] == AT_SYSINFO_EHDR_TAG) {
			if (bpf_probe_write_user((void *)ptr, ign, sizeof(ign)))
				mark_escaped(r, 3, tgid);
			return 0;
		}
		ptr += 16;
	}
	mark_escaped(r, 3, tgid);
	return 0;
}

/*
 * A syscall of a task with a filter ends, also one that the filter refused. Over the real time that a clock read has
 * just written put the run's. An error stays the kernel's. Of a call that is skipped `reads` tells.
 * Not kretsyscall: of that the kernel has 2 per CPU for all tasks, and a thread preempted in the call keeps one.
 */
SEC("kprobe/syscall_trace_exit")
int BPF_KPROBE(clock_read, struct pt_regs *regs)
{
	struct task_struct *p = bpf_get_current_task_btf();
	int nr = BPF_CORE_READ(regs, syscallno);	/* x8 is the program's again after a sigreturn */
	u64 now[2], t;
	u32 id, clk = CLK_CPU;
	struct run *r;
	void *to;

	if (nr != NR_CLOCK_GETTIME_ARM64 && nr != NR_GETTIMEOFDAY_ARM64)
		return 0;
	r = run_of(p);
	/* Without the filter (audit leads here too) `save_regs` does not count it, and its waits are real too. */
	if (!r || !p->seccomp.mode)
		return 0;
	__sync_fetch_and_add(&r->reads, -1);
	id = PT_REGS_PARM1_CORE_SYSCALL(regs);
	to = (void *)(nr == NR_CLOCK_GETTIME_ARM64 ? PT_REGS_PARM2_CORE_SYSCALL(regs) : PT_REGS_PARM1_CORE_SYSCALL(regs));
	if (PT_REGS_RC_CORE(regs) || !to)
		return 0;
	if (nr == NR_GETTIMEOFDAY_ARM64 || id == 0 || id == 5 || id == 8 || id == 11)	/* REALTIME, _COARSE, _ALARM, TAI */
		clk = CLK_REAL;
	else if (id == 1 || id == 4 || id == 6 || id == 7 || id == 9)	/* MONOTONIC, _RAW, _COARSE, BOOTTIME, _ALARM */
		clk = CLK_MONO;
	t = r->clock[clk];
	now[0] = t / NSEC_PER_SEC;
	now[1] = t % NSEC_PER_SEC / (nr == NR_GETTIMEOFDAY_ARM64 ? 1000 : 1);
	if (bpf_probe_write_user(to, now, sizeof(now)))
		mark_escaped(r, 8, p->pid);
	return 0;
}

static __always_inline void emit_futex_wake(u32 run, u32 tgid, u64 uaddr, u32 op, u32 nr, u32 bitset)
{
	struct futex_watch_key fk = watch_key(run, tgid, uaddr, op);
	struct futex_watch_val *ws = bpf_map_lookup_elem(&watched_futex, &fk);
	struct wake_event ev = {
		.kind = WAKE_FUTEX,
		.tgid = fk.tgid,
		.tid = 0,
		.nr = fk.tgid ? nr : ~0U,	/* the others may wait on another futex */
		.uaddr = fk.uaddr,
		.bitset = bitset,
	};
	void *rb;

	if (!ws || __sync_fetch_and_add(&ws->waiters, 0) == 0)
		return;
	__sync_fetch_and_add(&ws->wake_seq, 1);
	rb = bpf_map_lookup_elem(&wake_rbs, &run);
	if (rb && bpf_ringbuf_output(rb, &ev, sizeof(ev), 0) != 0)
		mark_escaped(bpf_map_lookup_elem(&runs, &run), 6, WAKE_FUTEX);
}

struct futex_call {
	u64 uaddr, uaddr2;
	u32 op, val, val2, val3, tgid;
};

static __always_inline void wake_run(u32 run, struct futex_call *c)
{
	u32 cmd = c->op & FUTEX_CMD_MASK;

	if (cmd == 3 || cmd == 4) {
		/* FUTEX_REQUEUE / FUTEX_CMP_REQUEUE: wake all potentially requeued virtual waiters on uaddr. */
		u64 total = (u64)c->val + (u64)c->val2;

		emit_futex_wake(run, c->tgid, c->uaddr, c->op, total > 0xffffffffULL ? 0xffffffffU : (u32)total, ~0U);
		return;
	}
	emit_futex_wake(run, c->tgid, c->uaddr, c->op, c->val, cmd == 10 ? c->val3 : ~0U);
	if (cmd == 5)
		emit_futex_wake(run, c->tgid, c->uaddr2, c->op, c->val2, ~0U);
}

static long wake_each(struct bpf_map *map, u32 *id, struct run *r, struct futex_call *c)
{
	wake_run(*id, c);
	return 0;
}

SEC("fexit/do_futex")
int BPF_PROG(futex_waker, u32 *uaddr, int op, u32 val, void *timeout, u32 *uaddr2, u32 val2, u32 val3, long ret)
{
	u32 cmd = (u32)op & FUTEX_CMD_MASK;
	struct futex_call c = {
		.uaddr = (u64)uaddr, .uaddr2 = (u64)uaddr2,
		.op = op, .val = val, .val2 = val2, .val3 = val3,
	};
	struct proc *pr;

	if (ret < 0)
		return 0;
	if (cmd != 1 && cmd != 10 && cmd != 5 && cmd != 3 && cmd != 4)
		return 0;
	c.tgid = bpf_get_current_task_btf()->tgid;
	pr = bpf_map_lookup_elem(&procs, &c.tgid);
	if (pr)
		wake_run(pr->run, &c);
	else if (!(op & FUTEX_PRIVATE_FLAG) && shared_waiters > 0)
		bpf_for_each_map_elem(&runs, wake_each, &c, 0);
	return 0;
}

/* A signal came for @p's process: crfuzz looks which of its parked threads are to have it. */
static void signalled(struct task_struct *p)
{
	struct wake_event ev = { .kind = WAKE_SIGNAL, .tgid = p->tgid };
	struct proc *pr = bpf_map_lookup_elem(&procs, &ev.tgid);
	struct vsleep_key vk = { .tgid = ev.tgid };
	u32 *cnt;
	void *rb;

	if (!pr)
		return;
	vk.run = pr->run;
	cnt = bpf_map_lookup_elem(&vsleep_tgid, &vk);
	if (!cnt || *cnt == 0)
		return;
	rb = bpf_map_lookup_elem(&wake_rbs, &pr->run);
	if (rb && bpf_ringbuf_output(rb, &ev, sizeof(ev), 0) != 0)
		mark_escaped(bpf_map_lookup_elem(&runs, &pr->run), 6, WAKE_SIGNAL);
}

SEC("tp_btf/signal_generate")
int BPF_PROG(sig_gen, int sig, struct kernel_siginfo *info, struct task_struct *p, int group, int result)
{
	if (result == 0 && sig != 9)
		signalled(p);
	return 0;
}

/* A cgroup or process with a parked thread would never be frozen or stopped: that waits for all of its threads. */
SEC("fexit/signal_wake_up_state")
int BPF_PROG(freezing, struct task_struct *p)
{
	if (p->jobctl & (JOBCTL_TRAP_FREEZE | JOBCTL_STOP_PENDING))
		signalled(p);
	return 0;
}

/* Runtime completeness check: no real-time hrtimer_wakeup may fire on a tree task. */
SEC("fentry/hrtimer_wakeup")
int BPF_PROG(hrtimer_hit, struct hrtimer *timer)
{
	struct hrtimer_sleeper *s = (struct hrtimer_sleeper *)timer;
	struct task_struct *t = BPF_CORE_READ(s, task);
	u32 tgid, tid;
	struct proc *pr;
	struct run *r;

	if (!t)
		return 0;
	tgid = BPF_CORE_READ(t, tgid);
	pr = bpf_map_lookup_elem(&procs, &tgid);
	if (!pr)
		return 0;
	r = bpf_map_lookup_elem(&runs, &pr->run);
	if (r) {
		tid = BPF_CORE_READ(t, pid);
		mark_escaped(r, 5, tid);
	}
	return 0;
}

static bool is_held(struct task_struct *p)
{
	struct run *r = run_of(p);

	return r && r->gated;
}

/* Must exist and insert nothing, or wakeups to idle CPUs skip enqueue. */
s32 BPF_STRUCT_OPS(crfuzz_gate_select_cpu, struct task_struct *p, s32 prev_cpu,
		   u64 wake_flags)
{
	bool is_idle;

	return scx_bpf_select_cpu_dfl(p, prev_cpu, wake_flags, &is_idle);
}

void BPF_STRUCT_OPS(crfuzz_gate_enqueue, struct task_struct *p, u64 enq_flags)
{
	scx_bpf_dsq_insert(p, is_held(p) ? HOLD_DSQ : RUN_DSQ,
			   SCX_SLICE_DFL, enq_flags);
	/* No wakeup, so no `select_cpu` has claimed an idle CPU for it. */
	if (enq_flags & SCX_ENQ_REENQ) {
		s32 cpu = scx_bpf_pick_idle_cpu(p->cpus_ptr, 0);

		if (cpu >= 0)
			scx_bpf_kick_cpu(cpu, SCX_KICK_IDLE);
	}
}

/*
 * A normal task takes the CPU, for as long as it likes. No other CPU looks at the local DSQ: queue
 * its tasks again. Not `cpu_release`: that is not called for a task that has just enrolled, if the
 * CPU ran none of ours before.
 */
SEC("tp_btf/sched_switch")
int BPF_PROG(driven_off, bool preempt, struct task_struct *prev, struct task_struct *next)
{
	if (next->policy != SCHED_EXT_POLICY && next->pid && scx_bpf_dsq_nr_queued(SCX_DSQ_LOCAL) > 0)
		scx_bpf_reenqueue_local_from_anywhere();	/* Linux 6.19 */
	return 0;
}

/* The kernel never drains HOLD_DSQ; move ungated tasks out of it here. */
void BPF_STRUCT_OPS(crfuzz_gate_dispatch, s32 cpu, struct task_struct *prev)
{
	struct task_struct *p;

	bpf_for_each(scx_dsq, p, HOLD_DSQ, 0) {
		if (!is_held(p))
			scx_bpf_dsq_move(BPF_FOR_EACH_ITER, p, RUN_DSQ, 0);
	}
	if (scx_bpf_dsq_move_to_local(RUN_DSQ, 0))
		return;
	/*
	 * Under ENQ_LAST the kernel requeues @prev and idles, and nothing wakes
	 * a CPU for it. A slice keeps it running.
	 */
	if (prev && !is_held(prev))
		prev->scx.slice = SCX_SLICE_DFL;
}

/*
 * Tasks queued before their gate closed get a CPU without another check: send
 * them to HOLD_DSQ before they reach user space.
 */
void BPF_STRUCT_OPS(crfuzz_gate_running, struct task_struct *p)
{
	if (is_held(p))
		scx_bpf_kick_cpu(scx_bpf_task_cpu(p), SCX_KICK_PREEMPT);
}

s32 BPF_STRUCT_OPS_SLEEPABLE(crfuzz_gate_init)
{
	return scx_bpf_create_dsq(HOLD_DSQ, -1) ?: scx_bpf_create_dsq(RUN_DSQ, -1);
}

static long mark_ejected(struct bpf_map *map, u32 *id, struct run *r, void *ctx)
{
	mark_escaped(r, 7, 0);
	return 0;
}

/* The kernel let every task go some 20 ms ago: crfuzz also checks sysfs after a run. */
void BPF_STRUCT_OPS(crfuzz_gate_exit, struct scx_exit_info *ei)
{
	bpf_for_each_map_elem(&runs, mark_ejected, NULL, 0);
	UEI_RECORD(uei, ei);
}

/* A new run, owned by the caller: its id, or 0 if the table is full. */
SEC("syscall")
int new_run(void *ctx)
{
	struct run r = {
		.owner = bpf_get_current_pid_tgid() >> 32,
		.version = RUN_ABI_VERSION,
		.state = BUSY_BIAS,
	};
	u32 id = __sync_add_and_fetch(&run_seq, 1);

	return bpf_map_update_elem(&runs, &id, &r, BPF_NOEXIST) ? 0 : id;
}

/*
 * The caller becomes the root of ctx->run's tree. Called before it enrolls
 * in SCHED_EXT, so every runnable transition it makes there is counted.
 */
SEC("syscall")
int join(struct run_arg *ctx)
{
	struct proc p = { .run = ctx->run, .tasks = 1 };
	u32 tgid = bpf_get_current_pid_tgid() >> 32;

	return bpf_map_update_elem(&procs, &tgid, &p, BPF_ANY);
}

/*
 * Gate or ungate ctx->run, then preempt every CPU, so its on-CPU tasks pass
 * through enqueue and dispatch runs. The preemption is an IPI: not a barrier.
 */
SEC("syscall")
int set_gate(struct run_arg *ctx)
{
	u32 id = ctx->run, nr = scx_bpf_nr_cpu_ids();
	struct run *r = bpf_map_lookup_elem(&runs, &id);
	s32 cpu;

	if (!r)
		return 1;
	r->gated = ctx->on;
	bpf_for(cpu, 0, nr)
		scx_bpf_kick_cpu(cpu, SCX_KICK_PREEMPT);
	return 0;
}

/* From now on every clock of ctx->run says ctx->clock. */
SEC("syscall")
int set_clock(struct clock_arg *ctx)
{
	u32 id = ctx->run;
	struct run *r = bpf_map_lookup_elem(&runs, &id);

	if (!r)
		return 1;
	r->clock[CLK_MONO] = ctx->clock[CLK_MONO];
	r->clock[CLK_REAL] = ctx->clock[CLK_REAL];
	r->clock[CLK_CPU] = ctx->clock[CLK_CPU];
	return 0;
}

/* Atomically clear futex_entry_seq[{run, tid}] and decrement watched_futex waiters. */
SEC("syscall")
int unwatch_futex(struct run_arg *ctx)
{
	drop_futex_entry(ctx->run, ctx->on);
	return 0;
}

/*
 * Adjust per-(run, tgid) count of threads parked in virtualized sleeps. Returns
 * 1 if ctx->tid has a signal to look at before it returns to user space.
 */
SEC("syscall")
int set_vsleep(struct vsleep_arg *ctx)
{
	struct vsleep_key vk = { .run = ctx->run, .tgid = ctx->tgid };
	u32 *cnt = bpf_map_lookup_elem(&vsleep_tgid, &vk);
	struct task_struct *p;
	int pending = 0;

	if (!cnt) {
		if (ctx->delta > 0) {
			u32 init = (u32)ctx->delta;

			bpf_map_update_elem(&vsleep_tgid, &vk, &init, BPF_NOEXIST);
		}
	} else if (ctx->delta > 0) {
		__sync_fetch_and_add(cnt, (u32)ctx->delta);
	} else if (ctx->delta < 0) {
		u32 dec = (u32)(-ctx->delta);

		if (*cnt <= dec)
			bpf_map_delete_elem(&vsleep_tgid, &vk);
		else
			__sync_fetch_and_add(cnt, (u32)ctx->delta);
	}
	/* After the count: a signal that comes later finds it. */
	p = bpf_task_from_pid(ctx->tid);
	if (p) {
		pending = p->thread_info.flags & TIF_SIGPENDING_ARM64;
		bpf_task_release(p);
	}
	return pending;
}

/*
 * ENQ_LAST: without it a kicked task that is the last runnable one on its CPU
 * keeps running without passing through enqueue, so its gate is never seen.
 * ENQ_EXITING: without it held exiting tasks go to their CPU's local DSQ, and
 * two of them there preempt each other until the gate opens.
 */
SCX_OPS_DEFINE(crfuzz_gate_ops,
	       .select_cpu	= (void *)crfuzz_gate_select_cpu,
	       .enqueue		= (void *)crfuzz_gate_enqueue,
	       .dispatch	= (void *)crfuzz_gate_dispatch,
	       .running		= (void *)crfuzz_gate_running,
	       .runnable	= (void *)crfuzz_gate_runnable,
	       .quiescent	= (void *)crfuzz_gate_quiescent,
	       .disable		= (void *)crfuzz_gate_disable,
	       .init		= (void *)crfuzz_gate_init,
	       .exit		= (void *)crfuzz_gate_exit,
	       .flags		= SCX_OPS_SWITCH_PARTIAL | SCX_OPS_ENQ_LAST |
				  SCX_OPS_ENQ_EXITING,
	       .timeout_ms	= 30000,
	       .name		= "crfuzz_gate");
