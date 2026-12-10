// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
/* ppt_common.h: PrismPath PPT v1 shared definitions for eBPF XDP & Loader */
#ifndef PPT_COMMON_H
#define PPT_COMMON_H

#include <linux/types.h>

#define PPT_MAGIC 0x4D545050u
#define PPT_VISITS_NONE 0xFFFFu
#define PPT_A6_REFUSED_SHORT 0xFFFFFFFEu
#define PPT_A6_NO_MATCH      0xFFFFFFFFu

/* Value domain type tags */
#define TY_NONE 0
#define TY_BOOL 1
#define TY_INT  2
#define TY_STR  3

/* Atom comparison operators */
#define OP_EQ     0
#define OP_NE     1
#define OP_LT     2
#define OP_LE     3
#define OP_GT     4
#define OP_GE     5
#define OP_TRUTHY 6

/* Stack machine opcodes */
#define OPC_NOT   0x8000
#define OPC_AND   0x8001
#define OPC_OR    0x8002
#define OPC_TRUE  0x8003
#define OPC_FALSE 0x8004

/* Bounded capacity limits for static verifier guarantees */
#define MAX_ATOMS          1024
#define MAX_NODES          256
#define MAX_EDGES          1024
#define MAX_PROG_WORDS     4096

/* Per-iteration loop bounds. The edge loop and the program loop both run via bpf_loop() (each callback
 * verified ONCE), so MAX_EDGES_PER_NODE and MAX_PROG_PER_EDGE are free to the verifier and sit at the
 * table capacity: a node may hold every edge the maps hold and an edge program every word they hold, so
 * no table the maps admit is cut short per node or per edge. The cost of a large bound is run time, and
 * the run time is bounded by the table (a loop stops at the node's own edge count and the program's own
 * word count), never by these numbers. The operand stack is one __u64 of truth values (ppt_eval_bpf.h,
 * st_get and st_put), so STACK_MAX is 64, the depth the C interpreter (prismpath-hw/interp.c) carries,
 * and a shift by a masked amount costs the verifier the same at any depth; it must stay a power of two
 * no greater than 64. A predicate deeper than this is the one thing outside the declared subset: the
 * loader (ppt_image.c, check_evaluator_limits) refuses its table rather than letting this evaluator
 * clamp it, as the C interpreter exits on the same overflow. The caps that remain are the map capacities
 * above and MAX_FIELDS_PER_PKT, the once-verified unrolled register fill. */
#define MAX_FIELDS_PER_PKT 32
#define MAX_EDGES_PER_NODE 1024   /* = MAX_EDGES; a literal because ebpf_table_limits.py reads these lines */
#define MAX_PROG_PER_EDGE  4096   /* = MAX_PROG_WORDS, likewise */
_Static_assert(MAX_EDGES_PER_NODE == MAX_EDGES && MAX_PROG_PER_EDGE == MAX_PROG_WORDS, "per node and per edge bounds sit at the map capacities");
#define STACK_MAX          64
_Static_assert(STACK_MAX > 0 && STACK_MAX <= 64 && (STACK_MAX & (STACK_MAX - 1)) == 0,
               "the operand stack is one __u64 indexed by a masked shift");

/* Binary table structs matching TABLE_FORMAT.md layout (little-endian) */
struct ppt_atom {
    __u16 field;
    __u8  op;
    __u8  ty;
    __s32 val;
} __attribute__((packed));

struct ppt_node {
    __u16 edge_off;
    __u16 edge_cnt;
} __attribute__((packed));

struct ppt_edge {
    __u16 target;
    __u16 prog_off;
    __u16 prog_cnt;
} __attribute__((packed));

struct ppt_reg {
    __s32 ty;
    __s32 val;
};

/* Header flags word (offset 26) low byte; the high byte carries safe_node. */
#define PPT_FLAG_NODE_ATTR       0x01   /* per-node attribute section appended (fabric: LED color) */
#define PPT_FLAG_MIGRATE_BY_NAME 0x02   /* resident-selector hot-swap: re-resolve by name (else reset-to) */
#define PPT_FLAG_NODE_NAMES      0x04   /* per-node u32 name-hash section appended (for by-name migration) */
#define PPT_FLAG_STATEFUL        0x08   /* the policy DECLARES the resident-FSM layer (the mode is a signed
                                         * property, not negotiated); absent = the stateless, self-healing
                                         * base. Layer, don't fork: same evaluator + one conformance oracle. */

struct ppt_config {
    __u16 n_fields;
    __u16 n_interns;
    __u16 n_atoms;
    __u16 n_nodes;
    __u16 n_edges;
    __u16 prog_len;
    __u16 start_node;
    __u16 visits_idx;
    __u16 max_steps;
    __u16 max_stack;
    __u16 safe_node;   /* selector fail-safe: most-restrictive node index; 0 = undeclared (ppt_select) */
    /* inline enforcement (ppt_net only): bit i set => decision node i returns XDP_DROP instead of
     * XDP_PASS. 0 = observe-only (default). Covers node indices 0-63; the net program bounds the shift.
     * ppt_xdp (the conformance program) ignores this field; the 114/114 cert is unaffected. */
    __u64 drop_mask;
    __u64 policy_hash;   /* low 64 bits of sha256(image): binds a selector receipt to the loaded policy */
};

/* Selector audit receipt: one per COMMITTED resident transition, emitted to a ringbuf. It carries the
 * PRE-state (prev_node) so the stateful history is reconstructable from the log alone, plus the policy
 * binding (policy_hash) so a receipt is tied to the exact signed image that produced it. A Merkle root
 * over a batch of these anchors the audit trail (OTS), restoring the statefulness a flat current-state
 * map would flatten. */
struct ppt_receipt {
    __u64 seq;          /* commit sequence = the new generation counter (monotonic per policy load) */
    __u64 t_ns;         /* bpf_ktime_get_ns() at commit: the TIME axis, signed into the tamper-evident record */
    __u64 policy_hash;  /* low 64 bits of the loaded image's sha256 (loader-attested) */
    __s32 prev_node;    /* the resident node BEFORE this event */
    __s32 event;        /* the driving event value (field 0) */
    __s32 next_node;    /* the resident node AFTER this event */
    __s32 cause;        /* WHY, from the cause code registry (docs/design/spec-cause-codes.md):
                         * 0 = PPT_CAUSE_NONE, an ordinary committed transition. Occupies the former
                         * _pad slot (explicitly written 0 since introduction), so size, layout, and
                         * every historical receipt byte are unchanged: old receipts read as cause 0. */
};

#define PPT_CAUSE_NONE 0   /* clean decision; nonzero values come from the registry (append-only) */
/* PPT_CAUSE_MIGRATION_RESET is state:migration-reset (docs/design/spec-cause-codes.md): a hot-swap reset-to
 * strategy (or a vanished name under by-name) parked the resident node on the new fail-safe rather than
 * preserving it. Attested by the loader on the swap, not the kernel. The number is generated from the registry. */
/* BEGIN GENERATED cause defines (prismpath/portable/gen_causes_rs.py, do not edit) */
#define PPT_CAUSE_MIGRATION_RESET 66
/* END GENERATED cause defines */

/* A migration receipt reuses the ppt_receipt struct (the anchored format is NEVER changed) and marks
 * itself with this event sentinel: a loader-attested hot-swap, not a packet-driven transition. Its
 * `cause` carries the migration outcome (0 preserved by name, PPT_CAUSE_MIGRATION_RESET on a reset
 * park). The sentinel discriminates it from data receipts (which carry the real field-0 value) so both
 * kinds live in ONE Merkle-rooted, policy-bound trail. */
#define PPT_EVENT_MIGRATION (-2147483647 - 1)   /* INT32_MIN, no header dependency */

/* On-wire context header in packet payload */
struct ppt_packet_hdr {
    __u32 magic;     /* PPT_MAGIC (0x4D545050) */
    __u32 node_idx;  /* Target node index to evaluate */
    __u32 n_fields;  /* Number of registers following in packet payload */
} __attribute__((packed));

/* Result data written by XDP program */
struct ppt_result {
    __s32 matched_edge;  /* Matched edge index (-1 if none) */
    __s32 target_node;   /* Target node index (-1 if none) */
    __u32 eval_status;   /* 1 = match found, 0 = stuck (no match), 2 = parse error */
    __u64 pkt_count;     /* Counter of evaluated PPT packets */
};

#endif /* PPT_COMMON_H */
