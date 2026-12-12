#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""Compile a network-triage flow to a PPT table with the CANONICAL packet-field schema pre-seeded, so
the compiled field indices line up with the fixed slots ppt_net.bpf.c fills from a real packet:

  0 src_ip  1 dst_ip  2 src_port  3 dst_port  4 protocol  5 pkt_len  6 tcp_flags  7 ttl

Emits <out.ppt> + a node-name sidecar (index order). Usage: net_compile.py <flow.md> <out.ppt> <out.names>
"""
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
if __name__ == "__main__":      # run by path from a clone; imported by the package, nothing edits sys.path
    sys.path.insert(0, str(REPO / "prismpath-hw"))
    sys.path.insert(0, str(REPO))
from prismpath.kernel import ppt_compile as pc                                  # noqa: E402
from ebpf_table_limits import require_within_limits       # noqa: E402
from prismpath.kernel.parser import parse_file                  # noqa: E402
from prismpath.kernel.analysis import _reachable                # noqa: E402
from prismpath.kernel import predicates                         # noqa: E402

SCHEMA = ["src_ip", "dst_ip", "src_port", "dst_port", "protocol", "pkt_len", "tcp_flags", "ttl"]
# ppt_net.bpf.c carries an address as its u32 bit pattern in an s32 register, which decides equality,
# membership and truthiness exactly and ordering wrongly from 128.0.0.0 up, where the register reads
# negative. A negative constant would equal the bit pattern of such an address. Both are refused.
ADDRESS_FIELDS = ("src_ip", "dst_ip")
ORDERING_OPS = (pc.OP_LT, pc.OP_LE, pc.OP_GT, pc.OP_GE)


def address_refusals(img, bit_pattern_constants=False):
    """Every atom the kernel front end cannot decide faithfully, as (field, reason). A table compiled from a
    destination list (net_from_policy.py) names an address at or above 128.0.0.0 by its s32 bit pattern, the
    value the front end puts in the register, and passes `bit_pattern_constants=True` so those constants are
    not refused. An ordering on an address is refused either way."""
    slot_name = {slot: name for name, slot in img.fields.items()}
    refusals = []
    for field_index, op, ty, val in img.atoms:
        name = slot_name.get(field_index)
        if name not in ADDRESS_FIELDS:
            continue
        if op in ORDERING_OPS:
            refusals.append((name, "an ordering on an address: the register holds the bit pattern, which "
                                   "reads negative from 128.0.0.0 up"))
        elif ty == pc.TY_INT and val < 0 and not bit_pattern_constants:
            refusals.append((name, f"the negative constant {val}: no address is negative, and it would equal "
                                   f"the bit pattern of one"))
    return refusals


def compile_with_schema(graph, schema, max_steps=25):
    """compile_flow, but with the field map pre-seeded to `schema` so indices are fixed by ABI."""
    img = pc.TableImage(max_steps)
    for slot, name in enumerate(schema):
        img.fields[name] = slot                           # pin canonical slots 0..N-1
    reach = _reachable(graph)
    names = [node_name for node_name in graph.nodes if node_name in reach]
    idx = {node_name: node_index for node_index, node_name in enumerate(names)}
    if graph.start not in idx:
        raise pc.SubsetError("bad-start", graph.start)
    for name in names:
        nedges = []
        for target, cond in graph.nodes[name].edges:
            if predicates.is_error(cond) or predicates.is_event(cond):
                continue
            if predicates.is_semantic(cond):
                raise pc.SubsetError("semantic-edge", cond)
            if target not in idx:
                raise pc.SubsetError("dangling-target", target)
            nedges.append((idx[target], cond, img.compile_condition(cond)))
        img.nodes.append((name, nedges))
    img.start = idx[graph.start]
    return img


def main():
    flow_md, out_ppt, out_names = (Path(argument) for argument in sys.argv[1:4])
    out_ppt.parent.mkdir(parents=True, exist_ok=True)   # build/ may not exist on a fresh checkout
    graph = parse_file(str(flow_md))
    img = compile_with_schema(graph, SCHEMA)
    names = [node_name for node_name, _ in img.nodes]
    # sanity: every referenced field must be within the canonical schema (else it silently reads NONE)
    used = sorted(img.fields.items(), key=lambda field_entry: field_entry[1])
    off_schema = [field_name for field_name, slot in used if slot >= len(SCHEMA)]
    print(f"flow={flow_md.name}  nodes={names}")
    print(f"fields (name->slot): {dict(used)}")
    if off_schema:
        # ppt_net.bpf.c fills only the eight canonical slots, so an atom on a higher slot reads NONE
        # in kernel for every packet. A warning with a zero exit let such a table be deployed.
        print(f"  WARNING: fields not in the packet schema (will read NONE in-kernel): {off_schema}")
        print(f"  refusing to write {out_ppt}: compile the flow against the canonical schema")
        return 2
    refused = address_refusals(img)
    if refused:
        for field_name, reason in refused:
            print(f"  REFUSED on {field_name}: {reason}")
        print(f"  refusing to write {out_ppt}: the kernel front end cannot decide these atoms faithfully")
        return 2
    out_ppt.write_bytes(require_within_limits(img.serialize()))
    out_names.write_text("\n".join(names) + "\n")
    print(f"start slot: {img.start} ({names[img.start]})")
    print(f"wrote {out_ppt} + {out_names}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
