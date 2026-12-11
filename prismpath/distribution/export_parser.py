# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""prismpath.distribution.export_parser: the arguments of `prismpath dist export`.

They live here and not in `cli.py`, which may not grow, so the export command can take a new argument without
adding lines there."""
from __future__ import annotations


def add_export_parser(commands, export_command) -> None:
    """Add `export` to the `dist` subcommands, running `export_command` when it is chosen."""
    exp = commands.add_parser(
        'export',
        help='read only export of PrismPath decision receipts and zone readings as OpenSSF Gemara logs',
    )
    exp.add_argument('--format', choices=('gemara',), default='gemara',
                     help='the export format (default gemara)')
    exp.add_argument('--run', default=None, metavar='DIR',
                     help='a PrismPath run directory (journal.jsonl or sealed core run), read only')
    exp.add_argument('--floor-log', dest='floor_log', default=None, metavar='FILE',
                     help='a floor-receipts.jsonl file (FloorLog), read only')
    exp.add_argument('--receipts', default=None, metavar='FILE',
                     help='a JSONL file of decision receipts, read only')
    exp.add_argument('--crosswalk', default=None, metavar='FILE',
                     help='path to cause-crosswalk.json (default docs/standards/cause-crosswalk.json when present)')
    exp.add_argument('--kind', choices=('all', 'enforcement', 'evaluation', 'mapping', 'policy', 'audit'), default='all',
                     help='which Gemara document to emit: all (default), enforcement, evaluation, mapping, policy, audit')
    exp.add_argument('--manifest', default=None, metavar='FILE',
                     help='a signed policy manifest (<name>.policy.md), checked as `dist seal --manifest` checks it, '
                          'whose release the Policy describes; its people (and the AuditLog\'s) are in <name>.people.json')
    exp.add_argument('--pub', action='append', default=[], metavar='PUB',
                     help='with --manifest, a trusted authority public key that may have signed it (repeatable)')
    exp.add_argument('--timestamp', default=None, metavar='RFC3339',
                     help='fallback RFC 3339 UTC timestamp for an unsealed run that carries no clock')
    exp.add_argument('--keys', default=None, metavar='DIR',
                     help='the directory holding the pinned public keys the run and floor log are verified under '
                          '(instance.pub, and authority.pub or dist/anchor.json), such as the home that made them')
    exp.add_argument('--unverified', action='store_true',
                     help='export evidence that does not verify or cannot be verified; every entry then says it was '
                          'not verified and no policy reference says signed')
    exp.add_argument('--ask-witness', dest='ask_witness', default=None, metavar='URL',
                     help='with --run and --keys, ask the witness at http://host:port for the last root it cosigned '
                          'for the run, refuse a run shorter than it or not extending it, and say its answer in the '
                          'AuditLog summary')
    exp.add_argument('--out', default=None, metavar='DIR',
                     help='write each Gemara JSON document to this directory instead of stdout')
    exp.set_defaults(func=export_command)
