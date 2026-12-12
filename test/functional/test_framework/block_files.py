#!/usr/bin/env python3
# Copyright (c) 2026-present The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Read the block files of a node record by record (witness pruning tests).

A record is the storage framing (the message start and the size) followed by the block: the stripped form for a
stripped record. The files are XOR-obfuscated with blocks/xor.dat when that file exists.
"""

import os

FRAMING = 8


def read_block_files(node):
    """Return {file number: [(record body, offset of the record in its file)]} for every blk file of the node."""
    blocks = node.chain_path / "blocks"
    key_path = blocks / "xor.dat"
    key = key_path.read_bytes() if key_path.exists() else bytes(8)
    names = sorted(n for n in os.listdir(blocks) if n.startswith("blk") and n.endswith(".dat"))
    decoded = {}
    for name in names:
        raw = (blocks / name).read_bytes()
        decoded[name] = bytes(b ^ key[i % len(key)] for i, b in enumerate(raw))
    # blk00000.dat starts with the genesis record, so its first four bytes are the message start of every record.
    magic = decoded["blk00000.dat"][:4]
    files = {}
    for name in names:
        data = decoded[name]
        records = []
        pos = 0
        while pos + FRAMING <= len(data) and data[pos:pos + 4] == magic:
            size = int.from_bytes(data[pos + 4:pos + FRAMING], "little")
            if size == 0 or pos + FRAMING + size > len(data):
                break
            records.append((data[pos + FRAMING:pos + FRAMING + size], pos))
            pos += FRAMING + size
        files[int(name[3:8])] = records
    return files


def files_holding(files, body):
    """The numbers of the files that hold a record with exactly this body."""
    return sorted(number for number, records in files.items() if any(record == body for record, _ in records))


def file_extents(files):
    """{file number: the bytes its records occupy}, the framing included: the end of the last record."""
    return {number: (records[-1][1] + FRAMING + len(records[-1][0])) if records else 0 for number, records in files.items()}
