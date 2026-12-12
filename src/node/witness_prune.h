// Copyright (c) 2026-present The Menhir developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_NODE_WITNESS_PRUNE_H
#define BITCOIN_NODE_WITNESS_PRUNE_H

#include <primitives/block.h>
#include <script/script.h>
#include <undo.h>

#include <cstdint>
#include <vector>

namespace node {

/** Smallest witness pruning depth D, in blocks (MNH-19.2, ADR 0010 "Decision (#5178)", item 2). */
inline constexpr int WITNESS_PRUNE_MIN_DEPTH{2016};

/** Annex of a stripped P2MR spend: its tag byte alone (ADR 0010, #5178.5). */
inline constexpr unsigned char STRIPPED_ANNEX_BYTE{0x50};

/** Whether a spent scriptPubKey is a P2MR output: a native witness program of version 2 with a 32-byte program. */
bool IsP2MRScriptPubKey(const CScript& script_pub_key);

/** Strip one P2MR witness stack in place, as VerifyWitnessProgram reads it (src/script/interpreter.cpp, P2MR branch).
 *
 * The last element is the annex iff the stack has at least two elements and the last element is non-empty and starts
 * with 0x50. After the annex, the last element is the control block and the element before it the leaf script; the
 * elements before those are the stack inputs. Every stack input becomes an empty element (zero length, serialized as the
 * single byte 0x00, its CompactSize), an annex becomes one byte 0x50, and the item count, the leaf and the control block
 * are kept.
 *
 * @return false, with the stack unchanged, if the stack has fewer than two elements after the annex.
 */
bool StripP2MRWitnessStack(std::vector<std::vector<unsigned char>>& stack);

/** Strip a block: the stack inputs of every input that spends a P2MR output (as given by undo) are emptied, as
 * StripP2MRWitnessStack does. Other inputs and the coinbase witness are unchanged, so txids, the merkle root and the
 * block hash do not change.
 *
 * @return false if undo does not match the block, or a P2MR witness has no valid shape. The block is then unchanged.
 */
bool StripBlockWitnesses(CBlock& block, const CBlockUndo& undo);

/** Whether a block body has the shape of a stripped block (MNH-19.3, review r2 LOW 3), judged from the body alone: no scriptPubKeys
 * are known for an unrequested body. A P2MR input is one whose stack, after an annex, ends with a control block of the P2MR shape
 * (one byte of leaf version and parity, then 32-byte nodes). The body is a stripped form when it has at least one P2MR input and
 * every P2MR input keeps no stack input, and its annex, if any, is the byte 0x50 alone. Other inputs are not judged.
 */
bool IsStrippedWitnessShape(const CBlock& block);

} // namespace node

#endif // BITCOIN_NODE_WITNESS_PRUNE_H
