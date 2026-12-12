// Copyright (c) 2026-present The Menhir developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <node/witness_prune.h>

#include <primitives/transaction.h>
#include <script/script.h>

namespace node {

bool IsP2MRScriptPubKey(const CScript& script_pub_key)
{
    int version;
    std::vector<unsigned char> program;
    return script_pub_key.IsWitnessProgram(version, program) && version == 2 && program.size() == 32;
}

bool StripP2MRWitnessStack(std::vector<std::vector<unsigned char>>& stack)
{
    // The annex rule of VerifyWitnessProgram (src/script/interpreter.cpp, P2MR branch).
    const bool has_annex{stack.size() >= 2 && !stack.back().empty() && stack.back()[0] == ANNEX_TAG};
    const size_t after_annex{has_annex ? stack.size() - 1 : stack.size()};
    if (after_annex < 2) return false;
    const size_t stack_inputs{after_annex - 2};
    for (size_t i{0}; i < stack_inputs; ++i) {
        stack[i].clear();
    }
    if (has_annex) {
        stack.back() = {STRIPPED_ANNEX_BYTE};
    }
    return true;
}

bool StripBlockWitnesses(CBlock& block, const CBlockUndo& undo)
{
    if (block.vtx.empty() || undo.vtxundo.size() + 1 != block.vtx.size()) return false;
    // Check every witness first, so that a failure leaves the block unchanged.
    for (size_t t{1}; t < block.vtx.size(); ++t) {
        const CTransaction& tx{*block.vtx[t]};
        const CTxUndo& tx_undo{undo.vtxundo[t - 1]};
        if (tx_undo.vprevout.size() != tx.vin.size()) return false;
        for (size_t i{0}; i < tx.vin.size(); ++i) {
            if (!IsP2MRScriptPubKey(tx_undo.vprevout[i].out.scriptPubKey)) continue;
            auto stack{tx.vin[i].scriptWitness.stack};
            if (!StripP2MRWitnessStack(stack)) return false;
        }
    }
    for (size_t t{1}; t < block.vtx.size(); ++t) {
        const CTransaction& tx{*block.vtx[t]};
        const CTxUndo& tx_undo{undo.vtxundo[t - 1]};
        CMutableTransaction mtx{tx};
        bool changed{false};
        for (size_t i{0}; i < mtx.vin.size(); ++i) {
            if (!IsP2MRScriptPubKey(tx_undo.vprevout[i].out.scriptPubKey)) continue;
            changed |= StripP2MRWitnessStack(mtx.vin[i].scriptWitness.stack);
        }
        if (changed) block.vtx[t] = MakeTransactionRef(std::move(mtx));
    }
    return true;
}

namespace {

/** The control block of a P2MR spend: one byte of leaf version and parity (0xc0 or 0xc1), then zero or more 32-byte nodes. */
bool IsP2MRControlShape(const std::vector<unsigned char>& control)
{
    return !control.empty() && (control.size() - 1) % 32 == 0 && (control[0] & 0xfe) == 0xc0;
}

} // namespace

bool IsStrippedWitnessShape(const CBlock& block)
{
    bool p2mr{false};
    for (size_t t{1}; t < block.vtx.size(); ++t) {
        for (const CTxIn& input : block.vtx[t]->vin) {
            const auto& stack{input.scriptWitness.stack};
            if (stack.size() < 2) continue;
            // The annex is the last element when it is non-empty and starts with 0x50; the control block precedes it.
            size_t top{stack.size()};
            const bool annex{!stack.back().empty() && stack.back()[0] == STRIPPED_ANNEX_BYTE};
            if (annex) --top;
            if (top < 2 || !IsP2MRControlShape(stack[top - 1])) continue;
            // A P2MR spend: stripped means every stack input is empty, and the annex is the one byte 0x50.
            if (annex && stack.back().size() != 1) return false;
            for (size_t i{0}; i + 2 < top; ++i) {
                if (!stack[i].empty()) return false;
            }
            p2mr = true;
        }
    }
    return p2mr;
}

} // namespace node
