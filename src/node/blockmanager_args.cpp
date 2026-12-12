// Copyright (c) 2023-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <node/blockmanager_args.h>

#include <common/args.h>
#include <node/blockstorage.h>
#include <node/database_args.h>
#include <tinyformat.h>
#include <util/byte_units.h>
#include <util/result.h>
#include <util/translation.h>
#include <validation.h>

#include <cstdint>
#include <limits>

namespace node {
util::Result<void> ApplyArgsManOptions(const ArgsManager& args, BlockManager::Options& opts)
{
    if (auto value{args.GetBoolArg("-blocksxor")}) opts.use_xor = *value;
    // block pruning; get the amount of disk space (in MiB) to allot for block & undo files
    int64_t nPruneArg{args.GetIntArg("-prune", opts.prune_target)};
    if (nPruneArg < 0) {
        return util::Error{_("Prune cannot be configured with a negative value.")};
    }
    uint64_t nPruneTarget{uint64_t(nPruneArg) * 1_MiB};
    if (nPruneArg == 1) { // manual pruning: -prune=1
        nPruneTarget = BlockManager::PRUNE_TARGET_MANUAL;
    } else if (nPruneTarget) {
        if (nPruneTarget < MIN_DISK_SPACE_FOR_BLOCK_FILES) {
            return util::Error{strprintf(_("Prune configured below the minimum of %d MiB.  Please use a higher number."), MIN_DISK_SPACE_FOR_BLOCK_FILES / 1_MiB)};
        }
    }
    opts.prune_target = nPruneTarget;

    if (auto value{args.GetBoolArg("-fastprune")}) opts.fast_prune = *value;

    // MNH-19.2 (ADR 0010): witness pruning, off by default. Each refusal has its own error text.
    if (args.IsArgSet("-witnessprune")) {
        const int64_t depth{args.GetIntArg("-witnessprune", 0)};
        if (!opts.chainparams.GetConsensus().witness_prune_supported) {
            return util::Error{_("-witnessprune is not available on this chain: it is set on the Menhir chains only.")};
        }
        if (depth < WITNESS_PRUNE_MIN_DEPTH) {
            return util::Error{strprintf(_("-witnessprune=%d is below the minimum depth of %d blocks."), depth, WITNESS_PRUNE_MIN_DEPTH)};
        }
        if (depth > std::numeric_limits<int>::max()) {
            return util::Error{strprintf(_("-witnessprune=%d is above the maximum depth of %d blocks."), depth, std::numeric_limits<int>::max())};
        }
        if (nPruneArg != 0) {
            return util::Error{_("-witnessprune is incompatible with -prune.")};
        }
        if (args.GetBoolArg("-txindex", false)) {
            return util::Error{_("-witnessprune is incompatible with -txindex.")};
        }
        opts.witness_prune_depth = static_cast<int>(depth);
    }
    // MNH-19.3 (ADR 0010, decision #5178.1): the anchor defaults to the chain parameter, which is unset on every chain.
    opts.witness_prune_anchor = opts.chainparams.GetConsensus().witness_prune_anchor;
    if (args.IsArgSet("-witnesspruneanchor")) {
        // MNH-19.3 (ADR 0010, decision #5178.1): the anchor is set on mnhregtest only; every other chain refuses it.
        if (opts.chainparams.GetChainType() != ChainType::MNHREGTEST) {
            return util::Error{_("-witnesspruneanchor is not available on this chain: it is set on mnhregtest only.")};
        }
        const std::string anchor_hex{args.GetArg("-witnesspruneanchor", "")};
        const std::optional<uint256> anchor{uint256::FromHex(anchor_hex)};
        if (!anchor) return util::Error{strprintf(_("-witnesspruneanchor=%s is not a block hash."), anchor_hex)};
        opts.witness_prune_anchor = *anchor;
    }
    const int64_t batch{args.GetIntArg("-witnessprunebatch", opts.witness_prune_batch)};
    if (batch < 1 || batch > std::numeric_limits<int>::max()) {
        return util::Error{strprintf(_("-witnessprunebatch=%d must be between 1 and %d."), batch, std::numeric_limits<int>::max())};
    }
    opts.witness_prune_batch = static_cast<int>(batch);

    ReadDatabaseArgs(args, opts.block_tree_db_params.options);

    return {};
}
} // namespace node
