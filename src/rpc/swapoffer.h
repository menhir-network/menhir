// Copyright (c) 2026-present The Menhir developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_RPC_SWAPOFFER_H
#define BITCOIN_RPC_SWAPOFFER_H

namespace node {
struct NodeContext;
} // namespace node
namespace swapoffer {
class Pool;
} // namespace swapoffer

/**
 * The offer pool of the node. Throws the RPC error that says why there is none: the chain has no board, or
 * -swapoffers=0 (MNH-42, ADR 0005 section 9).
 */
swapoffer::Pool& EnsureSwapOffers(node::NodeContext& node);

#endif // BITCOIN_RPC_SWAPOFFER_H
