// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CONSENSUS_PARAMS_H
#define BITCOIN_CONSENSUS_PARAMS_H

#include <consensus/amount.h>
#include <script/verify_flags.h>
#include <uint256.h>

#include <array>
#include <chrono>
#include <cstdint>
#include <limits>
#include <map>
#include <vector>

namespace Consensus {

/**
 * A buried deployment is one where the height of the activation has been hardcoded into
 * the client implementation long after the consensus change has activated. See BIP 90.
 * Consensus changes for which the new rules are enforced from genesis are not listed here.
 */
enum BuriedDeployment : int16_t {
    // buried deployments get negative values to avoid overlap with DeploymentPos
    DEPLOYMENT_HEIGHTINCB = std::numeric_limits<int16_t>::min(),
    DEPLOYMENT_CLTV,
    DEPLOYMENT_DERSIG,
    DEPLOYMENT_CSV,
    // SCRIPT_VERIFY_WITNESS is enforced from genesis, but the check for downloading
    // missing witness data is not. BIP 147 also relies on hardcoded activation height.
    DEPLOYMENT_SEGWIT,
};
constexpr bool ValidDeployment(BuriedDeployment dep) { return dep <= DEPLOYMENT_SEGWIT; }

enum DeploymentPos : uint16_t {
    DEPLOYMENT_TESTDUMMY,
    // NOTE: Also add new deployments to VersionBitsDeploymentInfo in deploymentinfo.cpp
    // Removing an entry may require bumping MinBIP9WarningHeight.
    MAX_VERSION_BITS_DEPLOYMENTS
};
constexpr bool ValidDeployment(DeploymentPos dep) { return dep < MAX_VERSION_BITS_DEPLOYMENTS; }

/**
 * Struct for each individual consensus rule change using BIP9.
 */
struct BIP9Deployment {
    /** Bit position to select the particular bit in nVersion. */
    int bit{28};
    /** Start MedianTime for version bits miner confirmation. Can be a date in the past */
    int64_t nStartTime{NEVER_ACTIVE};
    /** Timeout/expiry MedianTime for the deployment attempt. */
    int64_t nTimeout{NEVER_ACTIVE};
    /** If lock in occurs, delay activation until at least this block
     *  height.  Note that activation will only occur on a retarget
     *  boundary.
     */
    int min_activation_height{0};
    /** Period of blocks to check signalling in (usually retarget period, ie params.DifficultyAdjustmentInterval()) */
    uint32_t period{2016};
    /**
     * Minimum blocks including miner confirmation of the total of 2016 blocks in a retargeting period,
     * which is also used for BIP9 deployments.
     * Examples: 1916 for 95%, 1512 for testchains.
     */
    uint32_t threshold{1916};

    /** Constant for nTimeout very far in the future. */
    static constexpr int64_t NO_TIMEOUT = std::numeric_limits<int64_t>::max();

    /** Special value for nStartTime indicating that the deployment is always active.
     *  This is useful for testing, as it means tests don't need to deal with the activation
     *  process (which takes at least 3 BIP9 intervals). Only tests that specifically test the
     *  behaviour during activation cannot use this. */
    static constexpr int64_t ALWAYS_ACTIVE = -1;

    /** Special value for nStartTime indicating that the deployment is never active.
     *  This is useful for integrating the code changes for a new feature
     *  prior to deploying it on some or all networks. */
    static constexpr int64_t NEVER_ACTIVE = -2;
};

/**
 * Parameters that influence chain consensus.
 */
struct Params {
    uint256 hashGenesisBlock;
    int nSubsidyHalvingInterval;
    /**
     * Hashes of blocks that
     * - are known to be consensus valid, and
     * - buried in the chain, and
     * - fail if the default script verify flags are applied.
     */
    std::map<uint256, script_verify_flags> script_flag_exceptions;
    /** Block height and hash at which BIP34 becomes active */
    int BIP34Height;
    uint256 BIP34Hash;
    /** Block height at which BIP65 becomes active */
    int BIP65Height;
    /** Block height at which BIP66 becomes active */
    int BIP66Height;
    /** Block height at which CSV (BIP68, BIP112 and BIP113) becomes active */
    int CSVHeight;
    /** Block height at which Segwit (BIP141, BIP143 and BIP147) becomes active.
     * Note that segwit v0 script rules are enforced on all blocks except the
     * BIP 16 exception blocks. */
    int SegwitHeight;
    /** Don't warn about unknown BIP 9 activations below this height.
     * This prevents us from warning about the CSV, segwit and taproot activations. */
    int MinBIP9WarningHeight;
    std::array<BIP9Deployment,MAX_VERSION_BITS_DEPLOYMENTS> vDeployments;
    /** Proof of work parameters */
    uint256 powLimit;
    bool fPowAllowMinDifficultyBlocks;
    /**
      * Enforce BIP94 timewarp attack mitigation. On testnet4 this also enforces
      * the block storm mitigation.
      */
    bool enforce_BIP94;
    bool fPowNoRetargeting;
    int64_t nPowTargetSpacing;
    int64_t nPowTargetTimespan;
    std::chrono::seconds PowTargetSpacing() const
    {
        return std::chrono::seconds{nPowTargetSpacing};
    }
    int64_t DifficultyAdjustmentInterval() const { return nPowTargetTimespan / nPowTargetSpacing; }
    /** The best chain should have at least this much work */
    uint256 nMinimumChainWork;
    /** By default assume that the signatures in ancestors of this block are valid */
    uint256 defaultAssumeValid;

    /**
     * If true, witness commitments contain a payload equal to a Bitcoin Script solution
     * to the signet challenge. See BIP325.
     */
    bool signet_blocks{false};
    std::vector<uint8_t> signet_challenge;

    /**
     * MNH: every output of every transaction, coinbase included, must be a P2MR
     * output (witness version 2, 32-byte root) or an OP_RETURN output.
     */
    bool pq_only_outputs{false};
    /** MNH: P2MR outputs are spendable on this chain. Read by MNH-3. */
    bool p2mr{false};
    /** MNH-91 (#5918): P2MR leaves fail on an executed opcode whose operand is over 520 bytes (SCRIPT_VERIFY_P2MR_OPERAND_SIZE).
     *  Set on main, test and mnhregtest; unset on mnhdevnet (#5919) and on every upstream chain. */
    bool p2mr_operand_limit{false};
    /** MNH-19.2 (ADR 0010): witness pruning (-witnessprune) may be enabled on this chain. Set on the Menhir chains only. */
    bool witness_prune_supported{false};
    /** MNH-19.3 (ADR 0010, decision #5178.1): the anchor block hash of stripped sync. Unset on every chain; -witnesspruneanchor
     *  sets it on mnhregtest only, and this parameter is the default of that option. */
    uint256 witness_prune_anchor{};
    /** MNH-11.2 (#4314): the nVersion bit that marks an AuxPoW header, 0 = none (then the bit is inert). */
    int32_t nAuxpowVersionBit{0};
    /** MNH-11.2 (#4314): the AuxPoW chain ID of this chain (nVersion bits 16-31), 0 = none. */
    uint16_t nAuxpowChainId{0};
    /** MNH-11.2, MNH-101 (#5995): the first height at which only AuxPoW headers are valid: 1 on every Menhir chain. INT_MAX = never (the chains without the bit). */
    int nAuxpowStartHeight{std::numeric_limits<int>::max()};
    /**
     * MNH: minimum block subsidy in satoshis (D5, MNH-7). GetBlockSubsidy returns
     * max(upstream subsidy, nSubsidyFloor). 0 keeps the upstream schedule with no floor.
     */
    CAmount nSubsidyFloor{0};
    /**
     * MNH: ASERT (aserti3-2d) half-life in seconds. 0 keeps the upstream retarget. When positive,
     * ASERT replaces every retarget rule, including fPowNoRetargeting and fPowAllowMinDifficultyBlocks.
     * See doc/menhir/adr/0004-asert-half-life.md.
     */
    int64_t nAsertHalfLife{0};
    /**
     * MNH: relative capped ASERT (MNH-6.1, revision 5; doc/menhir/adr/0004-asert-half-life.md, section 6, and
     * specs/MNH-6.1-impl.md). Read only when nAsertHalfLife > 0. false keeps MNH-6's absolute ASERT bit for bit.
     * main and test set it; mnhregtest takes it from -mnhasertrelative.
     */
    bool fAsertRelative{false};
    //! Test-only P2MR algorithm activation height; zero disables it.
    int64_t nTestAlgoHeight{0};

    int DeploymentHeight(BuriedDeployment dep) const
    {
        switch (dep) {
        case DEPLOYMENT_HEIGHTINCB:
            return BIP34Height;
        case DEPLOYMENT_CLTV:
            return BIP65Height;
        case DEPLOYMENT_DERSIG:
            return BIP66Height;
        case DEPLOYMENT_CSV:
            return CSVHeight;
        case DEPLOYMENT_SEGWIT:
            return SegwitHeight;
        } // no default case, so the compiler can warn about missing cases
        return std::numeric_limits<int>::max();
    }
};

/**
 * True when P2MR is active on the chain these parameters describe (MNH-47). The P2MR key and signing RPCs, the
 * P2MR signing path and the presentation of script types in RPC output read it through this helper.
 *
 * It reads p2mr only. pq_only_outputs is a different rule (every output of the chain must be a P2MR output) and
 * does not make P2MR spendable, so a chain with pq_only_outputs and without p2mr must refuse all of the above.
 */
inline bool P2MRActive(const Params& params) { return params.p2mr; }

} // namespace Consensus

#endif // BITCOIN_CONSENSUS_PARAMS_H
