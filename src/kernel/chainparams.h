// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_KERNEL_CHAINPARAMS_H
#define BITCOIN_KERNEL_CHAINPARAMS_H

#include <consensus/params.h>
#include <kernel/messagestartchars.h>
#include <primitives/block.h>
#include <uint256.h>
#include <util/chaintype.h>
#include <util/hash_type.h>
#include <util/vector.h>

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

struct AssumeutxoHash : public BaseHash<uint256> {
    explicit AssumeutxoHash(const uint256& hash) : BaseHash(hash) {}
};

/**
 * Holds configuration for use during UTXO snapshot load and validation. The contents
 * here are security critical, since they dictate which UTXO snapshots are recognized
 * as valid.
 */
struct AssumeutxoData {
    int height;

    //! The expected hash of the deserialized UTXO set.
    AssumeutxoHash hash_serialized;

    //! Used to populate the m_chain_tx_count value, which is used during BlockManager::LoadBlockIndex().
    //!
    //! We need to hardcode the value here because this is computed cumulatively using block data,
    //! which we do not necessarily have at the time of snapshot load.
    uint64_t m_chain_tx_count;

    //! The hash of the base block for this snapshot. Used to refer to assumeutxo data
    //! prior to having a loaded blockindex.
    uint256 blockhash;
};

/**
 * Holds various statistics on transactions within a chain. Used to estimate
 * verification progress during chain sync.
 *
 * See also: CChainParams::TxData, GuessVerificationProgress.
 */
struct ChainTxData {
    int64_t nTime;    //!< UNIX timestamp of last known number of transactions
    uint64_t tx_count; //!< total number of transactions between genesis and that timestamp
    double dTxRate;   //!< estimated number of transactions per second after that timestamp
};

//! Configuration for headers sync memory usage.
struct HeadersSyncParams {
    //! Distance in blocks between header commitments.
    size_t commitment_period{0};
    //! Minimum number of validated headers to accumulate in the redownload
    //! buffer before feeding them into the permanent block index.
    size_t redownload_buffer_size{0};
};

/**
 * MnhDevnetGenesis holds what fixes the chain of mnhdevnet (MNH-58): the genesis that the node builds from these
 * fields, and the parameters stored with it. The file in the datadir that keeps them is read by
 * src/mnhdevnet_genesis.h; no other input decides the chain.
 */
struct MnhDevnetGenesis {
    uint32_t time{0};     //!< genesis timestamp: the ASERT anchor
    uint32_t nonce{0};    //!< nonce that makes the genesis header meet its target
    uint32_t bits{0};     //!< genesis nBits, the compact powLimit
    int64_t spacing{0};   //!< nPowTargetSpacing, seconds
    int64_t half_life{0}; //!< nAsertHalfLife, seconds
    uint256 pow_limit{};  //!< powLimit
    uint256 hash{};       //!< hash of the genesis header, checked against the fields above
};

/**
 * CChainParams defines various tweakable parameters of a given instance of the
 * Bitcoin system.
 */
class CChainParams
{
public:
    enum Base58Type {
        PUBKEY_ADDRESS,
        SCRIPT_ADDRESS,
        SECRET_KEY,
        EXT_PUBLIC_KEY,
        EXT_SECRET_KEY,

        MAX_BASE58_TYPES
    };

    const Consensus::Params& GetConsensus() const { return consensus; }
    const MessageStartChars& MessageStart() const { return pchMessageStart; }
    uint16_t GetDefaultPort() const { return nDefaultPort; }
    std::vector<int> GetAvailableSnapshotHeights() const;

    const CBlock& GenesisBlock() const { return genesis; }
    /** Default value for -checkmempool and -checkblockindex argument */
    bool DefaultConsistencyChecks() const { return fDefaultConsistencyChecks; }
    /** If this chain is exclusively used for testing */
    bool IsTestChain() const { return m_chain_type != ChainType::MAIN; }
    /** If this chain allows time to be mocked */
    bool IsMockableChain() const { return m_is_mockable_chain; }
    /** Swap offer board (MNH-42): a policy flag, set only on Menhir chains. */
    bool SwapOffers() const { return m_swap_offers; }
    /** MNH-112 (#6436): wallet consolidation RPC, maxsendable, weight-limit error and single-coin candidate.
     *  Set only on Menhir chains; upstream chains keep upstream behaviour and messages. */
    bool MnhConsolidation() const { return m_mnh_consolidation; }
    /** MNH-10.1: a peer that sends a transaction failing script verification under consensus flags is disconnected and
     *  discouraged on the first one. Set only on Menhir chains; upstream chains keep upstream behaviour. */
    bool PunishConsensusInvalidTx() const { return m_punish_consensus_invalid_tx; }
    bool MlkemTransport() const { return m_mlkem_transport; }
    /** MNH-10.2 (#4562): reorg-restored transactions. Set only on Menhir chains: a bigger disconnect pool, and each
     * transaction a reorg restores to the mempool is announced once when the reorg finishes. */
    bool MnhReorgRestore() const { return m_mnh_reorg_restore; }
    /** MNH-76: a peer whose headers sync failed gets no new presync, and its headers that would start one are ignored.
     *  Set only on Menhir chains; upstream chains keep upstream behaviour. */
    bool CutOffPresyncRestart() const { return m_cut_off_presync_restart; }
    /** Byte limit of the disconnect pool of a reorg, in DynamicMemoryUsage (see MnhReorgRestore). */
    unsigned int DisconnectedTxPoolBytes() const;
    uint64_t PruneAfterHeight() const { return nPruneAfterHeight; }
    /** Minimum free space (in GB) needed for data directory */
    uint64_t AssumedBlockchainSize() const { return m_assumed_blockchain_size; }
    /** Minimum free space (in GB) needed for data directory when pruned; Does not include prune target*/
    uint64_t AssumedChainStateSize() const { return m_assumed_chain_state_size; }
    /** Whether it is possible to mine blocks on demand (no retargeting) */
    bool MineBlocksOnDemand() const { return consensus.fPowNoRetargeting; }
    /** Return the chain type string */
    std::string GetChainTypeString() const { return ChainTypeToString(m_chain_type); }
    /** Return the chain type */
    ChainType GetChainType() const { return m_chain_type; }
    /** Return the list of hostnames to look up for DNS seeds */
    const std::vector<std::string>& DNSSeeds() const { return vSeeds; }
    const std::vector<unsigned char>& Base58Prefix(Base58Type type) const { return base58Prefixes[type]; }
    const std::string& Bech32HRP() const { return bech32_hrp; }
    const std::vector<uint8_t>& FixedSeeds() const { return vFixedSeeds; }
    const HeadersSyncParams& HeadersSync() const { return m_headers_sync_params; }

    std::optional<AssumeutxoData> AssumeutxoForHeight(int height) const
    {
        return FindFirst(m_assumeutxo_data, [&](const auto& d) { return d.height == height; });
    }
    std::optional<AssumeutxoData> AssumeutxoForBlockhash(const uint256& blockhash) const
    {
        return FindFirst(m_assumeutxo_data, [&](const auto& d) { return d.blockhash == blockhash; });
    }

    const ChainTxData& TxData() const { return chainTxData; }

    /**
     * VersionBitsParameters holds activation parameters
     */
    struct VersionBitsParameters {
        int64_t start_time;
        int64_t timeout;
        int min_activation_height;
    };

    struct DeploymentOptions {
        std::unordered_map<Consensus::DeploymentPos, VersionBitsParameters> version_bits_parameters{};
        std::unordered_map<Consensus::BuriedDeployment, int> activation_heights{};
    };

    /**
     * SigNetOptions holds configurations for creating a signet CChainParams.
     */
    struct SigNetOptions {
        DeploymentOptions dep_opts{};
        std::optional<std::vector<uint8_t>> challenge{};
        std::optional<std::vector<std::string>> seeds{};
    };

    /**
     * RegTestOptions holds configurations for creating a regtest CChainParams.
     */
    struct RegTestOptions {
        DeploymentOptions dep_opts{};
        bool fastprune{false};
        bool enforce_bip94{false};
        /** MNH: ASERT half-life in seconds, read by mnhregtest only (-mnhasert). 0 keeps the regtest retarget. */
        int64_t asert_half_life{0};
        /** MNH: relative capped ASERT (MNH-6.1), read only with asert_half_life > 0, mnhregtest only (-mnhasertrelative). */
        bool asert_relative{false};
        int64_t test_algo_height{0};
        /** MNH-19.3 (decision #5178.1): the anchor that the chain parameter carries, for a test chain. Null by default. */
        uint256 witness_prune_anchor{};
    };

    struct MainNetOptions {
        DeploymentOptions dep_opts{};
    };

    struct TestNetOptions {
        DeploymentOptions dep_opts{};
    };

    /**
     * MnhDevnetOptions holds the genesis and the stored parameters of mnhdevnet (MNH-58).
     */
    struct MnhDevnetOptions {
        DeploymentOptions dep_opts{};
        MnhDevnetGenesis genesis{};
    };

    static std::unique_ptr<const CChainParams> RegTest(const RegTestOptions& options);
    static std::unique_ptr<const CChainParams> RegTest() { const RegTestOptions opts{}; return RegTest(opts); }
    static std::unique_ptr<const CChainParams> MnhRegTest(const RegTestOptions& options);
    static std::unique_ptr<const CChainParams> MnhRegTest() { const RegTestOptions opts{}; return MnhRegTest(opts); }
    static std::unique_ptr<const CChainParams> SigNet(const SigNetOptions& options);
    static std::unique_ptr<const CChainParams> SigNet() { const SigNetOptions opts{}; return SigNet(opts); }
    static std::unique_ptr<const CChainParams> Main(const MainNetOptions& options);
    static std::unique_ptr<const CChainParams> Main() { const MainNetOptions opts{}; return Main(opts); }
    static std::unique_ptr<const CChainParams> TestNet(const TestNetOptions& options);
    static std::unique_ptr<const CChainParams> TestNet() { const TestNetOptions opts{}; return TestNet(opts); }
    static std::unique_ptr<const CChainParams> TestNet4(const TestNetOptions& options);
    static std::unique_ptr<const CChainParams> TestNet4() { const TestNetOptions opts{}; return TestNet4(opts); }
    static std::unique_ptr<const CChainParams> MnhDevnet(const MnhDevnetOptions& options);

protected:
    CChainParams() = default;

    Consensus::Params consensus;
    MessageStartChars pchMessageStart;
    uint16_t nDefaultPort;
    uint64_t nPruneAfterHeight;
    uint64_t m_assumed_blockchain_size;
    uint64_t m_assumed_chain_state_size;
    std::vector<std::string> vSeeds;
    std::vector<unsigned char> base58Prefixes[MAX_BASE58_TYPES];
    std::string bech32_hrp;
    ChainType m_chain_type;
    CBlock genesis;
    std::vector<uint8_t> vFixedSeeds;
    bool fDefaultConsistencyChecks;
    bool m_is_mockable_chain;
    bool m_swap_offers{false};
    bool m_mnh_consolidation{false};
    bool m_punish_consensus_invalid_tx{false};
    bool m_mlkem_transport{false};
    bool m_mnh_reorg_restore{false};
    bool m_cut_off_presync_restart{false};
    std::vector<AssumeutxoData> m_assumeutxo_data;
    ChainTxData chainTxData;
    HeadersSyncParams m_headers_sync_params;

    void ApplyDeploymentOptions(const DeploymentOptions& opts);
};

std::optional<ChainType> GetNetworkForMagic(const MessageStartChars& pchMessageStart);

/** The genesis block of mnhdevnet for the given header fields, in the fixed layout (MNH-58). */
CBlock MnhDevnetGenesisBlock(uint32_t time, uint32_t nonce, uint32_t bits);

/**
 * The lowest nonce below max_tries (at most 2^32) whose genesis header meets the target of bits and pow_limit.
 * Throws std::runtime_error when no nonce in range does (MNH-58).
 */
uint32_t MnhDevnetSearchNonce(uint32_t time, uint32_t bits, const uint256& pow_limit, uint64_t max_tries = uint64_t{1} << 32);

#endif // BITCOIN_KERNEL_CHAINPARAMS_H
