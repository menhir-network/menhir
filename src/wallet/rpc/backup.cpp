// Copyright (c) 2009-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chain.h>
#include <chainparams.h>
#include <clientversion.h>
#include <core_io.h>
#include <hash.h>
#include <interfaces/chain.h>
#include <key_io.h>
#include <merkleblock.h>
#include <node/types.h>
#include <random.h>
#include <rpc/util.h>
#include <script/descriptor.h>
#include <script/mnh_hd.h>
#include <script/script.h>
#include <script/solver.h>
#include <sync.h>
#include <uint256.h>
#include <util/bip32.h>
#include <util/check.h>
#include <util/fs.h>
#include <util/time.h>
#include <util/translation.h>
#include <wallet/bip39.h>
#include <wallet/export.h>
#include <wallet/rpc/util.h>
#include <wallet/rpc/backup.h>
#include <wallet/wallet.h>
#include <wallet/walletdb.h>

#include <cstdint>
#include <fstream>
#include <tuple>
#include <string>

#include <univalue.h>



using interfaces::FoundBlock;

namespace wallet {
RPCMethod importprunedfunds()
{
    return RPCMethod{
        "importprunedfunds",
        "Imports funds without rescan. Corresponding address or script must previously be included in wallet. Aimed towards pruned wallets. The end-user is responsible to import additional transactions that subsequently spend the imported outputs or rescan after the point in the blockchain the transaction is included.\n",
                {
                    {"rawtransaction", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "A raw transaction in hex funding an already-existing address in wallet"},
                    {"txoutproof", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The hex output from gettxoutproof that contains the transaction"},
                },
                RPCResult{RPCResult::Type::NONE, "", ""},
                RPCExamples{""},
        [](const RPCMethod& self, const JSONRPCRequest& request) -> UniValue
{
    std::shared_ptr<CWallet> const pwallet = GetWalletForJSONRPCRequest(request);
    if (!pwallet) return UniValue::VNULL;

    CMutableTransaction tx;
    if (!DecodeHexTx(tx, request.params[0].get_str())) {
        throw JSONRPCError(RPC_DESERIALIZATION_ERROR, "TX decode failed. Make sure the tx has at least one input.");
    }

    CMerkleBlock merkleBlock;
    SpanReader{ParseHexV(request.params[1], "proof")} >> merkleBlock;

    //Search partial merkle tree in proof for our transaction and index in valid block
    std::vector<Txid> vMatch;
    std::vector<unsigned int> vIndex;
    if (merkleBlock.txn.ExtractMatches(vMatch, vIndex) != merkleBlock.header.hashMerkleRoot) {
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Something wrong with merkleblock");
    }

    LOCK(pwallet->cs_wallet);
    int height;
    if (!pwallet->chain().findAncestorByHash(pwallet->GetLastBlockHash(), merkleBlock.header.GetHash(), FoundBlock().height(height))) {
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Block not found in chain");
    }

    std::vector<Txid>::const_iterator it;
    if ((it = std::find(vMatch.begin(), vMatch.end(), tx.GetHash())) == vMatch.end()) {
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Transaction given doesn't exist in proof");
    }

    unsigned int txnIndex = vIndex[it - vMatch.begin()];

    CTransactionRef tx_ref = MakeTransactionRef(tx);
    if (pwallet->IsMine(*tx_ref)) {
        pwallet->AddToWallet(std::move(tx_ref), TxStateConfirmed{merkleBlock.header.GetHash(), height, static_cast<int>(txnIndex)});
        return UniValue::VNULL;
    }

    throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "No addresses in wallet correspond to included transaction");
},
    };
}

RPCMethod removeprunedfunds()
{
    return RPCMethod{
        "removeprunedfunds",
        "(DEPRECATED) This feature will be removed in the next major release. Start menhird with the `-deprecatedrpc=removeprunedfunds` option in order to use this.\n"
        "Deletes the specified transaction from the wallet. Meant for use with pruned wallets and as a companion to importprunedfunds. This will affect wallet balances.\n",
                {
                    {"txid", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The hex-encoded id of the transaction you are deleting"},
                },
                RPCResult{RPCResult::Type::NONE, "", ""},
                RPCExamples{
                    HelpExampleCli("removeprunedfunds", "\"a8d0c0184dde994a09ec054286f1ce581bebf46446a512166eae7628734ea0a5\"") +
            "\nAs a JSON-RPC call\n"
            + HelpExampleRpc("removeprunedfunds", "\"a8d0c0184dde994a09ec054286f1ce581bebf46446a512166eae7628734ea0a5\"")
                },
        [](const RPCMethod& self, const JSONRPCRequest& request) -> UniValue
{
    std::shared_ptr<CWallet> const pwallet = GetWalletForJSONRPCRequest(request);
    if (!pwallet) return UniValue::VNULL;

    if (!pwallet->chain().rpcEnableDeprecated("removeprunedfunds")) {
        throw JSONRPCError(RPC_METHOD_DEPRECATED, "DEPRECATION WARNING: This feature will be removed in the next major release. Start menhird with the `-deprecatedrpc=removeprunedfunds` option in order to use this.");
    }

    LOCK(pwallet->cs_wallet);

    Txid hash{Txid::FromUint256(ParseHashV(request.params[0], "txid"))};
    std::vector<Txid> vHash;
    vHash.push_back(hash);
    if (auto res = pwallet->RemoveTxs(vHash); !res) {
        throw JSONRPCError(RPC_WALLET_ERROR, util::ErrorString(res).original);
    }

    return UniValue::VNULL;
},
    };
}

static int64_t GetImportTimestamp(const UniValue& data, int64_t now)
{
    if (data.exists("timestamp")) {
        const UniValue& timestamp = data["timestamp"];
        if (timestamp.isNum()) {
            return timestamp.getInt<int64_t>();
        } else if (timestamp.isStr() && timestamp.get_str() == "now") {
            return now;
        }
        throw JSONRPCError(RPC_TYPE_ERROR, strprintf("Expected number or \"now\" timestamp value for key. got type %s", uvTypeName(timestamp.type())));
    }
    throw JSONRPCError(RPC_TYPE_ERROR, "Missing required timestamp field for key");
}

//! Adds a new ranged slh() descriptor with its seed and its keypool in one transaction (MNH-8.2-r3), as SetMenhirSeed does for
//! sethdwords. Every write goes through the batch: a second batch opened inside the transaction would wait for the write lock
//! the transaction holds. A refused write aborts the transaction and takes the descriptor out of memory: no part of the import
//! is stored and the wallet is left as it was before the call.
static DescriptorScriptPubKeyMan& AddRangedSeedDescriptor(CWallet& wallet, WalletDescriptor& w_desc, const FlatSigningProvider& keys, const CKeyingMaterial& seed) EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet)
{
    const std::string not_written{"Error: The seed of this descriptor could not be written to the wallet database"};
    WalletBatch batch(wallet.GetDatabase());
    if (!batch.TxnBegin()) throw JSONRPCError(RPC_WALLET_ERROR, not_written);
    std::optional<uint256> added;
    // Every write of the import is inside the try. A write that returns false ends in an error, and so does one that throws
    // (TopUpWithDB throws when the write of its keypool cache fails). Either way the transaction is aborted and the descriptor
    // manager leaves memory: the import stores nothing and the wallet is as it was before the call (MNH-8.2-r4).
    try {
        auto spk_manager_res{wallet.AddWalletDescriptor(batch, w_desc, keys)};
        if (!spk_manager_res) throw JSONRPCError(RPC_WALLET_ERROR, util::ErrorString(spk_manager_res).original);
        DescriptorScriptPubKeyMan& spk_manager{spk_manager_res.value().get()};
        added = spk_manager.GetID();
        if (!batch.WriteDescriptorCacheItems(*added, w_desc.cache) || !spk_manager.SetRangedEntropy(batch, seed) ||
            !spk_manager.TopUpWithDB(batch) || !batch.TxnCommit()) {
            throw JSONRPCError(RPC_WALLET_ERROR, not_written);
        }
        return spk_manager;
    } catch (const UniValue&) {
        // A refused write, or the error of AddWalletDescriptor: the caller gets that error as it is
        batch.TxnAbort();
        if (added) wallet.RemoveScriptPubKeyMan(*added);
        throw;
    } catch (...) {
        // A write that throws: it ends like a refused write
        batch.TxnAbort();
        if (added) wallet.RemoveScriptPubKeyMan(*added);
        throw JSONRPCError(RPC_WALLET_ERROR, not_written);
    }
}

static UniValue ProcessDescriptorImport(CWallet& wallet, const UniValue& data, const int64_t timestamp) EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet)
{
    UniValue warnings(UniValue::VARR);
    UniValue result(UniValue::VOBJ);

    try {
        if (!data.exists("desc")) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Descriptor not found.");
        }

        // Transport copy, not owned here: an slh() descriptor may carry a secret; the request owns this string (MNH-52).
        const std::string& descriptor = data["desc"].get_str();
        const bool active = data.exists("active") ? data["active"].get_bool() : false;
        const std::string label{LabelFromValue(data["label"])};

        // Parse descriptor string
        FlatSigningProvider keys;
        const P2MRSecretsWipeOnExit wipe_keys{keys}; // The imported SLH-DSA secrets, wiped on every path (MNH-8.6)
        std::string error;
        auto parsed_descs = Parse(descriptor, keys, error, /* require_checksum = */ true);
        if (parsed_descs.empty()) {
            throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, error);
        }
        std::optional<bool> internal;
        if (data.exists("internal")) {
            if (parsed_descs.size() > 1) {
                throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Cannot have multipath descriptor while also specifying \'internal\'");
            }
            internal = data["internal"].get_bool();
        }

        // Range check
        std::optional<bool> is_ranged;
        int64_t range_start = 0, range_end = 1, next_index = 0;
        if (!parsed_descs.at(0)->IsRange() && data.exists("range")) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Range should not be specified for an un-ranged descriptor");
        } else if (parsed_descs.at(0)->IsRange()) {
            if (data.exists("range")) {
                auto range = ParseDescriptorRange(data["range"]);
                range_start = range.first;
                range_end = range.second + 1; // Specified range end is inclusive, but we need range end as exclusive
            } else {
                warnings.push_back("Range not given, using default keypool range");
                range_start = 0;
                range_end = wallet.m_keypool_size;
            }
            next_index = range_start;
            is_ranged = true;

            if (data.exists("next_index")) {
                next_index = data["next_index"].getInt<int64_t>();
                // bound checks
                if (next_index < range_start || next_index >= range_end) {
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "next_index is out of range");
                }
            }
        }

        // Active descriptors must be ranged
        if (active && !parsed_descs.at(0)->IsRange()) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Active descriptors must be ranged");
        }

        // Multipath descriptors should not have a label
        if (parsed_descs.size() > 1 && data.exists("label")) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Multipath descriptors should not have a label");
        }

        // Ranged descriptors should not have a label
        if (is_ranged.has_value() && is_ranged.value() && data.exists("label")) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Ranged descriptors should not have a label");
        }

        bool desc_internal = internal.has_value() && internal.value();
        // Internal addresses should not have a label either
        if (desc_internal && data.exists("label")) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Internal addresses should not have a label");
        }

        // Combo descriptor check
        if (active && !parsed_descs.at(0)->IsSingleType()) {
            throw JSONRPCError(RPC_WALLET_ERROR, "Combo descriptors cannot be set to active");
        }

        // If the wallet disabled private keys, abort if private keys exist
        if (wallet.IsWalletFlagSet(WALLET_FLAG_DISABLE_PRIVATE_KEYS) && (!keys.keys.empty() || !keys.p2mr_secret_keys.empty())) {
            throw JSONRPCError(RPC_WALLET_ERROR, "Cannot import private keys to a wallet with private keys disabled");
        }

        for (size_t j = 0; j < parsed_descs.size(); ++j) {
            auto parsed_desc = std::move(parsed_descs[j]);
            if (parsed_descs.size() == 2) {
                desc_internal = j == 1;
            } else if (parsed_descs.size() > 2) {
                CHECK_NONFATAL(!desc_internal);
            }
            // Expand to check whether the descriptor can be derived at the first index.
            FlatSigningProvider expand_keys;
            const P2MRSecretsWipeOnExit wipe_expand_keys{expand_keys};
            std::vector<CScript> scripts;
            if (!parsed_desc->Expand(0, keys, scripts, expand_keys)) {
                throw JSONRPCError(RPC_WALLET_ERROR, "Cannot expand descriptor. Probably because of hardened derivations without private keys provided");
            }

            for (const auto& w : parsed_desc->Warnings()) {
               warnings.push_back(w);
            }

            // If private keys are enabled, check some things.
            if (!wallet.IsWalletFlagSet(WALLET_FLAG_DISABLE_PRIVATE_KEYS)) {
                // MNH-8.1: the SLH-DSA secrets of mr() travel in keys.p2mr_secret_keys, as the WIF keys do in keys.keys.
                if (keys.keys.empty() && !parsed_desc->HavePrivateKeys(keys)) {
                    throw JSONRPCError(RPC_WALLET_ERROR, "Cannot import descriptor without private keys to a wallet with private keys enabled");
                }
                if (!parsed_desc->HavePrivateKeys(keys)) {
                    warnings.push_back("Not all private keys provided. Some wallet functionality may return unexpected errors");
                }
            }

            // If this is an unused(KEY) descriptor, check that the wallet doesn't already have other descriptors with this key
            if (!parsed_desc->HasScripts()) {
                if (wallet.IsWalletFlagSet(WALLET_FLAG_DISABLE_PRIVATE_KEYS)) {
                    throw JSONRPCError(RPC_WALLET_ERROR, "Cannot import unused() to wallet without private keys enabled");
                }
                // Unused descriptors must contain a single key.
                // Earlier checks will have enforced that this key is either a private key when private keys are enabled,
                // or that this key is a public key when private keys are disabled.
                // If we can retrieve the corresponding private key from the wallet, then this key is already in the wallet
                // and we should not import it.
                std::set<CPubKey> pubkeys;
                std::set<CExtPubKey> extpubs;
                parsed_desc->GetPubKeys(pubkeys, extpubs);
                std::transform(extpubs.begin(), extpubs.end(), std::inserter(pubkeys, pubkeys.begin()), [](const CExtPubKey& xpub) { return xpub.pubkey; });
                CHECK_NONFATAL(pubkeys.size() == 1);
                if (wallet.GetKey(pubkeys.begin()->GetID())) {
                    throw JSONRPCError(RPC_WALLET_ERROR, "Cannot import an unused() descriptor when its private key is already in the wallet");
                }
            }

            // The MASTER of a private ranged descriptor is kept as its 64 bytes k || c in the seed record of the descriptor (MNH-8.2),
            // never inside the descriptor, which keeps its public form. It must be the MASTER of this chain.
            std::optional<RangedMaster> master{GetRangedMaster(*parsed_desc)};
            if (master) {
                // A MASTER is private material: a wallet with private keys disabled cannot hold it. Refused before any write.
                // SetRangedEntropy asserts this, so the RPC must never reach it (MNH-8.2-r4).
                if (wallet.IsWalletFlagSet(WALLET_FLAG_DISABLE_PRIVATE_KEYS)) {
                    throw JSONRPCError(RPC_WALLET_ERROR, "Cannot import a ranged slh() with its MASTER: private keys are disabled for this wallet");
                }
                const uint32_t version{Params().GetChainType() == ChainType::MAIN ? mnh_hd::VERSION_MAIN : mnh_hd::VERSION_TEST};
                if (master->version != version) {
                    throw JSONRPCError(RPC_WALLET_ERROR, "Cannot import a ranged slh() whose MASTER is for another chain: its version is not this chain's");
                }
                parsed_desc = WithoutRangedMaster(*parsed_desc);
            }

            WalletDescriptor w_desc(std::move(parsed_desc), timestamp, range_start, range_end, next_index);

            // A new ranged slh() with its MASTER: its descriptor, its seed and its keypool are one transaction, so a refused seed
            // write leaves no descriptor without its seed (MNH-8.2-r3). Every other descriptor keeps the path below.
            DescriptorScriptPubKeyMan* spk_manager{nullptr};
            if (master && !wallet.GetDescriptorScriptPubKeyMan(w_desc)) {
                spk_manager = &AddRangedSeedDescriptor(wallet, w_desc, keys, master->kc);
            } else {
                // Add descriptor to the wallet
                auto spk_manager_res = wallet.AddWalletDescriptor(w_desc, keys, label, desc_internal);

                if (!spk_manager_res) {
                    throw JSONRPCError(RPC_WALLET_ERROR, strprintf("Could not add descriptor '%s': %s", descriptor, util::ErrorString(spk_manager_res).original));
                }

                spk_manager = &spk_manager_res.value().get();
            }

            // The MASTER goes into the seed record of the descriptor, in one transaction with its keypool. A repeated import of the
            // same descriptor keeps the seed the wallet has: the identity is the same, so is the MASTER (MNH-8.2).
            if (master && !spk_manager->HasRangedEntropy()) {
                WalletBatch batch(wallet.GetDatabase());
                if (!batch.TxnBegin()) {
                    throw JSONRPCError(RPC_WALLET_ERROR, "Error: The seed of this descriptor could not be written to the wallet database");
                }
                if (!spk_manager->SetRangedEntropy(batch, master->kc) || !spk_manager->TopUpWithDB(batch) || !batch.TxnCommit()) {
                    batch.TxnAbort();
                    throw JSONRPCError(RPC_WALLET_ERROR, "Error: The seed of this descriptor could not be written to the wallet database");
                }
            }

            // Set descriptor as active if necessary
            if (active) {
                if (!w_desc.descriptor->GetOutputType()) {
                    warnings.push_back("Unknown output type, cannot set descriptor to active.");
                } else {
                    wallet.AddActiveScriptPubKeyMan(spk_manager->GetID(), *w_desc.descriptor->GetOutputType(), desc_internal);
                }
            } else {
                if (w_desc.descriptor->GetOutputType()) {
                    wallet.DeactivateScriptPubKeyMan(spk_manager->GetID(), *w_desc.descriptor->GetOutputType(), desc_internal);
                }
            }
        }

        result.pushKV("success", UniValue(true));
    } catch (const UniValue& e) {
        result.pushKV("success", UniValue(false));
        result.pushKV("error", e);
    }
    PushWarnings(warnings, result);
    return result;
}

RPCMethod importdescriptors()
{
    return RPCMethod{
        "importdescriptors",
        "Import descriptors. This will trigger a rescan of the blockchain based on the earliest timestamp of all descriptors being imported. Requires a new wallet backup.\n"
        "When importing descriptors with multipath key expressions, if the multipath specifier contains exactly two elements, the descriptor produced from the second element will be imported as an internal descriptor.\n"
            "\nNote: This call can take over an hour to complete if using an early timestamp; during that time, other rpc calls\n"
            "may report that the imported keys, addresses or scripts exist but related transactions are still missing.\n"
            "The rescan is significantly faster if block filters are available (using startup option \"-blockfilterindex=1\").\n",
                {
                    {"requests", RPCArg::Type::ARR, RPCArg::Optional::NO, "Data to be imported",
                        {
                            {"", RPCArg::Type::OBJ, RPCArg::Optional::OMITTED, "",
                                {
                                    {"desc", RPCArg::Type::STR, RPCArg::Optional::NO, "Descriptor to import."},
                                    {"active", RPCArg::Type::BOOL, RPCArg::Default{false}, "Set this descriptor to be the active descriptor for the corresponding output type/externality"},
                                    {"range", RPCArg::Type::RANGE, RPCArg::Optional::OMITTED, "If a ranged descriptor is used, this specifies the end or the range (in the form [begin,end]) to import"},
                                    {"next_index", RPCArg::Type::NUM, RPCArg::Optional::OMITTED, "If a ranged descriptor is set to active, this specifies the next index to generate addresses from"},
                                    {"timestamp", RPCArg::Type::NUM, RPCArg::Optional::NO, "Time from which to start rescanning the blockchain for this descriptor, in " + UNIX_EPOCH_TIME + "\n"
                                        "Use the string \"now\" to substitute the current synced blockchain time.\n"
                                        "\"now\" can be specified to bypass scanning, for outputs which are known to never have been used, and\n"
                                        "0 can be specified to scan the entire blockchain. Blocks up to 2 hours before the earliest timestamp\n"
                                        "of all descriptors being imported will be scanned as well as the mempool.",
                                        RPCArgOptions{.type_str={"timestamp | \"now\"", "integer / string"}}
                                    },
                                    {"internal", RPCArg::Type::BOOL, RPCArg::Default{false}, "Whether matching outputs should be treated as not incoming payments (e.g. change)"},
                                    {"label", RPCArg::Type::STR, RPCArg::Default{""}, "Label to assign to the address, only allowed with internal=false. Disabled for ranged descriptors"},
                                },
                            },
                        },
                        RPCArgOptions{.oneline_description="requests"}},
                },
                RPCResult{
                    RPCResult::Type::ARR, "", "Response is an array with the same size as the input that has the execution result",
                    {
                        {RPCResult::Type::OBJ, "", "",
                        {
                            {RPCResult::Type::BOOL, "success", ""},
                            {RPCResult::Type::ARR, "warnings", /*optional=*/true, "",
                            {
                                {RPCResult::Type::STR, "", ""},
                            }},
                            {RPCResult::Type::OBJ, "error", /*optional=*/true, "",
                            {
                                {RPCResult::Type::NUM, "code", "JSONRPC error code"},
                                {RPCResult::Type::STR, "message", "JSONRPC error message"},
                            }},
                        }},
                    }
                },
                RPCExamples{
                    HelpExampleCli("importdescriptors", "'[{ \"desc\": \"<my descriptor>\", \"timestamp\":1455191478, \"internal\": true }, "
                                          "{ \"desc\": \"<my descriptor 2>\", \"label\": \"example 2\", \"timestamp\": 1455191480 }]'") +
                    HelpExampleCli("importdescriptors", "'[{ \"desc\": \"<my descriptor>\", \"timestamp\":1455191478, \"active\": true, \"range\": [0,100], \"label\": \"<my bech32 wallet>\" }]'")
                },
        [](const RPCMethod& self, const JSONRPCRequest& main_request) -> UniValue
{
    std::shared_ptr<CWallet> const pwallet = GetWalletForJSONRPCRequest(main_request);
    if (!pwallet) return UniValue::VNULL;
    CWallet& wallet{*pwallet};

    WalletRescanReserver reserver(*pwallet);
    if (!reserver.reserve(/*with_passphrase=*/true)) {
        throw JSONRPCError(RPC_WALLET_ERROR, "Wallet is currently rescanning. Abort existing rescan or wait.");
    }

    // Make sure the results are valid at least up to the most recent block
    // the user could have gotten from another RPC command prior to now
    wallet.BlockUntilSyncedToCurrentChain();

    // Ensure that the wallet is not locked for the remainder of this RPC, as
    // the passphrase is used to top up the keypool.
    LOCK(pwallet->m_relock_mutex);

    const UniValue& requests = main_request.params[0];
    const int64_t minimum_timestamp = 1;
    int64_t now = 0;
    int64_t lowest_timestamp = 0;
    bool rescan = false;
    UniValue response(UniValue::VARR);
    {
        LOCK(pwallet->cs_wallet);
        EnsureWalletIsUnlocked(*pwallet);

        CHECK_NONFATAL(pwallet->chain().findBlock(pwallet->GetLastBlockHash(), FoundBlock().time(lowest_timestamp).mtpTime(now)));

        // Get all timestamps and extract the lowest timestamp
        for (const UniValue& request : requests.getValues()) {
            // This throws an error if "timestamp" doesn't exist
            const int64_t timestamp = std::max(GetImportTimestamp(request, now), minimum_timestamp);
            const UniValue result = ProcessDescriptorImport(*pwallet, request, timestamp);
            response.push_back(result);

            if (lowest_timestamp > timestamp ) {
                lowest_timestamp = timestamp;
            }

            // If we know the chain tip, and at least one request was successful then allow rescan
            if (!rescan && result["success"].get_bool()) {
                rescan = true;
            }
        }
        pwallet->ConnectScriptPubKeyManNotifiers();
        pwallet->RefreshAllTXOs();
    }

    // Rescan the blockchain using the lowest timestamp
    if (rescan) {
        int64_t scanned_time = pwallet->RescanFromTime(lowest_timestamp, reserver);
        pwallet->ResubmitWalletTransactions(node::TxBroadcast::MEMPOOL_NO_BROADCAST, /*force=*/true);

        if (pwallet->IsAbortingRescan()) {
            throw JSONRPCError(RPC_MISC_ERROR, "Rescan aborted by user.");
        }

        if (scanned_time > lowest_timestamp) {
            std::vector<UniValue> results = response.getValues();
            response.clear();
            response.setArray();

            // Compose the response
            for (unsigned int i = 0; i < requests.size(); ++i) {
                const UniValue& request = requests.getValues().at(i);

                // If the descriptor timestamp is within the successfully scanned
                // range, or if the import result already has an error set, let
                // the result stand unmodified. Otherwise replace the result
                // with an error message.
                if (scanned_time <= GetImportTimestamp(request, now) || results.at(i).exists("error")) {
                    response.push_back(results.at(i));
                } else {
                    std::string error_msg{strprintf("Rescan failed for descriptor with timestamp %d. There "
                            "was an error reading a block from time %d, which is after or within %d seconds "
                            "of key creation, and could contain transactions pertaining to the desc. As a "
                            "result, transactions and coins using this desc may not appear in the wallet.",
                            GetImportTimestamp(request, now), scanned_time - TIMESTAMP_WINDOW - 1, TIMESTAMP_WINDOW)};
                    if (pwallet->chain().havePruned()) {
                        error_msg += strprintf(" This error could be caused by pruning or data corruption "
                                "(see menhird log for details) and could be dealt with by downloading and "
                                "rescanning the relevant blocks (see -reindex option and rescanblockchain RPC).");
                    } else if (pwallet->chain().hasAssumedValidChain()) {
                        error_msg += strprintf(" This error is likely caused by an in-progress assumeutxo "
                                "background sync. Check logs or getchainstates RPC for assumeutxo background "
                                "sync progress and try again later.");
                    } else {
                        error_msg += strprintf(" This error could potentially caused by data corruption. If "
                                "the issue persists you may want to reindex (see -reindex option).");
                    }

                    UniValue result = UniValue(UniValue::VOBJ);
                    result.pushKV("success", UniValue(false));
                    result.pushKV("error", JSONRPCError(RPC_MISC_ERROR, error_msg));
                    response.push_back(std::move(result));
                }
            }
        }
    }

    return response;
},
    };
}

RPCMethod listdescriptors()
{
    return RPCMethod{
        "listdescriptors",
        "List all descriptors present in a wallet.\n",
        {
            {"private", RPCArg::Type::BOOL, RPCArg::Default{false}, "Show private descriptors."}
        },
        RPCResult{RPCResult::Type::OBJ, "", "", {
            {RPCResult::Type::STR, "wallet_name", "Name of wallet this operation was performed on"},
            {RPCResult::Type::ARR, "descriptors", "Array of descriptor objects (sorted by descriptor string representation)",
            {
                {RPCResult::Type::OBJ, "", "", {
                    {RPCResult::Type::STR, "desc", "Descriptor string representation"},
                    {RPCResult::Type::NUM, "timestamp", "The creation time of the descriptor"},
                    {RPCResult::Type::BOOL, "active", "Whether this descriptor is currently used to generate new addresses"},
                    {RPCResult::Type::BOOL, "internal", /*optional=*/true, "True if this descriptor is used to generate change addresses. False if this descriptor is used to generate receiving addresses; defined only for active descriptors"},
                    {RPCResult::Type::ARR_FIXED, "range", /*optional=*/true, "Defined only for ranged descriptors", {
                        {RPCResult::Type::NUM, "", "Range start inclusive"},
                        {RPCResult::Type::NUM, "", "Range end inclusive"},
                    }},
                    {RPCResult::Type::NUM, "next", /*optional=*/true, "Same as next_index field. Kept for compatibility reason."},
                    {RPCResult::Type::NUM, "next_index", /*optional=*/true, "The next index to generate addresses from; defined only for ranged descriptors"},
                }},
            }}
        }},
        RPCExamples{
            HelpExampleCli("listdescriptors", "") + HelpExampleRpc("listdescriptors", "")
            + HelpExampleCli("listdescriptors", "true") + HelpExampleRpc("listdescriptors", "true")
        },
        [](const RPCMethod& self, const JSONRPCRequest& request) -> UniValue
{
    const std::shared_ptr<const CWallet> wallet = GetWalletForJSONRPCRequest(request);
    if (!wallet) return UniValue::VNULL;

    const bool priv = !request.params[0].isNull() && request.params[0].get_bool();
    if (wallet->IsWalletFlagSet(WALLET_FLAG_DISABLE_PRIVATE_KEYS) && priv) {
        throw JSONRPCError(RPC_WALLET_ERROR, "Can't get private descriptor string for watch-only wallets");
    }
    if (priv) {
        EnsureWalletIsUnlocked(*wallet);
    }

    LOCK(wallet->cs_wallet);
    util::Expected<std::vector<WalletDescInfo>, std::string> exported = ExportDescriptors(*wallet, priv);
    if (!exported) {
        throw JSONRPCError(RPC_WALLET_ERROR, exported.error());
    }
    // Moved, not copied: a second copy of the exported descriptors would be one more unwiped secret (MNH-52).
    std::vector<WalletDescInfo> wallet_descriptors{std::move(*exported)};

    std::sort(wallet_descriptors.begin(), wallet_descriptors.end(), [](const auto& a, const auto& b) {
        return a.descriptor < b.descriptor;
    });

    UniValue descriptors(UniValue::VARR);
    for (const WalletDescInfo& info : wallet_descriptors) {
        UniValue spk(UniValue::VOBJ);
        // The one transport copy into UniValue, which takes a plain std::string (MNH-52).
        spk.pushKV("desc", std::string{info.descriptor.begin(), info.descriptor.end()});
        spk.pushKV("timestamp", info.creation_time);
        spk.pushKV("active", info.active);
        if (info.internal.has_value()) {
            spk.pushKV("internal", info.internal.value());
        }
        if (info.range.has_value()) {
            UniValue range(UniValue::VARR);
            range.push_back(info.range->first);
            range.push_back(info.range->second - 1);
            spk.pushKV("range", std::move(range));
            spk.pushKV("next", info.next_index);
            spk.pushKV("next_index", info.next_index);
        }
        descriptors.push_back(std::move(spk));
    }

    UniValue response(UniValue::VOBJ);
    response.pushKV("wallet_name", wallet->GetName());
    response.pushKV("descriptors", std::move(descriptors));

    return response;
},
    };
}

RPCMethod backupwallet()
{
    return RPCMethod{
        "backupwallet",
        "Safely copies the current wallet file to the specified destination, which can either be a directory or a path with a filename.\n",
                {
                    {"destination", RPCArg::Type::STR, RPCArg::Optional::NO, "The destination directory or file"},
                },
                RPCResult{RPCResult::Type::NONE, "", ""},
                RPCExamples{
                    HelpExampleCli("backupwallet", "\"backup.dat\"")
            + HelpExampleRpc("backupwallet", "\"backup.dat\"")
                },
        [](const RPCMethod& self, const JSONRPCRequest& request) -> UniValue
{
    const std::shared_ptr<const CWallet> pwallet = GetWalletForJSONRPCRequest(request);
    if (!pwallet) return UniValue::VNULL;

    // Make sure the results are valid at least up to the most recent block
    // the user could have gotten from another RPC command prior to now
    pwallet->BlockUntilSyncedToCurrentChain();

    LOCK(pwallet->cs_wallet);

    std::string strDest = request.params[0].get_str();
    if (!pwallet->BackupWallet(strDest)) {
        throw JSONRPCError(RPC_WALLET_ERROR, "Error: Wallet backup failed!");
    }

    return UniValue::VNULL;
},
    };
}


RPCMethod restorewallet()
{
    return RPCMethod{
        "restorewallet",
        "Restores and loads a wallet from backup.\n"
        "\nThe rescan is significantly faster if block filters are available"
        "\n(using startup option \"-blockfilterindex=1\").\n",
        {
            {"wallet_name", RPCArg::Type::STR, RPCArg::Optional::NO, "The name that will be applied to the restored wallet"},
            {"backup_file", RPCArg::Type::STR, RPCArg::Optional::NO, "The backup file that will be used to restore the wallet."},
            {"load_on_startup", RPCArg::Type::BOOL, RPCArg::Optional::OMITTED, "Save wallet name to persistent settings and load on startup. True to add wallet to startup list, false to remove, null to leave unchanged."},
        },
        RPCResult{
            RPCResult::Type::OBJ, "", "",
            {
                {RPCResult::Type::STR, "name", "The wallet name if restored successfully."},
                {RPCResult::Type::ARR, "warnings", /*optional=*/true, "Warning messages, if any, related to restoring and loading the wallet.",
                {
                    {RPCResult::Type::STR, "", ""},
                }},
            }
        },
        RPCExamples{
            HelpExampleCli("restorewallet", "\"testwallet\" \"home\\backups\\backup-file.bak\"")
            + HelpExampleRpc("restorewallet", R"("testwallet", "home\\backups\\backup-file.bak")")
            + HelpExampleCliNamed("restorewallet", {{"wallet_name", "testwallet"}, {"backup_file", "home\\backups\\backup-file.bak"}, {"load_on_startup", true}})
            + HelpExampleRpcNamed("restorewallet", {{"wallet_name", "testwallet"}, {"backup_file", "home\\backups\\backup-file.bak"}, {"load_on_startup", true}})
        },
        [](const RPCMethod& self, const JSONRPCRequest& request) -> UniValue
{

    WalletContext& context = EnsureWalletContext(request.context);

    auto backup_file = fs::u8path(request.params[1].get_str());

    std::string wallet_name = request.params[0].get_str();

    std::optional<bool> load_on_start = request.params[2].isNull() ? std::nullopt : std::optional<bool>(request.params[2].get_bool());

    DatabaseStatus status;
    bilingual_str error;
    std::vector<bilingual_str> warnings;

    const std::shared_ptr<CWallet> wallet = RestoreWallet(context, backup_file, wallet_name, load_on_start, status, error, warnings);

    HandleWalletError(wallet, status, error);

    UniValue obj(UniValue::VOBJ);
    obj.pushKV("name", wallet->GetName());
    PushWarnings(warnings, obj);

    return obj;

},
    };
}
namespace {
//! The descriptor of one chain of the Menhir seed: mr(slh(IDENTITY/1024h/COIN h/0h/CHANGE h/*h)) (ADR 0015, steps 5-6).
std::string SeedDescriptor(const std::string& identity, uint32_t coin, uint32_t change)
{
    return strprintf("mr(slh(%s/1024h/%uh/0h/%uh/*h))", identity, coin, change);
}

//! The public identity of the seed: the public half of its MASTER, the only form the wallet keeps (MNH-8.2).
std::string SeedIdentity(std::span<const unsigned char, bip39::ENTROPY_SIZE> entropy)
{
    const uint32_t version{Params().GetChainType() == ChainType::MAIN ? mnh_hd::VERSION_MAIN : mnh_hd::VERSION_TEST};
    const mnh_hd::Node master{mnh_hd::Node::Master(entropy)};
    return std::string{mnh_hd::EncodeIdentity(version, mnh_hd::IdentityOf(master))};
}

//! The seed entropy of a descriptor manager that holds `size` bytes of it, or nullopt (MNH-8.2): 32 bytes for the words of
//! sethdwords, 64 for an imported MASTER. The answer does not depend on the order of GetAllScriptPubKeyMans(), a set ordered
//! by pointer (AUD-20261202-1). The wallet must be unlocked if it is encrypted.
std::optional<CKeyingMaterial> FindRangedEntropy(const CWallet& wallet, size_t size) EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet)
{
    for (ScriptPubKeyMan* spkm : wallet.GetAllScriptPubKeyMans()) {
        auto* desc_spkm{dynamic_cast<DescriptorScriptPubKeyMan*>(spkm)};
        std::optional<CKeyingMaterial> entropy{desc_spkm ? desc_spkm->RangedEntropy() : std::nullopt};
        if (entropy && entropy->size() == size) return entropy;
    }
    return std::nullopt;
}

//! True if a descriptor holds seed entropy that cannot be read, an encrypted record that does not decrypt (MNH-8.2). Such a
//! record may be the words, so it is never reported as an imported MASTER.
bool HoldsUnreadableEntropy(const CWallet& wallet) EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet)
{
    for (ScriptPubKeyMan* spkm : wallet.GetAllScriptPubKeyMans()) {
        auto* desc_spkm{dynamic_cast<DescriptorScriptPubKeyMan*>(spkm)};
        if (desc_spkm && desc_spkm->HasRangedEntropy() && !desc_spkm->RangedEntropy()) return true;
    }
    return false;
}
} // namespace

void SetMenhirSeed(CWallet& wallet, const CKeyingMaterial& entropy)
{
    // Both change descriptors, their entropy and their keypools are written in one transaction. Every write of the seed
    // goes through its batch: a batch opened inside the transaction would wait for the write lock the transaction holds.
    // A refused write aborts the transaction, and the descriptors added so far leave memory with it, so no part of the
    // seed is stored (MNH-8.2).
    const std::string not_written{"Error: The seed could not be written to the wallet database. Nothing was stored, so sethdwords can be run again"};
    const std::string identity{SeedIdentity(std::span<const unsigned char, bip39::ENTROPY_SIZE>(entropy.data(), entropy.size()))};
    const uint32_t coin{Params().GetChainType() == ChainType::MAIN ? 0U : 1U};
    const int64_t now{GetTime()};
    WalletBatch batch(wallet.GetDatabase());
    if (!batch.TxnBegin()) throw JSONRPCError(RPC_WALLET_ERROR, not_written);
    std::vector<uint256> added;
    std::vector<std::pair<uint256, bool>> activations;
    try {
        for (const uint32_t change : {0U, 1U}) {
            FlatSigningProvider keys;
            std::string error;
            auto parsed{Parse(SeedDescriptor(identity, coin, change), keys, error, /*require_checksum=*/false)};
            if (parsed.size() != 1) throw JSONRPCError(RPC_INTERNAL_ERROR, "Error: The seed descriptor could not be built");
            WalletDescriptor w_desc(std::move(parsed[0]), now, 0, MNH_SEED_KEYPOOL_SIZE, 0);
            auto spkm_res{wallet.AddWalletDescriptor(batch, w_desc, keys)};
            if (!spkm_res) throw JSONRPCError(RPC_WALLET_ERROR, util::ErrorString(spkm_res).original);
            DescriptorScriptPubKeyMan& spkm{spkm_res.value().get()};
            added.push_back(spkm.GetID());
            // The keypool is filled once the entropy is there: the descriptor could not derive without it.
            // Both descriptors are activated under the p2mr type in the same transaction, receive (0')
            // external and change (1') internal, so getnewaddress, getrawchangeaddress and the automatic
            // change reach them (MNH-8.3). The record is written here and loaded into memory after the
            // commit: an aborted transaction leaves neither a record nor an activation behind.
            const bool internal{change == 1U};
            if (!spkm.SetRangedEntropy(batch, entropy) || !spkm.TopUpWithDB(batch) ||
                !batch.WriteActiveScriptPubKeyMan(static_cast<uint8_t>(OutputType::P2MR), spkm.GetID(), internal)) {
                throw JSONRPCError(RPC_WALLET_ERROR, not_written);
            }
            activations.emplace_back(spkm.GetID(), internal);
        }
        if (!batch.TxnCommit()) throw JSONRPCError(RPC_WALLET_ERROR, not_written);
    } catch (...) {
        batch.TxnAbort();
        for (const uint256& id : added) wallet.RemoveScriptPubKeyMan(id);
        throw;
    }
    // Activated only once the records are committed: a failed transaction leaves no activation in memory either.
    for (const auto& [id, internal] : activations) {
        wallet.LoadActiveScriptPubKeyMan(id, OutputType::P2MR, internal);
    }
}

RPCMethod sethdwords()
{
    return RPCMethod{
        "sethdwords",
        "Creates the Menhir seed of a blank descriptor wallet (ADR 0015): 32 bytes of entropy, written as 24 BIP-39 words.\n"
        "\nWithout an argument the entropy is drawn at random. With the 24 words of an existing seed the checksum is verified and\n"
        "their entropy is used: that is how a wallet is restored.\n"
        "\nThe receive (0') and change (1') descriptors of account 0' are imported and their keypools (100 keys each) are filled.\n"
        "\nOnly on a blank wallet. Refused if the wallet has keys, transactions or seed words already, and if its private keys are\n"
        "disabled. A seed is never replaced or added to.\n"
        "\nThe wallet does not rescan the chain on a restore: run rescanblockchain to find the payments made before it.\n"
        "\nOn an unencrypted wallet the entropy is stored in the wallet database in the clear. On an encrypted wallet it is stored\n"
        "encrypted, and the wallet must be unlocked first.\n"
        "\nPass the words with menhir-cli -stdin so that they do not land in the shell history.\n",
        {
            {"words", RPCArg::Type::STR, RPCArg::Optional::OMITTED, "The 24 English BIP-39 words of the seed, separated by spaces. Omit to draw a new seed."},
        },
        RPCResult{RPCResult::Type::NONE, "", ""},
        RPCExamples{
            HelpExampleCli("sethdwords", "")
            + HelpExampleRpc("sethdwords", "")
            + HelpExampleCli("-stdin sethdwords", "< words.txt")
        },
        [](const RPCMethod& self, const JSONRPCRequest& request) -> UniValue
{
    std::shared_ptr<CWallet> pwallet{GetWalletForJSONRPCRequest(request)};
    if (!pwallet) return UniValue::VNULL;
    CWallet& wallet{*pwallet};
    LOCK(wallet.cs_wallet);

    if (wallet.IsWalletFlagSet(WALLET_FLAG_DISABLE_PRIVATE_KEYS)) {
        throw JSONRPCError(RPC_WALLET_ERROR, "Error: Private keys are disabled for this wallet");
    }
    // The seed of an encrypted wallet is read only while it is unlocked: the unlock comes before the test for a seed.
    EnsureWalletIsUnlocked(wallet);
    if (FindRangedEntropy(wallet, bip39::ENTROPY_SIZE) || HoldsUnreadableEntropy(wallet)) {
        throw JSONRPCError(RPC_WALLET_ERROR, "Error: This wallet already has seed words; sethdwords never replaces a seed");
    }
    if (!wallet.GetAllScriptPubKeyMans().empty() || !wallet.mapWallet.empty()) {
        throw JSONRPCError(RPC_WALLET_ERROR, "Error: sethdwords needs a blank wallet, but this wallet has keys or transactions");
    }

    CKeyingMaterial entropy;
    if (request.params[0].isNull()) {
        entropy.resize(bip39::ENTROPY_SIZE);
        GetStrongRandBytes(entropy);
    } else {
        std::string error;
        const std::optional<mnh_hd::SecureBytes> decoded{bip39::Decode(request.params[0].get_str(), error)};
        if (!decoded) throw JSONRPCError(RPC_INVALID_PARAMETER, error);
        entropy.assign(decoded->begin(), decoded->end());
    }

    SetMenhirSeed(wallet, entropy);
    return UniValue::VNULL;
},
    };
}

RPCMethod gethdwords()
{
    return RPCMethod{
        "gethdwords",
        "Returns the 24 BIP-39 words of the Menhir seed of this wallet: the backup of its entropy.\n"
        "\nThe wallet must be unlocked if it is encrypted. On an unencrypted wallet the words are stored in the clear in the wallet\n"
        "database, and whoever reads them owns every key of the seed.\n",
        {},
        RPCResult{RPCResult::Type::STR, "", "The 24 words, separated by single spaces"},
        RPCExamples{
            HelpExampleCli("gethdwords", "")
            + HelpExampleRpc("gethdwords", "")
        },
        [](const RPCMethod& self, const JSONRPCRequest& request) -> UniValue
{
    std::shared_ptr<CWallet> pwallet{GetWalletForJSONRPCRequest(request)};
    if (!pwallet) return UniValue::VNULL;
    CWallet& wallet{*pwallet};
    LOCK(wallet.cs_wallet);

    EnsureWalletIsUnlocked(wallet);
    const std::optional<CKeyingMaterial> entropy{FindRangedEntropy(wallet, bip39::ENTROPY_SIZE)};
    if (!entropy) {
        if (HoldsUnreadableEntropy(wallet)) {
            throw JSONRPCError(RPC_WALLET_ERROR, "Error: The seed words could not be read from the wallet database");
        }
        if (FindRangedEntropy(wallet, mnh_hd::NODE_SIZE)) {
            throw JSONRPCError(RPC_WALLET_ERROR, "Error: This wallet has no HD words: its seed was imported as a descriptor");
        }
        throw JSONRPCError(RPC_WALLET_ERROR, "Error: This wallet has no seed words");
    }
    return std::string{bip39::Encode(std::span<const unsigned char, bip39::ENTROPY_SIZE>(entropy->data(), entropy->size()))};
},
    };
}
} // namespace wallet
