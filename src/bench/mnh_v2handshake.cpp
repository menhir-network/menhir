// Copyright (c) 2026-present The Menhir developers
// Distributed under the MIT software license, see the accompanying file COPYING.
#include <bench/bench.h>
#include <net.h>
#include <util/time.h>
#include <test/util/setup_common.h>
#include <tinyformat.h>
#include <util/chaintype.h>
#include <cassert>
#include <chrono>
#include <iostream>
#include <memory>
#include <span>
#include <vector>

static void Handshake(benchmark::Bench& bench, ChainType chain)
{
    const auto setup = MakeNoLogFileContext<const BasicTestingSetup>(chain);
    bench.unit("handshake").run([&] {
        V2Transport initiator{0, true};
        V2Transport responder{1, false};
        auto transfer = [](V2Transport& from, V2Transport& to) {
            const auto& [out, more, type] = from.GetBytesToSend(false);
            if (out.empty()) return false;
            std::vector<uint8_t> copy(out.begin(), out.end());
            from.MarkBytesSent(out.size());
            std::span<const uint8_t> input{copy};
            bool ok = to.ReceivedBytes(input);
            assert(ok && input.empty());
            return true;
        };
        while (true) {
            bool a = transfer(initiator, responder);
            bool b = transfer(responder, initiator);
            if (!a && !b) break;
        }
        assert(initiator.GetInfo().session_id == responder.GetInfo().session_id);
    });
}

static void MenhirV2Handshake(benchmark::Bench& bench) { Handshake(bench, ChainType::MNHREGTEST); }
static void UpstreamV2Handshake(benchmark::Bench& bench) { Handshake(bench, ChainType::REGTEST); }
BENCHMARK(MenhirV2Handshake);
BENCHMARK(UpstreamV2Handshake);

/** Measurement 1 (application bytes and time of one fresh connection, 20 per mode). Prints one CSV line per connection:
 *  label,garbage,bytes sent by initiator through its version packet,bytes sent by responder through its version packet,
 *  microseconds from constructing the first transport (its first byte) until neither side has bytes left to send. */
static void MeasureConnections(benchmark::Bench& bench, ChainType chain, bool fixed_garbage, const char* label)
{
    const auto setup = MakeNoLogFileContext<const BasicTestingSetup>(chain);
    CKey key_a, key_b;
    std::array<unsigned char, 32> a{}, b{};
    a[31] = 1;
    b[31] = 2;
    key_a.Set(a.begin(), a.end(), true);
    key_b.Set(b.begin(), b.end(), true);
    std::array<std::byte, 32> entropy{};
    bench.epochs(1).epochIterations(1).unit("connection").run([&] {
        for (int i = 0; i < 20; ++i) {
            const auto start = std::chrono::steady_clock::now();
            std::unique_ptr<V2Transport> initiator, responder;
            if (fixed_garbage) {
                initiator = std::make_unique<V2Transport>(0, true, key_a, entropy, std::vector<uint8_t>{});
                responder = std::make_unique<V2Transport>(1, false, key_b, entropy, std::vector<uint8_t>{});
            } else {
                initiator = std::make_unique<V2Transport>(0, true);
                responder = std::make_unique<V2Transport>(1, false);
            }
            size_t sent_initiator{0}, sent_responder{0};
            auto transfer = [](V2Transport& from, V2Transport& to, size_t& sent) {
                const auto& [out, more, type] = from.GetBytesToSend(false);
                if (out.empty()) return false;
                std::vector<uint8_t> copy(out.begin(), out.end());
                from.MarkBytesSent(out.size());
                sent += copy.size();
                std::span<const uint8_t> input{copy};
                bool ok = to.ReceivedBytes(input);
                assert(ok && input.empty());
                return true;
            };
            while (true) {
                bool x = transfer(*initiator, *responder, sent_initiator);
                bool y = transfer(*responder, *initiator, sent_responder);
                if (!x && !y) break;
            }
            const auto micros = Ticks<std::chrono::microseconds>(std::chrono::steady_clock::now() - start);
            tfm::format(std::cout, "%s,%s,%zu,%zu,%lld\n", label, fixed_garbage ? "fixed0" : "random", sent_initiator, sent_responder,
                        static_cast<long long>(micros));
        }
    });
}

static void MenhirV2MeasureFixed(benchmark::Bench& bench) { MeasureConnections(bench, ChainType::MNHREGTEST, true, "menhir"); }
static void MenhirV2MeasureRandom(benchmark::Bench& bench) { MeasureConnections(bench, ChainType::MNHREGTEST, false, "menhir"); }
static void UpstreamV2MeasureFixed(benchmark::Bench& bench) { MeasureConnections(bench, ChainType::REGTEST, true, "upstream"); }
static void UpstreamV2MeasureRandom(benchmark::Bench& bench) { MeasureConnections(bench, ChainType::REGTEST, false, "upstream"); }
BENCHMARK(MenhirV2MeasureFixed);
BENCHMARK(MenhirV2MeasureRandom);
BENCHMARK(UpstreamV2MeasureFixed);
BENCHMARK(UpstreamV2MeasureRandom);
