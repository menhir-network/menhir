# Menhir

Menhir is a cryptocurrency derived from Bitcoin Core that stands on a single
cryptographic assumption: SHA-2. Mining is SHA-256d, block linking and Merkle
trees are SHA-256, and signatures are SLH-DSA-SHA2-192s (FIPS 205), a
hash-based, stateless signature scheme. There is no elliptic curve anywhere in
the system: every output is a P2MR (Merkle-root) output from the genesis
block, so a quantum computer running Shor's algorithm has no key material to
attack. If SHA-2 holds, Menhir holds.

Menhir keeps Bitcoin's proof of work: your existing SHA-256 mining hardware
works unmodified. It also keeps the 21 million coin schedule shape with a
subsidy floor, retargets difficulty every block (ASERT), and supports merged
mining through AuxPoW, so a pool can mine Menhir alongside another SHA-256
chain without splitting its hashrate.

The live public network is the Menhir **test chain** (address prefix `tmnh`).
This repository builds the node (`menhird`), the CLI (`menhir-cli`) and a
Stratum v1 bridge that lets unmodified SHA-256 miners mine Menhir.

| Service | URL |
| --- | --- |
| Block explorer | https://explorer.testnet.menhir-network.com |
| Test coins faucet | https://faucet.testnet.menhir-network.com |
| Public Stratum endpoint | stratum+tcp://stratum.testnet.menhir-network.com:3333 |

## Build

Menhir builds from source with CMake. The GUI is optional; the daemon and the
CLI are what the test network needs.

**macOS** (with [Homebrew](https://brew.sh)):

```sh
brew install cmake boost capnp
cmake -B build -DBUILD_GUI=OFF
cmake --build build -j6
```

`capnp` (Cap'n Proto) is required because the IPC interface is built by
default on macOS; pass `-DENABLE_IPC=OFF` to `cmake -B` to build without it.
macOS ships a usable SQLite, so no extra package is needed for the wallet.

**Linux**: the pinned way is the depends system:

```sh
make -C depends -j6   # add HOST=x86_64-pc-linux-gnu for a explicit target
cmake -B build -DBUILD_GUI=OFF -DCMAKE_TOOLCHAIN_FILE=depends/x86_64-pc-linux-gnu/toolchain.cmake
cmake --build build -j6
```

The Linux build of this source tree is **not verified** by the Menhir
developers: if you build on Linux and hit a problem, write to
menhirnetwork@gmail.com.

The build produces `build/bin/menhird` (the node), `build/bin/menhir-cli`
(the RPC client) and the unit-test binaries.

## Run a testnet node

```sh
build/bin/menhird -chain=test
```

The chain is selected with `-chain=test`; its data directory is
`mnhtest` inside the default Menhir data directory (on macOS
`~/Library/Application Support/Menhir/mnhtest`), the P2P port is 29335 and the
RPC port is 29334. Check the node:

```sh
build/bin/menhir-cli -chain=test getblockchaininfo
```

Get test coins for an address of yours from the faucet, then see the
mining guide `doc/menhir/mining.md` for how to mine with the CPU miner script
of this repository (`contrib/menhir/testnet-miner.sh`) or with any unmodified
SHA-256 miner on the public Stratum endpoint.

## Tests

The unit tests run with `ctest --test-dir build` once the build finished. The
functional suite is `build/test/functional/test_runner.py` (it needs the
binaries above).

## License

Menhir is released under the MIT license, see [COPYING](COPYING). It is a fork
of Bitcoin Core v32.1; the upstream copyright notices are kept in COPYING and
in the individual files.

## Contact

Security issues: see [SECURITY.md](SECURITY.md), or write to
menhirnetwork@gmail.com.
