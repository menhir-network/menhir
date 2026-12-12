# Mining Menhir

The Linux build of the exported source tree is **NOT VERIFIED**.

Menhir is mined with plain SHA-256d proof of work: the ASICs, firmware and
mining software you already use for other SHA-256 chains work unmodified.
What is different is the coinbase. Menhir chains accept a coinbase output only
if it is a P2MR output (a Merkle-root, post-quantum output) or starts with
OP_RETURN, so a mining pool must pay a Menhir address, not a legacy script.

This guide covers: building the node, running a node on the live test chain,
creating a wallet and a P2MR address, CPU mining with the script in this
repository, mining with any unmodified SHA-256 miner on the public Stratum
endpoint, checking your block in the explorer, and merged mining for pools
through the AuxPoW RPCs.

| Service | URL |
| --- | --- |
| Block explorer | https://explorer.testnet.menhir-network.com |
| Test coins faucet | https://faucet.testnet.menhir-network.com |
| Public Stratum endpoint | stratum+tcp://stratum.testnet.menhir-network.com:3333 |

Questions and security reports: menhirnetwork@gmail.com (see
[SECURITY.md](../../SECURITY.md)).

## 1. Build the node

Build `menhird` and `menhir-cli` as described in
[README.md](../../README.md) (`cmake -B build -DBUILD_GUI=OFF`, then
`cmake --build build`). The rest of this guide assumes they are at
`build/bin/menhird` and `build/bin/menhir-cli`, run from the repository root.

## 2. Run a node on the test chain

```sh
build/bin/menhird -chain=test
```

`-chain=test` selects the Menhir test chain (address prefix `tmnh`). Its data
directory is `mnhtest` inside the default Menhir data directory (on macOS,
`~/Library/Application Support/Menhir/mnhtest`), the P2P port is 29335 and the
RPC port is 29334. Wait until the node has peers and is not in initial block
download:

```sh
build/bin/menhir-cli -chain=test getblockchaininfo
```

Your node syncs the test chain from the fixed seeds; no extra configuration
is needed. The same binaries run a private practice chain with
`-chain=mnhregtest` (prefix `mnhrt`, P2P port 29444, RPC port 29443): the CPU
mining walkthrough below uses it because it needs no peers and no faucet
coins — the practice chain is the node itself.

## 3. Create a wallet and a P2MR address

On a chain the wallet understands, one command creates the wallet and one
creates a P2MR address:

```sh
build/bin/menhir-cli -chain=test createwallet miner
build/bin/menhir-cli -chain=test -rpcwallet=miner getnewaddress
```

The answer is a bech32m address starting with `tmnh1` — a P2MR address. That
address is your mining payout address. If the wallet is not loaded after a
node restart, `loadwallet miner` (or starting the node with `-wallet=miner`)
loads it again.

On a fresh `mnhregtest` datadir used only for practice, do the same with
`-chain=mnhregtest`; the address then starts with `mnhrt1`.

## 4. CPU mining with testnet-miner.sh

`contrib/menhir/testnet-miner.sh` mines blocks to your address with the
node's built-in miner — no Stratum, no extra software. It polls the node and
calls `generatetoaddress` in a loop. On a public chain it first waits until the
node is out of initial block download and has a peer, so it
never mines on a chain it cannot see; on `mnhregtest`, a private practice
chain, no peer is needed. Set five environment variables and run it:

```sh
export MINER_CHAIN=mnhregtest
export MINER_DATADIR="$HOME/Library/Application Support/Menhir"
export MINER_RPC_PORT=29443
export MINER_ADDRESS="mnhrt1..."
export MINER_MAXTRIES=1000000
sh contrib/menhir/testnet-miner.sh
```

`MINER_CLI` defaults to `/usr/local/bin/menhir-cli`; point it at your build
(`export MINER_CLI="$PWD/build/bin/menhir-cli"`) when the CLI is not installed.
Every ten empty `generatetoaddress` results the script prints a line with its
hashrate in tries per second; leave it running for a few minutes, then check
the wallet:

```sh
build/bin/menhir-cli -chain=mnhregtest -rpcwallet=miner getbalances
```

`immature` counts the coinbases that are not yet 100 blocks deep. On the live
test chain the same script works with `MINER_CHAIN=test`,
`MINER_RPC_PORT=29334` and your `tmnh1...` address — the synced node of step 2
has peers, so the script's peer gate passes — but a CPU finds blocks only
when the difficulty is low enough for it, which is what the public Stratum
endpoint is for.

## 5. Mine with an unmodified SHA-256 miner

Any Stratum v1 SHA-256 miner can mine the Menhir test chain on the public
endpoint:

```
URL:      stratum+tcp://stratum.testnet.menhir-network.com:3333
username: your tmnh1... address, or address.worker for several workers
password: anything (no accounts are kept)
```

For example with cpuminer:

```sh
minerd -a sha256d -o stratum+tcp://stratum.testnet.menhir-network.com:3333 \
    -u tmnh1q...xy.worker1 -p x
```

The endpoint runs `contrib/menhir/stratum_bridge.py` in front of a testnet
node. The bridge builds the coinbase itself, pays your address (the part of
the user name before the first `.`), serves standard Stratum v1 jobs, and
submits a share as a block when it meets the network target. There are no
balances and no pool accounts: the only payment is the coinbase of a block
your worker solves, which matures after 100 blocks. Stop the miner with
Ctrl-C.

## 6. Check the block in the explorer

Open https://explorer.testnet.menhir-network.com and paste your address: the
coinbase transaction and the blocks it paid appear there, usually within a
minute of the node accepting the block. Your wallet agrees after the same
block:

```sh
build/bin/menhir-cli -chain=test -rpcwallet=miner getbalances
```

## 7. The Stratum bridge on your own node

The repository's bridge (`contrib/menhir/stratum_bridge.py`, Python standard
library only) is how you run a Stratum endpoint for your own miners on a node
you control. It runs on `mnhregtest` and on the test chain (the public
endpoint of step 5 is this bridge in front of a testnet node). Start it with
a fixed payout:

```sh
python3 contrib/menhir/stratum_bridge.py \
  --cookie-file "$HOME/Library/Application Support/Menhir/mnhregtest/.cookie" \
  --rpc-port 29443 --fixed-payout --payout-script 5220<64 hex digits> \
  --port 3333 --start-difficulty 0.01 --stats-json /tmp/menhir-bridge-stats.json
```

The payout script must be P2MR: `52 20` followed by a 32-byte Merkle root
(34 bytes). Take it from the `scriptPubKey` field of
`build/bin/menhir-cli -chain=mnhregtest createlhdsakey`, or pay the wallet
instead and skip `--fixed-payout`/`--payout-script`: in the default per-miner
mode the miner's user name is the payout address (`address` or
`address.worker`), and the bridge validates it on the node before serving
jobs. Point your miner at `stratum+tcp://127.0.0.1:3333`.

Modes and methods:

- **Per-miner (default):** the user name of `mining.authorize` is
  `ADDRESS` or `ADDRESS.WORKER`. `ADDRESS` must decode on this chain and its
  scriptPubKey must be P2MR; otherwise the authorize is refused with code 24
  and a reason that names the cause (`not an address for this chain`,
  `bad checksum`, `not a P2MR address`, `node unavailable`,
  `payout limit reached`). Re-authorizing changes the payout to the last
  accepted address.
- **Fixed (`--fixed-payout` with `--payout-script`):** every coinbase pays
  the given script; any user name is accepted.
- `mining.subscribe`, `mining.configure` (BIP 310 version rolling),
  `mining.suggest_difficulty`, `mining.notify`, `mining.set_difficulty` and
  `mining.submit` behave as in Stratum v1; a submit for a job the bridge no
  longer serves is code 21 (`Job not found`), a duplicate share is code 22,
  an unauthorized worker is code 24.

The coinbase of a block built from a bridge job contains: the BIP 34 height
and the extranonces in the scriptSig; one output paying the job's payout at
`coinbasevalue`; the template's witness commitment; and the template's
transactions. Every share and every block is logged with its difficulty,
hash, and — for a block — the node's acceptance answer.

Limits (these are the values of this source tree; they are read from
`contrib/menhir/stratum_bridge.py`):

- `MAX_PAYOUTS = 8`: at most 8 distinct payouts are in use at once.
  The 9th distinct payout is refused with `payout limit reached` until a miner
  disconnects or re-authorizes with an address already in use.
- The shared job table holds at most 2 x MAX_PAYOUTS = 16 jobs: the current
  job of each payout in use plus the previous template's jobs for the shares
  still in flight.
- A single connection remembers at most MAX_JOBS = 32 of its own jobs for
  share submission.
- The public endpoint limits of the bridge, as shipped (the defaults of
  `contrib/menhir/stratum_bridge.py`, each overrideable): at most
  `--max-connections = 256` open connections; at most
  `--max-connections-per-ip = 8` connections from one source address; a new
  connection must subscribe and authorize within `--handshake-timeout = 30`
  seconds or it is closed; a connection that sends nothing for
  `--idle-timeout = 900` seconds is closed (a submitting miner stays
  connected past both deadlines).
- The bridge binds `127.0.0.1` by default, has no TLS and no accounts: put
  it behind your own access control before exposing it beyond localhost.

## 8. Merged mining for pools

Menhir blocks can be merge-mined: a pool solves a SHA-256d parent header that
commits, through an AuxPoW Merkle branch, to a Menhir block, and the Menhir
network accepts the pair. A pool with its own Menhir node drives it with two
RPCs:

1. `createauxblock "address"` — creates (or reuses) the aux block paying your
   pool's P2MR address and returns its `hash` (the value the parent coinbase
   commits to), the `chainid` of this chain, and the `bits` / `_target` the
   block must meet.
2. `submitauxblock "hash" "auxpow"` — submits the aux block together with the
   solved parent (coinbase and Merkle branch) as `auxpow`. It answers `null`
   when the block is accepted and the reject reason otherwise.

The flow on the pool side: keep one aux block per template, place the
commitment from `createauxblock` in the parent coinbase (the
`fabe6d6d` magic followed by the commitment), serve the parent header to your
miners, and when a share meets the Menhir target, build the auxpow proof —
the parent coinbase, the AuxPoW Merkle branch linking it to the aux hash, and
the parent header — and hand it to `submitauxblock`. The Stratum bridge of
step 7 implements exactly this flow, so for a first pool integration you can
also run a bridge next to your node and point unmodified miner software at
it.
