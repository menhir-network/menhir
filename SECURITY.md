# Security

The Menhir developers take security seriously. This document explains what we
consider a security issue and how to report one.

## Scope

Reports are welcome for anything that lets an attacker:

- break the cryptographic claims (forge a signature, find a key, break the
  SHA-256 proof of work or the SLH-DSA signature scheme);
- violate consensus (create money out of nowhere, spend someone else's coins,
  split the chain for other nodes);
- crash or partition nodes remotely (P2P protocol bugs, RPC flaws reachable
  from documented interfaces, denial of service at network level);
- steal or leak secrets through the wallet, the RPC interface, or the Stratum
  bridge (`contrib/menhir/stratum_bridge.py`).

For the public test chain, the expected impact is what it would be on a
mainnet deployment. Testnet coins have no value, but consensus and node
stability bugs are real bugs.

## How to report

Write to **menhirnetwork@gmail.com**. Include:

1. the version or commit you tested (output of `menhird --version` or
   `git describe`);
2. the chain (`-chain=test` or `mnhregtest`) and the exact configuration;
3. a step-by-step description, a proof of concept, or the observed and
   expected behavior — whatever lets us reproduce it.

Please give us time to investigate and to release a fix before disclosing
publicly. We will confirm receipt, keep you informed, and credit you in the
fix announcement unless you prefer to stay anonymous.

## Unsupported

- Attacks that require local access to the machine running the node.
- Issues in upstream Bitcoin Core that Menhir did not change (report those to
  the upstream project; we merge upstream fixes regularly).
- Vulnerability scans or load testing of the public services beyond what the
  public test chain is for.

There is no bug bounty program at this time.
