#!/bin/sh
export LC_ALL=C.UTF-8
# Repeatedly request bounded work from a dedicated local mining node.
set -eu
: "${MINER_ADDRESS:?set MINER_ADDRESS}"
: "${MINER_DATADIR:?set MINER_DATADIR}"
: "${MINER_RPC_PORT:?set MINER_RPC_PORT}"
: "${MINER_CHAIN:?set MINER_CHAIN}"
: "${MINER_MAXTRIES:?set MINER_MAXTRIES}"
: "${MINER_CLI:=/usr/local/bin/menhir-cli}"
batches=0
sample_start=$(date +%s)
while :; do
    info=$("$MINER_CLI" "-chain=$MINER_CHAIN" -conf=/dev/null "-datadir=$MINER_DATADIR" "-rpcport=$MINER_RPC_PORT" getblockchaininfo) || exit $?
    case "$MINER_CHAIN" in
        mnhregtest) ;; # The private practice chain can start from genesis alone.
        *)
            case "$(printf '%s' "$info" | tr -d '[:space:]')" in
                *'"initialblockdownload":false'*) ;;
                *) sleep 5; continue ;;
            esac
            peers=$("$MINER_CLI" "-chain=$MINER_CHAIN" -conf=/dev/null "-datadir=$MINER_DATADIR" "-rpcport=$MINER_RPC_PORT" getconnectioncount) || exit $?
            [ "$peers" -gt 0 ] || { sleep 5; continue; }
            ;;
    esac
    result=$("$MINER_CLI" "-chain=$MINER_CHAIN" -conf=/dev/null "-datadir=$MINER_DATADIR" "-rpcport=$MINER_RPC_PORT" generatetoaddress 1 "$MINER_ADDRESS" "$MINER_MAXTRIES") || exit $?
    if [ "$(printf '%s' "$result" | tr -d '[:space:]')" = '[]' ]; then
        batches=$((batches + 1))
        if [ "$batches" -ge 10 ]; then
            elapsed=$(($(date +%s) - sample_start))
            [ "$elapsed" -eq 0 ] || printf 'Mining sample: %s tries in %s seconds (approximately %s tries/s, including pauses)\n' "$((batches * MINER_MAXTRIES))" "$elapsed" "$((batches * MINER_MAXTRIES / elapsed))"
            batches=0
            sample_start=$(date +%s)
        fi
        sleep 1
    else
        batches=0
        sample_start=$(date +%s)
    fi
done
