#!/usr/bin/env bash
# Generate, build, deploy, and explore a remote Constantinople testnet.
set -euo pipefail

usage() {
    echo "usage $0 [options]" >&2
    echo "  --store-url <url>                       default managed chain-indexer" >&2
    echo "  --indexer-url <url>                     default managed explorer-indexer" >&2
    echo "  --store-api-key <key>                   validator Store writer credential" >&2
    echo "  --adapter-store-api-key <key>           explorer Store read credential" >&2
    echo "  Credentials may also use CONSTANTINOPLE_STORE_API_KEY and CONSTANTINOPLE_ADAPTER_STORE_API_KEY." >&2
    echo "  --validators <count>                    default 50" >&2
    echo "  --epochs <count>                        256 blocks per voting epoch, default 64" >&2
    echo "  --regions <comma-separated-regions>     default us-east-1,us-west-2" >&2
    echo "  --leader <rotating|stable>              default rotating" >&2
    echo "      rotating: a new leader every view" >&2
    echo "      stable: one leader per 1000000-view term with mempool proposal priority" >&2
    echo "  --bandwidth-weighting <default|vpc-1|ebs-1>" >&2
    echo "                                          default vpc-1 on validators, relayer, and spammer" >&2
    echo "  --max-propose-bytes <bytes>             default 16777216 rotating, 8388608 stable" >&2
    echo "  --spammer-accounts <count>              default derived from the block cap, 3500 at 16 MiB" >&2
    echo "  --spammer-submitters <count>            default 500 rotating, 200 stable" >&2
    echo "  --spammer-mode <signatures|macs|local-macs>  default signatures" >&2
    echo "  --spammer-seed-offset <offset>          reproducible batch jitter" >&2
    echo "  MAC deployments omit the WOTS+C-only indexer and explorer." >&2
    echo "  The local-macs workload uses a c8a.24xlarge spammer for wallet credentials." >&2
    echo "  --mac                                  provision legacy MACs on 50 primaries" >&2
    echo "  --coded-macs                           gate MAC votes on the coded block" >&2
    echo "  --local-mac                            provision local MACs on 50 primaries" >&2
    echo "  --max-pool-bytes <bytes>                default deploy CLI value rotating, 536870912 stable" >&2
    echo "  --storage-size <gib>                    default 300" >&2
}

reset_options() {
    STORE_URL=
    INDEXER_URL=
    STORE_API_KEY=${CONSTANTINOPLE_STORE_API_KEY:-}
    ADAPTER_STORE_API_KEY=${CONSTANTINOPLE_ADAPTER_STORE_API_KEY:-}
    VALIDATORS=50
    EPOCHS=64
    REGIONS=us-east-1,us-west-2
    LEADER=rotating
    BANDWIDTH_WEIGHTING=vpc-1
    MAX_PROPOSE_BYTES=
    SPAMMER_ACCOUNTS=
    SPAMMER_SUBMITTERS=
    SPAMMER_MODE=
    SPAMMER_SEED_OFFSET=
    WITH_INDEXER=1
    MAC=
    LOCAL_MAC=
    CODED_MACS=
    MAX_POOL_BYTES=
    # Validators retain up to about 10,500 blocks, which is 164 GiB of full
    # 16 MiB blocks, beside their state.
    STORAGE_SIZE=300
    GENERATE_ARGS=()
    REMOTE_ARGS=()
    BINARY_TARGETS=()
    EXPLORER_INDEXER_URL=
}

parse_options() {
    local option
    local target
    while [ "$#" -gt 0 ]; do
        option=$1
        case "$option" in
            --store-url)
                target=STORE_URL
                ;;
            --indexer-url)
                target=INDEXER_URL
                ;;
            --store-api-key)
                target=STORE_API_KEY
                ;;
            --adapter-store-api-key)
                target=ADAPTER_STORE_API_KEY
                ;;
            --validators)
                target=VALIDATORS
                ;;
            --epochs)
                target=EPOCHS
                ;;
            --regions)
                target=REGIONS
                ;;
            --leader)
                target=LEADER
                ;;
            --bandwidth-weighting)
                target=BANDWIDTH_WEIGHTING
                ;;
            --spammer-accounts)
                target=SPAMMER_ACCOUNTS
                ;;
            --max-propose-bytes)
                target=MAX_PROPOSE_BYTES
                ;;
            --spammer-submitters)
                target=SPAMMER_SUBMITTERS
                ;;
            --spammer-mode)
                target=SPAMMER_MODE
                ;;
            --spammer-seed-offset)
                target=SPAMMER_SEED_OFFSET
                ;;
            --mac)
                MAC=1
                shift
                continue
                ;;
            --coded-macs)
                CODED_MACS=1
                shift
                continue
                ;;
            --local-mac)
                LOCAL_MAC=1
                shift
                continue
                ;;
            --max-pool-bytes)
                target=MAX_POOL_BYTES
                ;;
            --storage-size)
                target=STORAGE_SIZE
                ;;
            *)
                echo "unknown option $option" >&2
                usage
                return 2
                ;;
        esac

        if [ "$#" -lt 2 ] || [ -z "${2:-}" ]; then
            echo "missing value for $option" >&2
            return 2
        fi
        printf -v "$target" '%s' "$2"
        shift 2
    done
}

prepare_deployment() {
    if { [ -n "$STORE_API_KEY" ] || [ -n "$ADAPTER_STORE_API_KEY" ]; } && [ -z "$STORE_URL" ]; then
        echo "Store credentials require --store-url" >&2
        return 2
    fi
    if [ -n "$INDEXER_URL" ] && [ -z "$STORE_URL" ]; then
        echo "--indexer-url requires --store-url" >&2
        return 2
    fi

    # Each spammer stream holds one Tokio blocking thread for its presigner, and
    # the spammer runtime allows 512, so the defaults stay below that.
    local leader_args
    local default_submitters
    local default_max_propose_bytes
    local default_max_pool_bytes=
    case "$LEADER" in
        rotating)
            leader_args=(--leader-term-length 1)
            default_submitters=500
            default_max_propose_bytes=16777216
            ;;
        stable)
            leader_args=(
                --leader-term-length 1000000
                --leader-optimistic-views 16
                --mempool-propose-priority
                --propose-skip-final-refill
            )
            default_submitters=200
            # A stable leader gains no throughput from larger blocks, and
            # smaller ones finalize sooner.
            default_max_propose_bytes=8388608
            # Every stream sends to the one leader, whose pool must hold a
            # batch from each stream or it drops the rest on arrival.
            default_max_pool_bytes=536870912
            ;;
        *)
            echo "--leader must be rotating or stable" >&2
            usage
            return 2
            ;;
    esac

    case "$BANDWIDTH_WEIGHTING" in
        default|vpc-1|ebs-1)
            ;;
        *)
            echo "--bandwidth-weighting must be default, vpc-1, or ebs-1" >&2
            usage
            return 2
            ;;
    esac

    local max_propose_bytes=${MAX_PROPOSE_BYTES:-$default_max_propose_bytes}
    if ! [[ "$max_propose_bytes" =~ ^[1-9][0-9]*$ ]]; then
        echo "--max-propose-bytes must be a positive integer" >&2
        return 2
    fi

    # Reserve 512 bytes for the header, proof and count. Each fresh slot
    # uses 538 bytes. Three more cover the mempool's framing allowance,
    # which budgets two bytes per minimum-size transaction.
    local block_transfers=$(((max_propose_bytes - 512) / 541))
    local default_accounts=$((block_transfers / 8 * 10 / 11))
    if ((default_accounts >= 100)); then
        default_accounts=$((default_accounts / 100 * 100))
    elif ((default_accounts < 2)); then
        default_accounts=2
    fi

    # Two signed batches per stream bound the spammer's memory at these stream
    # counts.
    GENERATE_ARGS=(
        --validators "$VALIDATORS"
        --epochs "$EPOCHS"
        --relayer
        --spammer
        "${leader_args[@]}"
        --spammer-accounts "${SPAMMER_ACCOUNTS:-$default_accounts}"
        --spammer-submitters "${SPAMMER_SUBMITTERS:-$default_submitters}"
        --spammer-accounts-jitter 0.1
        --spammer-presigned-batches 2
        --spammer-rayon-threads 14
        --worker-threads 3
        --rayon-threads 13
        --max-propose-bytes "$max_propose_bytes"
    )

    local max_pool_bytes=${MAX_POOL_BYTES:-$default_max_pool_bytes}
    if [ -n "$max_pool_bytes" ]; then
        GENERATE_ARGS+=(--max-pool-bytes "$max_pool_bytes")
    fi
    if [ -n "$SPAMMER_MODE" ]; then
        GENERATE_ARGS+=(--spammer-mode "$SPAMMER_MODE")
    fi
    if [ -n "$SPAMMER_SEED_OFFSET" ]; then
        GENERATE_ARGS+=(--spammer-seed-offset "$SPAMMER_SEED_OFFSET")
    fi
    if [ -n "$MAC" ]; then
        GENERATE_ARGS+=(--mac)
    fi
    SIMPLEX_CONSENSUS_DOMAIN=consensus
    if [ -n "$CODED_MACS" ]; then
        SIMPLEX_CONSENSUS_DOMAIN=coded-mac
        GENERATE_ARGS+=(--coded-macs)
    fi
    if [ -n "$LOCAL_MAC" ]; then
        GENERATE_ARGS+=(--local-mac)
    fi

    REMOTE_ARGS+=(--bandwidth-weighting "$BANDWIDTH_WEIGHTING")
    BINARY_TARGETS=(validator-amd-binary spammer-amd-binary)
    if [[ -n "$MAC$LOCAL_MAC" || "$SPAMMER_MODE" == macs || "$SPAMMER_MODE" == local-macs ]]; then
        if [ -n "$STORE_URL" ]; then
            echo "MAC deployments do not support the WOTS+C indexer or --store-url" >&2
            return 2
        fi
        WITH_INDEXER=0
        if [ "$SPAMMER_MODE" = local-macs ]; then
            # Enrolled wallets hold 33,600 bytes each before pre-signed batches.
            REMOTE_ARGS+=(--spammer-instance-type c8a.24xlarge)
        fi
        return 0
    fi

    GENERATE_ARGS+=(
        --indexer
        --indexer-worker-threads 8
        --indexer-rayon-threads 12
        --indexer-publisher-rayon-threads 4
    )
    # The indexer runs the validator binary, which is built for the validators'
    # CPU model (see docker/docker-bake.hcl). Keep it on the same vendor.
    # Intel NVMe types such as c8id trap on AMD-only instructions.
    REMOTE_ARGS+=(--indexer-instance-type c8a.8xlarge)
    if [ -n "$STORE_URL" ]; then
        REMOTE_ARGS+=(--store-url "$STORE_URL")
    else
        REMOTE_ARGS+=(
            --chain-indexer-instance-type c8id.4xlarge
            --chain-indexer-storage-size 50
            --chain-indexer-storage-iops 3000
            --chain-indexer-db-parallelism 12
        )
    fi

    if [ -n "$INDEXER_URL" ]; then
        EXPLORER_INDEXER_URL=$INDEXER_URL
        REMOTE_ARGS+=(--indexer-url "$INDEXER_URL")
    fi

    if [ -z "$INDEXER_URL" ]; then
        BINARY_TARGETS+=(explorer-indexer-amd-binary)
    fi
}

generate_deployment() (
    local bundle_dir
    bundle_dir=$(mktemp -d ./deploy.XXXXXX) || return $?
    trap 'rm -rf "$bundle_dir"' EXIT

    # Keep the existing bundle until validation and generation both succeed.
    unset CONSTANTINOPLE_STORE_API_KEY CONSTANTINOPLE_ADAPTER_STORE_API_KEY
    if [ -n "$STORE_API_KEY" ]; then
        export CONSTANTINOPLE_STORE_API_KEY="$STORE_API_KEY"
    fi
    if [ -n "$ADAPTER_STORE_API_KEY" ]; then
        export CONSTANTINOPLE_ADAPTER_STORE_API_KEY="$ADAPTER_STORE_API_KEY"
    fi
    cargo run --release --bin constantinople-deploy -- generate "${GENERATE_ARGS[@]}" \
        --output-dir "$bundle_dir/bundle" \
        remote \
        --http-cidr 0.0.0.0/0 --regions "$REGIONS" \
        --instance-type c8a.4xlarge --storage-size "$STORAGE_SIZE" --storage-throughput 500 \
        --monitoring-instance-type c8a.4xlarge --monitoring-storage-size 100 \
        "${REMOTE_ARGS[@]}" \
        --dashboard ./dashboard.json --traces 1 || return $?

    if [ -d ./deploy ]; then
        local answer
        read -r -p "./deploy exists - replace with the new bundle? [y/N] " answer
        [ "$answer" = "y" ] || return 1
        rm -rf ./deploy || return $?
    fi
    mv "$bundle_dir/bundle" ./deploy
)

main() {
    if [ "${1:-}" = "--help" ]; then
        usage
        return 0
    fi

    reset_options
    parse_options "$@" || return $?
    prepare_deployment || return $?

    cd "$(dirname "${BASH_SOURCE[0]}")"

    generate_deployment || return $?

    # Build only the binaries represented in the generated deployment.
    just "${BINARY_TARGETS[@]}"

    # The managed chain-indexer uses Intel. Its build must remain last because
    # both indexer recipes write deploy/chain-indexer.
    if [ "$WITH_INDEXER" = 1 ] && [ -z "$STORE_URL" ]; then
        just chain-indexer-intel-binary
    fi

    (cd deploy && deployer aws create --config config.yaml) || return $?
    if [ "$WITH_INDEXER" = 0 ]; then
        return 0
    fi

    TAG=$(yq -r '.tag' deploy/config.yaml)
    HOSTS=$HOME/.commonware_deployer/$TAG/hosts.yaml

    if [ -z "$INDEXER_URL" ]; then
        INDEXER_IP=$(yq -r '.hosts[] | select(.name=="explorer-indexer") | .ip' "$HOSTS")
        [ -n "$INDEXER_IP" ] || { echo "missing explorer-indexer IP in $HOSTS" >&2; return 1; }
        EXPLORER_INDEXER_URL=http://$INDEXER_IP:8092
    fi

    SIMPLEX_VERIFICATION_MATERIAL=$(tr -d '[:space:]' < deploy/simplex-verification-material.hex)

    VITE_INDEXER_URL="$EXPLORER_INDEXER_URL" \
    VITE_SIMPLEX_CONSENSUS_DOMAIN="$SIMPLEX_CONSENSUS_DOMAIN" \
    VITE_SIMPLEX_VERIFICATION_MATERIAL=$SIMPLEX_VERIFICATION_MATERIAL \
    npm --prefix explorer run dev
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then
    main "$@"
fi
