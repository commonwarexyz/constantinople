"""Count transfers from the benchmark-only finalized callback on all 51 nodes."""

import argparse
import csv
import json
import math
import statistics
from pathlib import Path

VOTERS = 50
BLOCK_CAP = 8_000_000
HEIGHT_LIMIT = 21_600


def read_log(path):
    blocks = {}
    previous = None
    with path.open(newline="") as stream:
        for row in csv.reader(stream):
            applied, height, epoch, view, stamp, count, size = map(int, row[:7])
            digest, leader = row[7:]
            if len(bytes.fromhex(digest)) != 32 or len(bytes.fromhex(leader)) != 32:
                raise ValueError(f"{path} has an invalid digest or leader")
            if previous is not None:
                last, step, round_id = previous
                if applied < last or height != step + 1 or (epoch, view) <= round_id:
                    raise ValueError(f"{path} has a gap or reversal at height {height}")
            previous = (applied, height, (epoch, view))
            blocks[height] = (applied, (epoch, view, stamp, count, size, digest, leader))
    return blocks


def percentiles(values):
    ordered = sorted(values)
    return {
        f"p{p}": ordered[math.ceil(len(ordered) * p / 100) - 1]
        for p in (50, 95, 99)
    }


def summarize(root, start, reference, schedule, seconds=180):
    if not 0 <= reference < VOTERS or seconds <= 0 or seconds % 30:
        raise ValueError("invalid reference index or interval")
    logs = [read_log(root / f"{i}.csv") for i in [*range(VOTERS), "relayer"]]
    sums = [0] * (seconds // 30)
    delays, slowest, sizes = [], [], []
    voter_us = relayer_us = slowest_us = empty = 0
    leaders = set()
    for height, (at, header) in logs[reference].items():
        delta = at - start * 1_000_000
        if not 0 <= delta < seconds * 1_000_000:
            continue
        epoch, _, timestamp, count, size, _, leader = header
        if epoch or not 0 < height < HEIGHT_LIMIT or count < 0 or not 0 < size <= BLOCK_CAP:
            raise ValueError(f"outside the benchmark profile at height {height}")
        voters = []
        for i, log in enumerate(logs):
            if height not in log or log[height][1] != header:
                raise ValueError(f"missing or conflicting height {height} at observer {i}")
            if i < VOTERS:
                voters.append(log[height][0] - timestamp * 1000)
        delays.extend(us / 1000 for us in voters)
        slowest.append(max(voters) / 1000)
        # Count the delay once per payment without expanding the payment list.
        # Empty blocks remain in the block-based histograms and rate above.
        voter_us += count * sum(voters)
        relayer_us += count * (logs[-1][height][0] - timestamp * 1000)
        slowest_us += count * max(voters)
        empty += count == 0
        leaders.add(leader)
        sums[delta // 30_000_000] += count
        sizes.append(size)
    applied = sum(sums)
    if not applied or len(leaders) != {"stable": 1, "rotating": VOTERS}[schedule]:
        raise ValueError("no traffic or unexpected leader count")
    return {
        "seconds": seconds,
        "applied": applied,
        "tps": applied / seconds,
        "tps_30s": [n / 30 for n in sums],
        "blocks": len(sizes),
        "empty_blocks": empty,
        "blocks_per_s": len(sizes) / seconds,
        "mean_block_bytes": statistics.mean(sizes),
        "max_block_bytes": max(sizes),
        "header_to_apply_ms": percentiles(delays),
        "slowest_voter_ms": percentiles(slowest),
        "payment_weighted_voter_ms": voter_us / (applied * VOTERS * 1000),
        "payment_weighted_relayer_ms": relayer_us / (applied * 1000),
        "payment_weighted_slowest_ms": slowest_us / (applied * 1000),
    }


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("logs", type=Path, help="directory with 0.csv through 49.csv and relayer.csv")
    cli.add_argument("--start", type=int, required=True, help="first UTC second in the sample")
    cli.add_argument("--reference", type=int, required=True, help="first Virginia primary's ordinal")
    cli.add_argument("--schedule", choices=["stable", "rotating"], required=True)
    args = cli.parse_args()
    print(json.dumps(summarize(args.logs, args.start, args.reference, args.schedule), indent=2))
