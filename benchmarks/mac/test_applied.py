import tempfile
import unittest
from pathlib import Path

from applied import summarize


class FinalizedWindow(unittest.TestCase):
    def test_boundaries_pauses_and_witnesses(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            for i in range(51):
                path = root / ("relayer.csv" if i == 50 else f"{i}.csv")
                lines = []
                for h, (t, n) in enumerate([(0, 2), (15, 0), (60, 4), (180, 99)], 1):
                    stamp = (1000 + t) * 1000
                    lines.append(
                        f"{stamp * 1000 + i * 100},{h},0,{h},{stamp - 10},{n},1234,"
                        f"{h:064x},{7:064x}\n"
                    )
                path.write_text("".join(lines))
            report = summarize(root, 1000, 0, "stable")
            self.assertEqual(report["applied"], 6)
            self.assertEqual(report["blocks"], 3)
            self.assertEqual(report["empty_blocks"], 1)
            self.assertEqual(report["tps_30s"], [2 / 30, 0, 4 / 30, 0, 0, 0])
            self.assertAlmostEqual(report["slowest_voter_ms"]["p99"], 14.9)
            with self.assertRaisesRegex(ValueError, "leader count"):
                summarize(root, 1000, 0, "rotating")
            path = root / "relayer.csv"
            path.write_text(path.read_text().replace(f"{2:064x}", "f" * 64))
            with self.assertRaisesRegex(ValueError, "conflicting height 2"):
                summarize(root, 1000, 0, "stable")

    def test_delays_weighted_by_payment_leave_the_block_tail_intact(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            for i in range(51):
                path = root / ("relayer.csv" if i == 50 else f"{i}.csv")
                lines = []
                for h, (tx, delay_ms) in enumerate([(1, 10), (0, 500), (3, 30)], 1):
                    stamp = (1000 + h) * 1000
                    applied = (stamp + delay_ms + i) * 1000
                    lines.append(f"{applied},{h},0,{h},{stamp},{tx},1234,{h:064x},{7:064x}\n")
                path.write_text("".join(lines))
            report = summarize(root, 1000, 0, "stable")
            self.assertEqual(report["slowest_voter_ms"]["p99"], 549)
            self.assertEqual(report["payment_weighted_voter_ms"], 49.5)
            self.assertEqual(report["payment_weighted_relayer_ms"], 75)
            self.assertEqual(report["payment_weighted_slowest_ms"], 74)

    def test_rotating_and_missing_voter(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            rows = [
                f"{(1000 + h) * 1000000},{h},0,{h},{(1000 + h) * 1000},30,8000000,"
                f"{h:064x},{h % 50:064x}\n"
                for h in range(1, 181)
            ]
            for i in [*range(50), "relayer"]:
                (root / f"{i}.csv").write_text("".join(rows))
            report = summarize(root, 1001, 0, "rotating")
            self.assertEqual(report["tps"], 30)
            (root / "49.csv").write_text("".join(rows[:-1]))
            with self.assertRaisesRegex(ValueError, "missing or conflicting height 180"):
                summarize(root, 1001, 0, "rotating")
