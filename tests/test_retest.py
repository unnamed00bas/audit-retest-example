import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import retest  # noqa: E402


class RetestTests(unittest.TestCase):
    def test_verdicts_by_point(self):
        rows, overall = retest.run()
        verdicts = {r["point"]: r["verdict"] for r in rows}
        self.assertEqual(verdicts, {1: "Частично устранено", 2: "Устранено", 3: "Не устранено", 4: "Устранено"})
        self.assertEqual(overall, "Находка остается открытой, устранена частично")

    def test_ticket_mismatch_is_reported(self):
        rows, _ = retest.run()
        self.assertEqual([r["point"] for r in rows if r["mismatch"]], [1, 3])

    def test_before_state_is_not_remediated(self):
        # на состоянии до устранения пункт 1 не должен считаться устраненным
        self.assertEqual(retest.check_point1(ROOT / "before")[0], "Не устранено")

    def test_full_remediation_closes_finding(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp) / "after"
            shutil.copytree(ROOT / "after", tmp)
            lines = (tmp / "db_grants.csv").read_text(encoding="utf-8").splitlines()
            lines = [l for l in lines if ",DROP," not in l]
            (tmp / "db_grants.csv").write_text("\n".join(lines) + "\n", encoding="utf-8")
            logins = (tmp / "db_logins.csv").read_text(encoding="utf-8").splitlines()
            logins = [l for l in logins if "interactive" not in l]
            (tmp / "db_logins.csv").write_text("\n".join(logins) + "\n", encoding="utf-8")
            (tmp / "alerts.csv").write_text("alert_time,rule,account,client_host,ticket\n", encoding="utf-8")
            rows, overall = retest.run(tmp)
            self.assertEqual(overall, "Находка закрыта")


if __name__ == "__main__":
    unittest.main()
