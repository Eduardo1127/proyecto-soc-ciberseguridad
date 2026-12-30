"""Pruebas automatizadas del pipeline SOC / Ciberseguridad."""

import unittest
from pathlib import Path
import pandas as pd
from src.generate_soc_data import generate_all
from src.elt_soc import GOLD_DIR, run_elt


class TestSocPipeline(unittest.TestCase):
    def test_end_to_end_reconciliation(self) -> None:
        generate_all(seed=42)
        counts = run_elt()
        self.assertEqual(counts["gold_fact_logs_auth"], 1200)
        self.assertEqual(counts["gold_fact_alertas_soc"], 450)
        self.assertEqual(counts["gold_dim_vulnerabilidades_cve"], 24)
        calidad = pd.read_csv(Path(GOLD_DIR) / "gold_kpi_calidad_logs.csv")
        rejected = int(calidad.loc[calidad["estado"] == "RECHAZADO", "total_registros"].sum())
        self.assertEqual(rejected, 7)


if __name__ == "__main__":
    unittest.main()
