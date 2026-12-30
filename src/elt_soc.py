"""Pipeline ELT (Bronze -> Silver + Cuarentena -> Gold) para SOC / Ciberseguridad."""

from __future__ import annotations

from pathlib import Path
import re
import sqlite3
import pandas as pd

BASE_DIR = Path(__file__).resolve().parent.parent
RAW_DIR = BASE_DIR / "data" / "raw"
GOLD_DIR = BASE_DIR / "data" / "gold"
DB_PATH = BASE_DIR / "data" / "soc_warehouse.db"

IP_RE = re.compile(r"^(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}$")


def _valid_date(val: str, fmt: str) -> bool:
    try:
        pd.to_datetime(val, format=fmt)
        return True
    except Exception:
        return False


def run_elt() -> dict[str, int]:
    """Ejecuta Bronze, Silver + Cuarentena, Gold y exporta CSVs."""
    GOLD_DIR.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    try:
        # 1. BRONZE (crudo sin alterar)
        raw_auth = pd.read_csv(RAW_DIR / "logs_autenticacion.csv", dtype=str)
        raw_alerts = pd.read_csv(RAW_DIR / "alertas_soc.csv", dtype=str)
        raw_cves = pd.read_csv(RAW_DIR / "vulnerabilidades_cve.csv", dtype=str)

        raw_auth.to_sql("bronze_logs_auth", conn, if_exists="replace", index=False)
        raw_alerts.to_sql("bronze_alertas_soc", conn, if_exists="replace", index=False)
        raw_cves.to_sql("bronze_vulnerabilidades_cve", conn, if_exists="replace", index=False)

        calidad = []

        # 2. SILVER + CUARENTENA: Logs de Autenticación
        seen_auth = set()
        silver_auth, quar_auth = [], []
        for _, r in raw_auth.iterrows():
            key = (r["id_evento"], r["fecha_hora"], r["ip_origen"])
            if key in seen_auth:
                quar_auth.append({**r, "motivo_rechazo": "DUPLICADO_EXACTO"})
            elif not _valid_date(str(r["fecha_hora"]), "%Y-%m-%d %H:%M:%S"):
                quar_auth.append({**r, "motivo_rechazo": "FECHA_HORA_INVALIDA"})
            elif not IP_RE.match(str(r["ip_origen"])):
                quar_auth.append({**r, "motivo_rechazo": "IP_MAL_FORMADA"})
            else:
                seen_auth.add(key)
                silver_auth.append(r.to_dict())

        df_auth_s = pd.DataFrame(silver_auth)
        df_auth_s["es_fallo"] = (df_auth_s["resultado"] == "FALLO").astype(int)
        calidad.append({"dataset": "logs_autenticacion", "estado": "VALIDO", "motivo_rechazo": "OK", "total_registros": len(df_auth_s)})
        for m, cnt in pd.DataFrame(quar_auth).groupby("motivo_rechazo").size().items():
            calidad.append({"dataset": "logs_autenticacion", "estado": "RECHAZADO", "motivo_rechazo": m, "total_registros": int(cnt)})

        # 3. SILVER + CUARENTENA: Alertas SOC
        seen_al = set()
        silver_al, quar_al = [], []
        for _, r in raw_alerts.iterrows():
            if r["id_alerta"] in seen_al:
                quar_al.append({**r, "motivo_rechazo": "DUPLICADO_EXACTO"})
            elif int(float(r["mttd_min"])) < 0 or int(float(r["mttr_min"])) < 0:
                quar_al.append({**r, "motivo_rechazo": "TIEMPO_NEGATIVO"})
            else:
                seen_al.add(r["id_alerta"])
                silver_al.append(r.to_dict())

        df_al_s = pd.DataFrame(silver_al)
        for col in ("es_falso_positivo", "mttd_min", "mttr_min"):
            df_al_s[col] = pd.to_numeric(df_al_s[col])
        calidad.append({"dataset": "alertas_soc", "estado": "VALIDO", "motivo_rechazo": "OK", "total_registros": len(df_al_s)})
        for m, cnt in pd.DataFrame(quar_al).groupby("motivo_rechazo").size().items():
            calidad.append({"dataset": "alertas_soc", "estado": "RECHAZADO", "motivo_rechazo": m, "total_registros": int(cnt)})

        # 4. SILVER + CUARENTENA: CVEs
        silver_cve, quar_cve = [], []
        for _, r in raw_cves.iterrows():
            cvss = float(r["cvss"])
            if not (0.0 <= cvss <= 10.0):
                quar_cve.append({**r, "motivo_rechazo": "CVSS_FUERA_DE_RANGO"})
            else:
                silver_cve.append(r.to_dict())

        df_cve_s = pd.DataFrame(silver_cve)
        df_cve_s["cvss"] = pd.to_numeric(df_cve_s["cvss"])
        calidad.append({"dataset": "vulnerabilidades_cve", "estado": "VALIDO", "motivo_rechazo": "OK", "total_registros": len(df_cve_s)})
        for m, cnt in pd.DataFrame(quar_cve).groupby("motivo_rechazo").size().items():
            calidad.append({"dataset": "vulnerabilidades_cve", "estado": "RECHAZADO", "motivo_rechazo": m, "total_registros": int(cnt)})

        df_calidad = pd.DataFrame(calidad)

        # 5. Conciliación Bronze = Silver + Cuarentena
        assert len(raw_auth) == len(df_auth_s) + len(quar_auth)
        assert len(raw_alerts) == len(df_al_s) + len(quar_al)
        assert len(raw_cves) == len(df_cve_s) + len(quar_cve)

        # 6. Guardar Gold en SQLite y exportar CSVs UTF-8 BOM para Power BI
        exports = {
            "gold_fact_logs_auth": df_auth_s,
            "gold_fact_alertas_soc": df_al_s,
            "gold_dim_vulnerabilidades_cve": df_cve_s,
            "gold_kpi_calidad_logs": df_calidad,
        }
        for name, frame in exports.items():
            frame.to_sql(name, conn, if_exists="replace", index=False)
            frame.to_csv(GOLD_DIR / f"{name}.csv", index=False, encoding="utf-8-sig")

        return {k: len(v) for k, v in exports.items()}
    finally:
        conn.close()
