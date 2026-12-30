"""Generador de datos sintéticos realistas de un SOC (Blue Team / Ciberseguridad)."""

from __future__ import annotations

from datetime import datetime, timedelta
from pathlib import Path
import random
import pandas as pd

BASE_DIR = Path(__file__).resolve().parent.parent
RAW_DIR = BASE_DIR / "data" / "raw"

COUNTRIES = ["MX", "US", "RU", "CN", "BR", "DE", "NL"]
ATTACK_IPS = [
    ("185.220.101.45", "RU"),
    ("45.155.205.91", "NL"),
    ("103.75.201.12", "CN"),
    ("191.96.249.55", "BR"),
    ("189.203.44.10", "MX"),
    ("172.58.12.88", "US"),
]
ALERT_TYPES = ["Fuerza Bruta", "Phishing", "Malware", "Escaneo de Puertos", "Acceso Sospechoso"]
SEVERITIES = ["Critica", "Alta", "Media", "Baja"]
ASSETS = [
    ("SRV-DB-01", "Base de Datos Clientes", "Critico"),
    ("SRV-WEB-01", "Portal E-Commerce", "Critico"),
    ("SRV-AD-01", "Active Directory", "Critico"),
    ("SRV-APP-02", "API Facturacion", "Alto"),
    ("WKS-FIN-14", "Laptop Finanzas", "Medio"),
    ("WKS-RH-08", "Laptop Recursos Humanos", "Bajo"),
]
CVES = [
    ("CVE-2024-3094", 10.0),
    ("CVE-2023-44487", 7.5),
    ("CVE-2024-21626", 8.6),
    ("CVE-2023-38545", 9.8),
    ("CVE-2024-1086", 7.8),
    ("CVE-2023-23397", 9.8),
]


def generate_all(seed: int = 42) -> None:
    """Genera logs de autenticación, alertas SOC y vulnerabilidades CVE con errores controlados."""
    rng = random.Random(seed)
    RAW_DIR.mkdir(parents=True, exist_ok=True)
    start_dt = datetime(2026, 11, 1, 0, 0, 0)

    # 1. Logs de autenticación (1,200 válidos + errores controlados)
    auth_rows = []
    for i in range(1, 1201):
        ts = start_dt + timedelta(minutes=rng.randint(0, 30 * 24 * 60))
        ip, country = rng.choice(ATTACK_IPS) if rng.random() < 0.45 else (f"10.0.{rng.randint(1,5)}.{rng.randint(10,200)}", "MX")
        status = "FALLO" if (not ip.startswith("10.0.") and rng.random() < 0.82) else ("EXITO" if rng.random() < 0.9 else "FALLO")
        auth_rows.append({
            "id_evento": f"AUTH-{i:05d}",
            "fecha_hora": ts.strftime("%Y-%m-%d %H:%M:%S"),
            "usuario": rng.choice(["admin", "j.perez", "m.lopez", "svc_backup", "soporte", "c.ruiz"]),
            "ip_origen": ip,
            "pais": country,
            "resultado": status,
        })
    # Errores intencionales para Cuarentena
    auth_rows.append(auth_rows[10].copy())  # Duplicado exacto
    auth_rows.append(auth_rows[25].copy())  # Duplicado exacto
    auth_rows.append({"id_evento": "AUTH-99001", "fecha_hora": "fecha-mala", "usuario": "admin", "ip_origen": "10.0.1.5", "pais": "MX", "resultado": "FALLO"})
    auth_rows.append({"id_evento": "AUTH-99002", "fecha_hora": "2026-11-10 10:00:00", "usuario": "root", "ip_origen": "999.999.1.1", "pais": "RU", "resultado": "FALLO"})
    pd.DataFrame(auth_rows).to_csv(RAW_DIR / "logs_autenticacion.csv", index=False, encoding="utf-8")

    # 2. Alertas SOC (450 válidas + errores controlados)
    alert_rows = []
    for i in range(1, 451):
        ts = start_dt + timedelta(hours=rng.randint(0, 30 * 24))
        sev = rng.choices(SEVERITIES, weights=[12, 28, 38, 22])[0]
        ip, _ = rng.choice(ATTACK_IPS)
        is_fp = 1 if (sev in ("Media", "Baja") and rng.random() < 0.25) else 0
        mttd = rng.randint(2, 25) if sev == "Critica" else rng.randint(10, 90)
        mttr = rng.randint(15, 60) if sev == "Critica" else rng.randint(30, 240)
        alert_rows.append({
            "id_alerta": f"SOC-{i:04d}",
            "fecha": ts.strftime("%Y-%m-%d"),
            "tipo_alerta": rng.choice(ALERT_TYPES),
            "severidad": sev,
            "ip_origen": ip,
            "activo_afectado": rng.choice(ASSETS)[0],
            "es_falso_positivo": is_fp,
            "mttd_min": mttd,
            "mttr_min": mttr,
        })
    alert_rows.append(alert_rows[5].copy())  # Duplicado exacto
    alert_rows.append({"id_alerta": "SOC-9901", "fecha": "2026-11-15", "tipo_alerta": "Malware", "severidad": "Critica", "ip_origen": "185.220.101.45", "activo_afectado": "SRV-DB-01", "es_falso_positivo": 0, "mttd_min": -5, "mttr_min": 20})
    pd.DataFrame(alert_rows).to_csv(RAW_DIR / "alertas_soc.csv", index=False, encoding="utf-8")

    # 3. Vulnerabilidades CVE por activo
    cve_rows = []
    idx = 1
    for asset_id, asset_name, crit in ASSETS:
        for cve_code, cvss in rng.sample(CVES, k=4):
            patched = "SI" if (crit == "Bajo" or rng.random() < 0.55) else "NO"
            cve_rows.append({
                "id_vuln": f"VULN-{idx:03d}",
                "activo": asset_id,
                "nombre_activo": asset_name,
                "criticidad_activo": crit,
                "cve": cve_code,
                "cvss": cvss,
                "parcheado": patched,
            })
            idx += 1
    cve_rows.append({"id_vuln": "VULN-999", "activo": "SRV-DB-01", "nombre_activo": "Base de Datos Clientes", "criticidad_activo": "Critico", "cve": "CVE-2024-0000", "cvss": 15.0, "parcheado": "NO"})
    pd.DataFrame(cve_rows).to_csv(RAW_DIR / "vulnerabilidades_cve.csv", index=False, encoding="utf-8")


if __name__ == "__main__":
    generate_all()
    print("Datos SOC generados en", RAW_DIR)
