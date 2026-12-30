# Pipeline ELT + Dashboard SOC / Ciberseguridad (Blue Team Analytics)

Proyecto de **Ingeniería de Datos y Ciberseguridad (SOC Analytics)** con arquitectura **Medallion (Bronze → Silver + Cuarentena → Gold)** en **Python + SQLite**, validación automática de integridad de logs y modelo listo para **Power BI**.

## Fuentes de Datos
- `logs_autenticacion.csv`: Eventos de login (`EXITO` / `FALLO`), IPs de origen y país.
- `alertas_soc.csv`: Alertas por severidad, tipo (`Phishing`, `Fuerza Bruta`, `Malware`, `Escaneo de Puertos`), falsos positivos, **MTTD** y **MTTR**.
- `vulnerabilidades_cve.csv`: Activos, códigos CVE, puntaje **CVSS** y estado de parches.

## Cómo Ejecutarlo
```powershell
python main.py
python -m unittest discover -s tests -v
```

Al terminar, carga los 4 archivos de `data/gold/` en **Power BI Desktop** y aplica `dashboard/tema_corporativo_moderno.json`.
