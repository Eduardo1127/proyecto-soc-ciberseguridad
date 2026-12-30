# Pipeline ELT + Dashboard SOC / Ciberseguridad (Blue Team Analytics)

Proyecto de **Ingeniería de Datos y Ciberseguridad (SOC Analytics)** con arquitectura **Medallion (Bronze → Silver + Cuarentena → Gold)** en **Python + SQLite**, validación automática de integridad de logs y dashboard ejecutivo de 3 páginas en **Power BI**.

## Vistas del Dashboard SOC en Power BI

### 1. Resumen Ejecutivo SOC
Alertas Totales (**450**), Alertas Críticas (**60**), **MTTD** (**45.54 min**), **MTTR**, **% Falsos Positivos** (**14.22%**), tendencia diaria y desglose por tipo de ataque y severidad.

![Resumen Ejecutivo SOC](docs/capturas/01_resumen_ejecutivo_soc.png)

### 2. Radar de Amenazas
**498** intentos fallidos de login, ranking de IPs atacantes reales y distribución por país de origen.

![Radar de Amenazas](docs/capturas/02_radar_amenazas.png)

### 3. Vulnerabilidades (CVEs) y Calidad de Logs
Activos críticos sin parchear (`parcheado = NO`) y **7 eventos inválidos aislados en cuarentena** (`DUPLICADO_EXACTO`, `CVSS_FUERA_DE_RANGO`, `FECHA_HORA_INVALIDA`, `IP_MAL_FORMADA`, `TIEMPO_NEGATIVO`).

![CVEs y Calidad](docs/capturas/03_cves_y_calidad.png)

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
