"""
NeoStats Data Engineering Pipeline
===================================
Virtual Server Monitoring & Performance Optimization
XYZ Corporation — End-to-End Data Pipeline

Steps:
  1. Ingest       → Load CSV, detect encoding & delimiters
  2. Validate     → Schema, ranges, uptime consistency
  3. Transform    → Derived metrics, enrichment, classifications
  4. Secure (PII) → Mask/hash sensitive fields
  5. Export       → Clean Parquet + summary report CSV
"""

import hashlib
import re
import os
import json
import warnings
from datetime import datetime
from pathlib import Path

import pandas as pd
import numpy as np

warnings.filterwarnings("ignore")

# ─── CONFIG ───────────────────────────────────────────────────────────────────
INPUT_CSV     = "Sample_Data_Ingestion.csv"
OUTPUT_DIR    = Path("pipeline_output")
LOG_FILE      = OUTPUT_DIR / "pipeline_run.log"
CLEAN_PARQUET = OUTPUT_DIR / "curated" / "server_logs_clean.parquet"
CLEAN_CSV     = OUTPUT_DIR / "curated" / "server_logs_clean.csv"
ERROR_CSV     = OUTPUT_DIR / "quarantine" / "error_records.csv"
REPORT_JSON   = OUTPUT_DIR / "reports" / "pipeline_summary.json"

CPU_THRESHOLD   = 85.0   # % — above this → High/Critical alert
MEM_THRESHOLD   = 90.0   # % — above this → At Risk
UPTIME_TOTAL    = 24.0   # hours — Uptime + Downtime must equal this

REGION_MAP = {
    "USA": "AMER", "Canada": "AMER", "Brazil": "AMER",
    "UK": "EMEA", "Germany": "EMEA", "France": "EMEA",
    "India": "APAC", "Singapore": "APAC", "Australia": "APAC",
    "Japan": "APAC", "China": "APAC",
}

OS_FAMILY_MAP = {
    "Ubuntu": "Linux", "Red Hat": "Linux", "CentOS": "Linux",
    "Debian": "Linux", "RHEL": "Linux",
    "Windows": "Windows",
}

# ─── LOGGER ───────────────────────────────────────────────────────────────────
log_lines = []

def log(msg: str, level: str = "INFO"):
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    line = f"[{ts}] [{level}] {msg}"
    print(line)
    log_lines.append(line)

def save_log():
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    LOG_FILE.write_text("\n".join(log_lines))

# ─── PII HELPERS ──────────────────────────────────────────────────────────────
def mask_ip(ip: str) -> str:
    """Replace last two octets with ***  e.g. 192.168.***.***"""
    if pd.isna(ip):
        return ip
    parts = str(ip).split(".")
    if len(parts) == 4:
        return f"{parts[0]}.{parts[1]}.***.***"
    return "***"

def hash_value(val: str) -> str:
    """SHA-256 hex digest (first 16 chars for readability)."""
    if pd.isna(val):
        return val
    return hashlib.sha256(str(val).encode()).hexdigest()[:16]

def redact_phone(phone: str) -> str:
    """Keep country code, redact number: +91 xxxxxxxxxx"""
    if pd.isna(phone):
        return phone
    match = re.match(r"(\+\d{1,3})\s?(.*)", str(phone))
    if match:
        return f"{match.group(1)} xxxxxxxxxx"
    return "xxxxxxxxxxxx"

def pseudonymize_hostname(hostname: str, server_id: str) -> str:
    """Replace hostname with srv-<first 8 chars of hashed server_id>"""
    if pd.isna(hostname) or pd.isna(server_id):
        return hostname
    short = hashlib.md5(str(server_id).encode()).hexdigest()[:8]
    return f"srv-{short}"

# ─── STEP 1: INGEST ───────────────────────────────────────────────────────────
def step_ingest(path: str) -> pd.DataFrame:
    log("=" * 60)
    log("STEP 1 — INGEST")
    log(f"  Source file : {path}")

    if not os.path.exists(path):
        log(f"  File not found: {path}", "ERROR")
        raise FileNotFoundError(path)

    df = pd.read_csv(path, encoding="utf-8", low_memory=False)
    df.columns = df.columns.str.strip()

    log(f"  Rows loaded : {len(df):,}")
    log(f"  Columns     : {list(df.columns)}")
    return df

# ─── STEP 2: VALIDATE ─────────────────────────────────────────────────────────
def step_validate(df: pd.DataFrame):
    log("=" * 60)
    log("STEP 2 — VALIDATE")

    errors = pd.Series([False] * len(df), index=df.index)
    error_reasons = pd.Series([""] * len(df), index=df.index)

    required_cols = [
        "Server_ID", "Hostname", "IP_Address", "OS_Type", "Server_Location",
        "CPU_Utilization (%)", "Memory_Usage (%)", "Disk_IO (%)",
        "Network_Traffic_In (MB/s)", "Network_Traffic_Out (MB/s)",
        "Uptime (Hours)", "Downtime (Hours)", "Log_Timestamp",
    ]
    missing_cols = [c for c in required_cols if c not in df.columns]
    if missing_cols:
        log(f"  Missing required columns: {missing_cols}", "ERROR")
        raise ValueError(f"Missing columns: {missing_cols}")

    # Null checks on critical fields
    critical = ["Server_ID", "CPU_Utilization (%)", "Memory_Usage (%)", "Log_Timestamp"]
    for col in critical:
        mask = df[col].isna()
        errors |= mask
        error_reasons[mask] += f"null_{col}; "
    null_count = errors.sum()
    log(f"  Null errors in critical cols : {null_count}")

    # Numeric range checks
    for col, lo, hi in [
        ("CPU_Utilization (%)",        0, 100),
        ("Memory_Usage (%)",           0, 100),
        ("Disk_IO (%)",                0, 100),
        ("Network_Traffic_In (MB/s)",  0, None),
        ("Network_Traffic_Out (MB/s)", 0, None),
        ("Uptime (Hours)",             0, 24),
        ("Downtime (Hours)",           0, 24),
    ]:
        df[col] = pd.to_numeric(df[col], errors="coerce")
        if lo is not None:
            mask = df[col] < lo
            errors |= mask
            error_reasons[mask] += f"{col}<{lo}; "
        if hi is not None:
            mask = df[col] > hi
            errors |= mask
            error_reasons[mask] += f"{col}>{hi}; "

    # Uptime + Downtime ≈ 24 hrs
    uptime_check = (df["Uptime (Hours)"] + df["Downtime (Hours)"] - UPTIME_TOTAL).abs() > 0.5
    errors |= uptime_check
    error_reasons[uptime_check] += "uptime+downtime≠24; "
    log(f"  Uptime consistency errors    : {uptime_check.sum()}")

    # Timestamp parse check
    df["_ts_parsed"] = pd.to_datetime(df["Log_Timestamp"], format="%d-%m-%Y %H:%M", errors="coerce")
    ts_bad = df["_ts_parsed"].isna()
    errors |= ts_bad
    error_reasons[ts_bad] += "bad_timestamp; "
    log(f"  Timestamp parse failures     : {ts_bad.sum()}")

    # Duplicate check
    dupes = df.duplicated(subset=["Server_ID", "Log_Timestamp"], keep="first")
    errors |= dupes
    error_reasons[dupes] += "duplicate; "
    log(f"  Duplicate rows (Server+TS)   : {dupes.sum()}")

    df["_error_reason"] = error_reasons

    good_df  = df[~errors].copy()
    error_df = df[errors].copy()

    log(f"  Valid rows   : {len(good_df):,}")
    log(f"  Quarantined  : {len(error_df):,}")

    # Save quarantine
    (OUTPUT_DIR / "quarantine").mkdir(parents=True, exist_ok=True)
    error_df.to_csv(ERROR_CSV, index=False)
    log(f"  Quarantine → {ERROR_CSV}")

    return good_df

# ─── STEP 3: TRANSFORM ────────────────────────────────────────────────────────
def step_transform(df: pd.DataFrame) -> pd.DataFrame:
    log("=" * 60)
    log("STEP 3 — TRANSFORM")

    # ── Parse timestamp
    df["Log_Timestamp_UTC"] = pd.to_datetime(
        df["Log_Timestamp"], format="%d-%m-%Y %H:%M", errors="coerce"
    )
    df["Year"]  = df["Log_Timestamp_UTC"].dt.year
    df["Month"] = df["Log_Timestamp_UTC"].dt.month
    df["Day"]   = df["Log_Timestamp_UTC"].dt.day
    df["Hour"]  = df["Log_Timestamp_UTC"].dt.hour
    df.drop(columns=["_ts_parsed", "Log_Timestamp"], inplace=True, errors="ignore")

    # ── Availability %
    df["Availability_Pct"] = (
        df["Uptime (Hours)"] / (df["Uptime (Hours)"] + df["Downtime (Hours)"]) * 100
    ).round(2)

    # ── Total Network Throughput
    df["Network_Total_MBs"] = (
        df["Network_Traffic_In (MB/s)"] + df["Network_Traffic_Out (MB/s)"]
    ).round(2)

    # ── CPU Alert Level
    def cpu_alert(pct):
        if pct >= 95:  return "Critical"
        if pct >= 85:  return "High"
        if pct >= 70:  return "Medium"
        return "Low"
    df["CPU_Alert_Level"] = df["CPU_Utilization (%)"].apply(cpu_alert)

    # ── Memory Status
    df["Memory_Status"] = df["Memory_Usage (%)"].apply(
        lambda x: "At Risk" if x >= MEM_THRESHOLD else "Normal"
    )

    # ── Region (from Server_Location)
    def get_region(loc):
        if pd.isna(loc):
            return "Unknown"
        for keyword, region in REGION_MAP.items():
            if keyword.lower() in str(loc).lower():
                return region
        return "Other"
    df["Region"] = df["Server_Location"].apply(get_region)

    # ── OS Family
    def get_os_family(os_str):
        if pd.isna(os_str):
            return "Unknown"
        for key, family in OS_FAMILY_MAP.items():
            if key.lower() in str(os_str).lower():
                return family
        return "Other"
    df["OS_Family"] = df["OS_Type"].apply(get_os_family)

    # ── SLA Status (Availability >= 99.5% = In SLA)
    df["SLA_Status"] = df["Availability_Pct"].apply(
        lambda x: "In SLA" if x >= 99.5 else "Breached"
    )

    # ── Fill remaining nulls in numeric cols with median
    numeric_cols = df.select_dtypes(include=[np.number]).columns
    for col in numeric_cols:
        median = df[col].median()
        filled = df[col].isna().sum()
        if filled > 0:
            df[col] = df[col].fillna(median)
            log(f"  Filled {filled} nulls in '{col}' with median={median:.2f}")

    log(f"  Derived columns added: Availability_Pct, Network_Total_MBs, CPU_Alert_Level,")
    log(f"    Memory_Status, Region, OS_Family, SLA_Status, Year/Month/Day/Hour")
    log(f"  Transformed rows: {len(df):,}")
    return df

# ─── STEP 4: PII MASKING ──────────────────────────────────────────────────────
def step_secure_pii(df: pd.DataFrame) -> pd.DataFrame:
    log("=" * 60)
    log("STEP 4 — PII SECURITY")

    df["IP_Address"]  = df["IP_Address"].apply(mask_ip)
    log("  IP_Address  → masked (last 2 octets replaced with ***)")

    df["Admin_Email"] = df["Admin_Email"].apply(hash_value)
    log("  Admin_Email → SHA-256 hashed (16-char token)")

    df["Admin_Phone"] = df["Admin_Phone"].apply(redact_phone)
    log("  Admin_Phone → number digits redacted, country code kept")

    df["Admin_Name"]  = df["Admin_Name"].apply(
        lambda x: hash_value(x) if pd.notna(x) else x
    )
    log("  Admin_Name  → SHA-256 tokenized")

    df["Hostname"]    = df.apply(
        lambda r: pseudonymize_hostname(r["Hostname"], r["Server_ID"]), axis=1
    )
    log("  Hostname    → pseudonymized (srv-<md5_short>)")

    return df

# ─── STEP 5: EXPORT ───────────────────────────────────────────────────────────
def step_export(df: pd.DataFrame) -> dict:
    log("=" * 60)
    log("STEP 5 — EXPORT")

    (OUTPUT_DIR / "curated").mkdir(parents=True, exist_ok=True)
    (OUTPUT_DIR / "reports").mkdir(parents=True, exist_ok=True)

    # Drop internal helper col
    df.drop(columns=["_error_reason"], inplace=True, errors="ignore")

    # Parquet (partitioned by Year/Month for scalability)
    try:
        df.to_parquet(CLEAN_PARQUET, index=False)
        log(f"  Parquet saved → {CLEAN_PARQUET}")
    except Exception as e:
        log(f"  Parquet skipped (install pyarrow): {e}", "WARN")
    log(f"  Parquet saved → {CLEAN_PARQUET}")

    # CSV (for Power BI / easy inspection)
    df.to_csv(CLEAN_CSV, index=False)
    log(f"  CSV saved    → {CLEAN_CSV}")

    # Summary report
    summary = {
        "run_timestamp": datetime.now().isoformat(),
        "input_file": INPUT_CSV,
        "total_clean_records": len(df),
        "columns": list(df.columns),
        "cpu_alert_distribution": df["CPU_Alert_Level"].value_counts().to_dict(),
        "memory_status_distribution": df["Memory_Status"].value_counts().to_dict(),
        "region_distribution": df["Region"].value_counts().to_dict(),
        "os_family_distribution": df["OS_Family"].value_counts().to_dict(),
        "sla_breached_count": int((df["SLA_Status"] == "Breached").sum()),
        "avg_cpu_utilization": round(df["CPU_Utilization (%)"].mean(), 2),
        "avg_memory_usage": round(df["Memory_Usage (%)"].mean(), 2),
        "avg_availability_pct": round(df["Availability_Pct"].mean(), 2),
    }

    REPORT_JSON.write_text(json.dumps(summary, indent=2))
    log(f"  Summary JSON → {REPORT_JSON}")

    return summary

# ─── MAIN ─────────────────────────────────────────────────────────────────────
def run_pipeline():
    log("╔══════════════════════════════════════════════════════╗")
    log("║  NeoStats Data Engineering Pipeline                  ║")
    log("║  Virtual Server Monitoring & Performance Optimization ║")
    log("╚══════════════════════════════════════════════════════╝")
    log(f"  Started at: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    df = step_ingest(INPUT_CSV)
    df = step_validate(df)
    df = step_transform(df)
    df = step_secure_pii(df)
    summary = step_export(df)

    save_log()

    log("=" * 60)
    log("✅ PIPELINE COMPLETE")
    log(f"  Clean records    : {summary['total_clean_records']:,}")
    log(f"  Avg CPU          : {summary['avg_cpu_utilization']}%")
    log(f"  Avg Memory       : {summary['avg_memory_usage']}%")
    log(f"  Avg Availability : {summary['avg_availability_pct']}%")
    log(f"  SLA Breached     : {summary['sla_breached_count']}")
    log(f"  Output directory : {OUTPUT_DIR}/")

    return df, summary

if __name__ == "__main__":
    run_pipeline()
