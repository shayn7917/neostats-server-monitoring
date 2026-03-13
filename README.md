# NeoStats Data Engineering — Virtual Server Monitoring

> **NeoStats Assessment Submission**  
> End-to-end data pipeline + intelligent chatbot for XYZ Corporation's cloud infrastructure analytics.

---

## 📁 Project Structure

```
.
├── pipeline.py                  # Data ingestion, validation, transformation & PII masking
├── app.py                       # Streamlit chatbot (natural language query interface)
├── Sample_Data_Ingestion.csv    # Raw server log dataset (200 records)
├── requirements.txt             # Python dependencies
├── pipeline_output/
│   ├── curated/
│   │   ├── server_logs_clean.csv      # Cleaned, transformed, PII-masked output
│   │   └── server_logs_clean.parquet  # Parquet format (requires pyarrow)
│   ├── quarantine/
│   │   └── error_records.csv          # Invalid / anomalous rows
│   └── reports/
│       └── pipeline_summary.json      # Run statistics and quality metrics
└── pipeline_output/pipeline_run.log   # Execution log
```

---

## 🏗️ Architecture

```
CSV (Raw) → Ingest → Validate → Transform → PII Mask → Parquet/CSV → Power BI / Chatbot
                         ↓
                    Quarantine (error rows)
```

**Tech Stack:**
- Azure Data Factory (orchestration / ingestion — simulated by `pipeline.py`)
- Azure Data Lake Storage Gen2 (raw + curated zones — simulated by local folders)
- Azure Databricks / ADF Data Flows (transformation — simulated by `pipeline.py`)
- Azure Key Vault (PII secrets — simulated by SHA-256 + masking logic)
- Power BI (visualization — separate `.pbix` report)
- Streamlit (chatbot deployment)

---

## ⚙️ Pipeline Steps

### Step 1 — Ingest
- Reads `Sample_Data_Ingestion.csv` (200 server log records, 16 columns)
- Detects encoding, strips column whitespace

### Step 2 — Validate
- Null checks on critical fields (Server_ID, CPU, Memory, Timestamp)
- Numeric range enforcement (CPU 0–100%, Uptime 0–24 hrs)
- Uptime + Downtime consistency check (must sum to 24 hrs ± 0.5)
- Timestamp format validation (DD-MM-YYYY HH:MM)
- Duplicate detection (Server_ID + Timestamp)
- Invalid rows → quarantined to `error_records.csv`

### Step 3 — Transform
- `Availability_Pct` = Uptime / (Uptime + Downtime) × 100
- `Network_Total_MBs` = Traffic_In + Traffic_Out
- `CPU_Alert_Level`: Low / Medium / High / Critical (thresholds: 70 / 85 / 95%)
- `Memory_Status`: Normal / At Risk (threshold: 90%)
- `Region`: AMER / EMEA / APAC (derived from Server_Location)
- `OS_Family`: Linux / Windows (derived from OS_Type)
- `SLA_Status`: In SLA / Breached (threshold: 99.5% availability)
- Timestamp parsed to UTC; Year/Month/Day/Hour extracted

### Step 4 — PII Security
| Field | Treatment |
|---|---|
| IP_Address | Last 2 octets masked (e.g. `192.168.***.***`) |
| Admin_Email | SHA-256 hashed (16-char token) |
| Admin_Phone | Digits redacted, country code kept |
| Admin_Name | SHA-256 tokenized |
| Hostname | Pseudonymized (srv-`<md5_short>`) |

### Step 5 — Export
- Clean CSV → `pipeline_output/curated/server_logs_clean.csv`
- Parquet → `pipeline_output/curated/server_logs_clean.parquet`
- Run summary → `pipeline_output/reports/pipeline_summary.json`

---

## 🤖 Chatbot

The Streamlit app (`app.py`) provides a natural-language interface to query the data.

**Supported queries:**
- `Show top 5 servers by CPU`
- `Which servers are Critical?`
- `Memory usage by OS type`
- `How many servers per region?`
- `SLA breach summary`
- `Network traffic by location`
- `Show servers in Germany`
- `Disk IO analysis`
- `Monthly CPU trend`
- `Fleet overview / summary`

---

## 🚀 Running Locally

```bash
# 1. Install dependencies
pip install -r requirements.txt

# 2. Run the pipeline (generates clean data)
python pipeline.py

# 3. Launch the chatbot
streamlit run app.py
```

## ☁️ Deploying to Streamlit Cloud

1. Push this repo to GitHub (make it **public**)
2. Go to [streamlit.io/cloud](https://streamlit.io/cloud) → Sign in with GitHub
3. Click **New app** → Select your repo → Set **Main file path** to `app.py`
4. Click **Deploy** — your public URL will appear in ~2 minutes

---

## 📊 Dataset

| Column | Type | Description |
|---|---|---|
| Server_ID | UUID | Unique server identifier |
| Hostname | String | Server hostname (pseudonymized) |
| IP_Address | String | Server IP (masked) |
| OS_Type | String | Operating system |
| Server_Location | String | Physical/cloud region |
| CPU_Utilization (%) | Float | CPU load percentage |
| Memory_Usage (%) | Float | RAM usage percentage |
| Disk_IO (%) | Float | Disk I/O activity |
| Network_Traffic_In (MB/s) | Float | Inbound throughput |
| Network_Traffic_Out (MB/s) | Float | Outbound throughput |
| Uptime (Hours) | Float | Hours server was up |
| Downtime (Hours) | Float | Hours server was down |
| Admin_Name | String | Admin contact (PII — tokenized) |
| Admin_Email | String | Admin email (PII — hashed) |
| Admin_Phone | String | Admin phone (PII — redacted) |
| Log_Timestamp | Datetime | Log capture time |

---

## 🔒 PII Compliance

All sensitive fields are masked **before** the curated data layer. Power BI and the chatbot **never** access raw PII. Encryption tokens allow consistent joins without exposing plaintext identities. Approach aligned with GDPR Article 25 (data protection by design).

---

*NeoStats Data Engineering Assessment — XYZ Corporation Virtual Server Monitoring*
