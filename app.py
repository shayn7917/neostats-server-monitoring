"""
NeoStats Server Intelligence Chatbot
=====================================
Streamlit chatbot that answers natural-language questions
about the processed server monitoring data.

Run locally:  streamlit run app.py
Deploy:       Push to GitHub → connect to streamlit.io/cloud
"""

import re
import hashlib
from pathlib import Path
from datetime import datetime

import pandas as pd
import numpy as np
import streamlit as st
import plotly.express as px
import plotly.graph_objects as go

# ─── PAGE CONFIG ──────────────────────────────────────────────────────────────
st.set_page_config(
    page_title="NeoStats Server Intelligence",
    page_icon="🖥️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ─── THEME / STYLE ────────────────────────────────────────────────────────────
st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=Space+Grotesk:wght@300;400;600;700&family=JetBrains+Mono:wght@400;600&display=swap');

html, body, [class*="css"] { font-family: 'Space Grotesk', sans-serif; }

.main { background: #0D1B2A; }
.block-container { padding-top: 1.5rem !important; }

/* Chat bubbles */
.user-bubble {
    background: linear-gradient(135deg, #065A82, #1C7293);
    color: #fff;
    padding: 12px 18px;
    border-radius: 18px 18px 4px 18px;
    margin: 8px 0;
    max-width: 78%;
    margin-left: auto;
    font-size: 14px;
    line-height: 1.5;
    box-shadow: 0 2px 12px rgba(0,0,0,0.3);
}
.bot-bubble {
    background: linear-gradient(135deg, #1a2940, #1e3350);
    color: #e0eaf5;
    padding: 14px 18px;
    border-radius: 18px 18px 18px 4px;
    margin: 8px 0;
    max-width: 90%;
    font-size: 14px;
    line-height: 1.6;
    border-left: 3px solid #00C2CB;
    box-shadow: 0 2px 12px rgba(0,0,0,0.3);
}
.bot-bubble code {
    font-family: 'JetBrains Mono', monospace;
    background: rgba(0,194,203,0.12);
    padding: 2px 6px;
    border-radius: 4px;
    font-size: 13px;
    color: #00C2CB;
}
.metric-card {
    background: linear-gradient(135deg, #1a2940, #1e3350);
    border: 1px solid rgba(0,194,203,0.2);
    border-radius: 12px;
    padding: 16px;
    text-align: center;
    box-shadow: 0 4px 20px rgba(0,0,0,0.3);
}
.metric-value {
    font-size: 2rem;
    font-weight: 700;
    color: #00C2CB;
    line-height: 1;
}
.metric-label {
    font-size: 0.75rem;
    color: #7A8FAD;
    text-transform: uppercase;
    letter-spacing: 0.08em;
    margin-top: 4px;
}
.chip {
    display: inline-block;
    background: rgba(0,194,203,0.12);
    color: #00C2CB;
    border: 1px solid rgba(0,194,203,0.3);
    border-radius: 20px;
    padding: 4px 12px;
    font-size: 12px;
    margin: 3px;
    cursor: pointer;
}
.header-bar {
    background: linear-gradient(90deg, #0D1B2A, #065A82);
    border-bottom: 2px solid #00C2CB;
    padding: 12px 24px;
    border-radius: 10px;
    margin-bottom: 16px;
}
</style>
""", unsafe_allow_html=True)

# ─── DATA LOADING ─────────────────────────────────────────────────────────────
REGION_MAP = {
    "USA": "AMER","Canada": "AMER","Brazil": "AMER",
    "UK": "EMEA","Germany": "EMEA","France": "EMEA",
    "India": "APAC","Singapore": "APAC","Australia": "APAC",
    "Japan": "APAC","China": "APAC",
}
OS_FAMILY_MAP = {
    "Ubuntu": "Linux","Red Hat": "Linux","CentOS": "Linux","Debian": "Linux","RHEL": "Linux",
    "Windows": "Windows",
}

def mask_ip(ip):
    if pd.isna(ip): return ip
    parts = str(ip).split(".")
    return f"{parts[0]}.{parts[1]}.***.***" if len(parts) == 4 else "***"

def hash_val(v):
    if pd.isna(v): return v
    return hashlib.sha256(str(v).encode()).hexdigest()[:16]

def redact_phone(p):
    if pd.isna(p): return p
    m = re.match(r"(\+\d{1,3})\s?(.*)", str(p))
    return f"{m.group(1)} xxxxxxxxxx" if m else "xxxxxxxxxxxx"

@st.cache_data
def load_data():
    # Try curated output first, fall back to raw CSV
    paths = [
        "pipeline_output/curated/server_logs_clean.csv",
        "Sample_Data_Ingestion.csv",
    ]
    df = None
    for p in paths:
        if Path(p).exists():
            df = pd.read_csv(p)
            break

    if df is None:
        st.error("No data file found. Place Sample_Data_Ingestion.csv in the app folder.")
        st.stop()

    df.columns = df.columns.str.strip()

    # Run transforms if raw file
    if "CPU_Alert_Level" not in df.columns:
        # PII mask
        if "IP_Address" in df.columns:
            df["IP_Address"] = df["IP_Address"].apply(mask_ip)
        if "Admin_Email" in df.columns:
            df["Admin_Email"] = df["Admin_Email"].apply(hash_val)
        if "Admin_Phone" in df.columns:
            df["Admin_Phone"] = df["Admin_Phone"].apply(redact_phone)
        if "Admin_Name" in df.columns:
            df["Admin_Name"] = df["Admin_Name"].apply(hash_val)

        # Timestamp
        if "Log_Timestamp" in df.columns:
            df["Log_Timestamp_UTC"] = pd.to_datetime(
                df["Log_Timestamp"], format="%d-%m-%Y %H:%M", errors="coerce"
            )
            df["Year"]  = df["Log_Timestamp_UTC"].dt.year
            df["Month"] = df["Log_Timestamp_UTC"].dt.month
            df["Hour"]  = df["Log_Timestamp_UTC"].dt.hour

        cpu = "CPU_Utilization (%)"
        mem = "Memory_Usage (%)"
        up  = "Uptime (Hours)"
        dn  = "Downtime (Hours)"
        net_in  = "Network_Traffic_In (MB/s)"
        net_out = "Network_Traffic_Out (MB/s)"

        df["Availability_Pct"] = (df[up] / (df[up] + df[dn]) * 100).round(2)
        df["Network_Total_MBs"] = (df[net_in] + df[net_out]).round(2)

        def cpu_alert(v):
            if v >= 95: return "Critical"
            if v >= 85: return "High"
            if v >= 70: return "Medium"
            return "Low"
        df["CPU_Alert_Level"] = df[cpu].apply(cpu_alert)
        df["Memory_Status"]   = df[mem].apply(lambda x: "At Risk" if x >= 90 else "Normal")
        df["Region"]          = df["Server_Location"].apply(
            lambda loc: next((r for k,r in REGION_MAP.items() if k.lower() in str(loc).lower()), "Other")
        )
        df["OS_Family"] = df["OS_Type"].apply(
            lambda o: next((f for k,f in OS_FAMILY_MAP.items() if k.lower() in str(o).lower()), "Other")
        )
        df["SLA_Status"] = df["Availability_Pct"].apply(lambda x: "In SLA" if x >= 99.5 else "Breached")

    return df

df = load_data()

# ─── NLP QUERY ENGINE ─────────────────────────────────────────────────────────
def answer(question: str, df: pd.DataFrame):
    """
    Rule-based NLP query engine.
    Returns (text_answer: str, chart: plotly fig or None, table: DataFrame or None)
    """
    q  = question.lower().strip()
    fig = None
    tbl = None

    cpu_col = "CPU_Utilization (%)"
    mem_col = "Memory_Usage (%)"
    avail_col = "Availability_Pct"
    net_col = "Network_Total_MBs"

    # ── HELP ──────────────────────────────────────────────────────────────────
    if any(w in q for w in ["help", "what can you", "what do you", "commands", "how to"]):
        return (
            "I can answer questions like:\n\n"
            "- **Show top 5 servers by CPU usage**\n"
            "- **Which servers are Critical?**\n"
            "- **Show memory usage by OS type**\n"
            "- **How many servers are in each region?**\n"
            "- **What is the average availability?**\n"
            "- **Show servers in Germany**\n"
            "- **How many SLA breaches are there?**\n"
            "- **Show network traffic by location**\n"
            "- **Which servers have high disk IO?**\n"
            "- **Give me a summary / overview**",
            None, None
        )

    # ── OVERVIEW / SUMMARY ────────────────────────────────────────────────────
    if any(w in q for w in ["summary", "overview", "stats", "total", "how many servers", "count"]):
        total = len(df)
        critical = (df["CPU_Alert_Level"] == "Critical").sum()
        at_risk  = (df["Memory_Status"] == "At Risk").sum()
        breached = (df["SLA_Status"] == "Breached").sum()
        avg_cpu  = df[cpu_col].mean()
        avg_mem  = df[mem_col].mean()
        avg_avail = df[avail_col].mean()
        regions  = df["Region"].value_counts().to_dict()

        text = (
            f"📊 **Fleet Overview** ({total} server log records)\n\n"
            f"| Metric | Value |\n|---|---|\n"
            f"| Avg CPU Utilization | `{avg_cpu:.1f}%` |\n"
            f"| Avg Memory Usage | `{avg_mem:.1f}%` |\n"
            f"| Avg Availability | `{avg_avail:.1f}%` |\n"
            f"| Critical CPU Alerts | `{critical}` |\n"
            f"| Memory At Risk | `{at_risk}` |\n"
            f"| SLA Breached | `{breached}` |\n\n"
            f"**Regions:** " + ", ".join([f"{r}: {c}" for r,c in regions.items()])
        )

        fig = px.bar(
            df["CPU_Alert_Level"].value_counts().reset_index(),
            x="CPU_Alert_Level", y="count",
            color="CPU_Alert_Level",
            color_discrete_map={"Critical":"#EF4444","High":"#F97316","Medium":"#EAB308","Low":"#22C55E"},
            title="CPU Alert Level Distribution",
            labels={"CPU_Alert_Level": "Alert Level", "count": "Server Count"},
            template="plotly_dark",
        )
        fig.update_layout(showlegend=False, plot_bgcolor="#0D1B2A", paper_bgcolor="#0D1B2A")
        return text, fig, None

    # ── TOP N BY CPU ──────────────────────────────────────────────────────────
    if ("top" in q or "highest" in q or "most" in q) and ("cpu" in q or "utilization" in q):
        n = int(re.search(r'\d+', q).group()) if re.search(r'\d+', q) else 5
        top = df.nlargest(n, cpu_col)[["Server_ID", "Hostname", cpu_col, "CPU_Alert_Level", "Server_Location"]].reset_index(drop=True)
        top.index += 1
        fig = px.bar(top, x="Server_ID", y=cpu_col,
                     color="CPU_Alert_Level",
                     color_discrete_map={"Critical":"#EF4444","High":"#F97316","Medium":"#EAB308","Low":"#22C55E"},
                     title=f"Top {n} Servers by CPU Utilization",
                     template="plotly_dark")
        fig.update_layout(plot_bgcolor="#0D1B2A", paper_bgcolor="#0D1B2A")
        text = f"🔥 **Top {n} servers by CPU utilization:**"
        return text, fig, top

    # ── CRITICAL SERVERS ──────────────────────────────────────────────────────
    if "critical" in q:
        crit = df[df["CPU_Alert_Level"] == "Critical"][[
            "Server_ID", "Hostname", cpu_col, "Server_Location", "OS_Type", avail_col
        ]].reset_index(drop=True)
        crit.index += 1
        text = f"🚨 **{len(crit)} Critical CPU servers** (≥95% utilization):"
        return text, None, crit if len(crit) > 0 else None

    # ── HIGH ALERT ────────────────────────────────────────────────────────────
    if "high" in q and ("alert" in q or "cpu" in q):
        high = df[df["CPU_Alert_Level"].isin(["High","Critical"])][[
            "Server_ID", "Hostname", cpu_col, "CPU_Alert_Level", "Server_Location"
        ]].reset_index(drop=True)
        high.index += 1
        text = f"⚠️ **{len(high)} servers** with High or Critical CPU alerts:"
        return text, None, high

    # ── MEMORY ────────────────────────────────────────────────────────────────
    if "memory" in q or "mem" in q or "ram" in q:
        if "by os" in q or "os type" in q or "operating" in q:
            grp = df.groupby("OS_Type")[mem_col].mean().reset_index().sort_values(mem_col, ascending=False)
            grp[mem_col] = grp[mem_col].round(2)
            fig = px.bar(grp, x="OS_Type", y=mem_col,
                         title="Avg Memory Usage by OS Type",
                         template="plotly_dark", color=mem_col,
                         color_continuous_scale="Teal")
            fig.update_layout(plot_bgcolor="#0D1B2A", paper_bgcolor="#0D1B2A")
            return "💾 **Average memory usage by OS type:**", fig, grp
        if "risk" in q or "at risk" in q or "high" in q:
            risk = df[df["Memory_Status"] == "At Risk"][[
                "Server_ID", "Hostname", mem_col, "OS_Type", "Server_Location"
            ]].reset_index(drop=True)
            risk.index += 1
            return f"💾 **{len(risk)} servers At Risk** (Memory ≥ 90%):", None, risk
        # General memory chart
        fig = px.histogram(df, x=mem_col, nbins=20,
                           title="Memory Usage Distribution",
                           template="plotly_dark", color_discrete_sequence=["#00C2CB"])
        fig.update_layout(plot_bgcolor="#0D1B2A", paper_bgcolor="#0D1B2A")
        return f"💾 Avg memory usage: **{df[mem_col].mean():.1f}%**, max: **{df[mem_col].max():.1f}%**", fig, None

    # ── SLA ───────────────────────────────────────────────────────────────────
    if "sla" in q or "breach" in q or "availability" in q:
        breached = df[df["SLA_Status"] == "Breached"]
        in_sla   = df[df["SLA_Status"] == "In SLA"]
        fig = px.pie(
            values=[len(in_sla), len(breached)],
            names=["In SLA", "Breached"],
            color_discrete_map={"In SLA": "#22C55E", "Breached": "#EF4444"},
            title="SLA Compliance",
            template="plotly_dark",
        )
        fig.update_layout(paper_bgcolor="#0D1B2A")
        text = (
            f"📋 **SLA Status:**\n\n"
            f"- ✅ In SLA: `{len(in_sla)}` servers (avg avail: {in_sla[avail_col].mean():.1f}%)\n"
            f"- ❌ Breached: `{len(breached)}` servers (avg avail: {breached[avail_col].mean():.1f}%)\n\n"
            f"Note: SLA threshold = 99.5% availability"
        )
        return text, fig, None

    # ── REGION / LOCATION ─────────────────────────────────────────────────────
    if "region" in q or ("how many" in q and "location" in q):
        grp = df.groupby("Region").agg(
            Count=("Server_ID", "count"),
            Avg_CPU=(cpu_col, "mean"),
            Avg_Mem=(mem_col, "mean"),
        ).reset_index()
        grp["Avg_CPU"] = grp["Avg_CPU"].round(1)
        grp["Avg_Mem"] = grp["Avg_Mem"].round(1)
        fig = px.bar(grp, x="Region", y="Count",
                     color="Avg_CPU", color_continuous_scale="Teal",
                     title="Server Count by Region (colored by Avg CPU)",
                     template="plotly_dark")
        fig.update_layout(plot_bgcolor="#0D1B2A", paper_bgcolor="#0D1B2A")
        return "🌍 **Server distribution by region:**", fig, grp

    # ── SPECIFIC LOCATION FILTER ───────────────────────────────────────────────
    for loc_keyword in ["germany", "berlin", "london", "uk", "usa", "india", "new york",
                         "singapore", "france", "australia", "japan"]:
        if loc_keyword in q:
            filtered = df[df["Server_Location"].str.lower().str.contains(loc_keyword, na=False)][[
                "Server_ID", "Hostname", cpu_col, mem_col, avail_col, "OS_Type"
            ]].reset_index(drop=True)
            filtered.index += 1
            return f"📍 **{len(filtered)} servers in '{loc_keyword.title()}':**", None, filtered

    # ── NETWORK TRAFFIC ───────────────────────────────────────────────────────
    if "network" in q or "traffic" in q or "bandwidth" in q:
        grp = df.groupby("Server_Location")["Network_Total_MBs"].mean().reset_index()
        grp = grp.sort_values("Network_Total_MBs", ascending=False).head(10)
        grp["Network_Total_MBs"] = grp["Network_Total_MBs"].round(2)
        fig = px.bar(grp, x="Server_Location", y="Network_Total_MBs",
                     title="Avg Total Network Throughput by Location (MB/s)",
                     template="plotly_dark", color="Network_Total_MBs",
                     color_continuous_scale="Blues")
        fig.update_layout(plot_bgcolor="#0D1B2A", paper_bgcolor="#0D1B2A",
                          xaxis_tickangle=-30)
        return "🌐 **Network throughput (Traffic In + Out) by location:**", fig, None

    # ── DISK IO ───────────────────────────────────────────────────────────────
    if "disk" in q or "io" in q or "storage" in q:
        top = df.nlargest(10, "Disk_IO (%)")[[
            "Server_ID", "Hostname", "Disk_IO (%)", "Server_Location", cpu_col
        ]].reset_index(drop=True)
        top.index += 1
        fig = px.scatter(df, x=cpu_col, y="Disk_IO (%)", color="OS_Family",
                         title="CPU vs Disk I/O (by OS Family)",
                         template="plotly_dark",
                         hover_data=["Server_Location"])
        fig.update_layout(plot_bgcolor="#0D1B2A", paper_bgcolor="#0D1B2A")
        return f"💿 **Disk I/O analysis** — avg: **{df['Disk_IO (%)'].mean():.1f}%**, max: **{df['Disk_IO (%)'].max():.1f}%**", fig, top

    # ── OS TYPE ───────────────────────────────────────────────────────────────
    if "os" in q or "operating system" in q or "linux" in q or "windows" in q:
        grp = df.groupby("OS_Family").agg(
            Count=("Server_ID","count"),
            Avg_CPU=(cpu_col,"mean"),
            Avg_Mem=(mem_col,"mean"),
        ).reset_index()
        grp["Avg_CPU"] = grp["Avg_CPU"].round(1)
        grp["Avg_Mem"] = grp["Avg_Mem"].round(1)
        fig = px.pie(grp, values="Count", names="OS_Family",
                     title="Server Distribution by OS Family",
                     template="plotly_dark",
                     color_discrete_sequence=["#065A82","#00C2CB","#1C7293"])
        fig.update_layout(paper_bgcolor="#0D1B2A")
        return "🖥️ **OS Family breakdown:**", fig, grp

    # ── UPTIME ────────────────────────────────────────────────────────────────
    if "uptime" in q or "downtime" in q:
        avg_up = df["Uptime (Hours)"].mean()
        avg_dn = df["Downtime (Hours)"].mean()
        worst  = df.nlargest(5, "Downtime (Hours)")[["Server_ID","Hostname","Downtime (Hours)","Server_Location"]]
        worst.index += 1
        text = (
            f"⏱️ **Uptime/Downtime Summary:**\n\n"
            f"- Avg Uptime: `{avg_up:.2f}` hrs\n"
            f"- Avg Downtime: `{avg_dn:.2f}` hrs\n\n"
            f"**Top 5 worst downtime servers:**"
        )
        return text, None, worst

    # ── TREND / TIME ──────────────────────────────────────────────────────────
    if "trend" in q or "over time" in q or "monthly" in q or "time" in q:
        if "Month" in df.columns:
            grp = df.groupby("Month")[[cpu_col, mem_col]].mean().reset_index()
            grp.columns = ["Month","Avg CPU (%)","Avg Memory (%)"]
            fig = px.line(grp, x="Month", y=["Avg CPU (%)","Avg Memory (%)"],
                          title="Monthly Avg CPU & Memory Trend",
                          template="plotly_dark",
                          color_discrete_sequence=["#00C2CB","#F97316"])
            fig.update_layout(plot_bgcolor="#0D1B2A", paper_bgcolor="#0D1B2A")
            return "📈 **Monthly performance trend:**", fig, None

    # ── SHOW DATA / TABLE ─────────────────────────────────────────────────────
    if "show" in q and ("data" in q or "table" in q or "all" in q or "records" in q):
        sample = df.head(10)[[
            "Server_ID","Hostname",cpu_col,mem_col,"Disk_IO (%)","Server_Location","CPU_Alert_Level","SLA_Status"
        ]].reset_index(drop=True)
        sample.index += 1
        return "📋 **First 10 records (curated view):**", None, sample

    # ── FALLBACK ──────────────────────────────────────────────────────────────
    return (
        "🤔 I didn't quite catch that. Try asking:\n"
        "- *Show top 5 servers by CPU*\n"
        "- *Which servers are Critical?*\n"
        "- *Memory usage by OS type*\n"
        "- *Servers in Germany*\n"
        "- *SLA breach count*\n"
        "- *Network traffic by location*\n\n"
        "Type **help** for the full list.",
        None, None
    )

# ─── SIDEBAR ──────────────────────────────────────────────────────────────────
with st.sidebar:
    st.markdown("## 🖥️ NeoStats Intel")
    st.markdown("**Virtual Server Monitoring**")
    st.markdown("---")

    st.markdown("**Fleet Summary**")
    total = len(df)
    cpu_col = "CPU_Utilization (%)"
    mem_col = "Memory_Usage (%)"

    st.metric("Total Records", f"{total:,}")
    st.metric("Avg CPU", f"{df[cpu_col].mean():.1f}%")
    st.metric("Avg Memory", f"{df['Memory_Usage (%)'].mean():.1f}%")
    st.metric("Critical Servers", int((df["CPU_Alert_Level"] == "Critical").sum()))
    st.metric("SLA Breached", int((df["SLA_Status"] == "Breached").sum()))

    st.markdown("---")
    st.markdown("**Quick Filters**")
    region_filter = st.multiselect("Region", options=sorted(df["Region"].unique()), default=[])
    os_filter = st.multiselect("OS Family", options=sorted(df["OS_Family"].unique()), default=[])
    alert_filter = st.multiselect("CPU Alert", options=["Critical","High","Medium","Low"], default=[])

    if region_filter or os_filter or alert_filter:
        mask = pd.Series([True] * len(df))
        if region_filter:
            mask &= df["Region"].isin(region_filter)
        if os_filter:
            mask &= df["OS_Family"].isin(os_filter)
        if alert_filter:
            mask &= df["CPU_Alert_Level"].isin(alert_filter)
        df = df[mask]
        st.info(f"Filter active: {mask.sum()} records shown")

    st.markdown("---")
    st.caption("NeoStats · Data Engineering Assessment")

# ─── HEADER ───────────────────────────────────────────────────────────────────
st.markdown("""
<div class="header-bar">
    <span style="font-size:1.4rem;font-weight:700;color:#fff;">🖥️ NeoStats Server Intelligence</span>
    <span style="font-size:0.85rem;color:#7A8FAD;margin-left:16px;">Virtual Server Monitoring & Performance Optimization</span>
</div>
""", unsafe_allow_html=True)

# ─── KPI CARDS ────────────────────────────────────────────────────────────────
k1, k2, k3, k4, k5 = st.columns(5)
with k1:
    st.markdown(f'<div class="metric-card"><div class="metric-value">{len(df)}</div><div class="metric-label">Server Records</div></div>', unsafe_allow_html=True)
with k2:
    st.markdown(f'<div class="metric-card"><div class="metric-value">{df[cpu_col].mean():.1f}%</div><div class="metric-label">Avg CPU</div></div>', unsafe_allow_html=True)
with k3:
    st.markdown(f'<div class="metric-card"><div class="metric-value">{df["Memory_Usage (%)"].mean():.1f}%</div><div class="metric-label">Avg Memory</div></div>', unsafe_allow_html=True)
with k4:
    crit_n = int((df["CPU_Alert_Level"] == "Critical").sum())
    st.markdown(f'<div class="metric-card"><div class="metric-value" style="color:#EF4444">{crit_n}</div><div class="metric-label">Critical Alerts</div></div>', unsafe_allow_html=True)
with k5:
    breach_n = int((df["SLA_Status"] == "Breached").sum())
    st.markdown(f'<div class="metric-card"><div class="metric-value" style="color:#F97316">{breach_n}</div><div class="metric-label">SLA Breaches</div></div>', unsafe_allow_html=True)

st.markdown("<br>", unsafe_allow_html=True)

# ─── CHAT INTERFACE ───────────────────────────────────────────────────────────
chat_col, _ = st.columns([2, 1])

with chat_col:
    st.markdown("### 💬 Ask a Question")

    # Suggested chips
    chips = [
        "Show top 5 servers by CPU",
        "Which servers are Critical?",
        "Memory usage by OS type",
        "How many servers per region?",
        "SLA breach summary",
        "Network traffic by location",
        "Show servers in Germany",
        "Disk IO analysis",
        "Monthly CPU trend",
        "Fleet overview",
    ]
    chip_cols = st.columns(5)
    chip_clicked = None
    for i, chip in enumerate(chips):
        with chip_cols[i % 5]:
            if st.button(chip, key=f"chip_{i}", use_container_width=True):
                chip_clicked = chip

    st.markdown("---")

    # Session state for history
    if "history" not in st.session_state:
        st.session_state.history = []
        # Welcome message
        st.session_state.history.append({
            "role": "bot",
            "text": (
                "👋 Welcome to **NeoStats Server Intelligence**!\n\n"
                "I can answer questions about your server fleet — CPU usage, memory, "
                "SLA compliance, network traffic, PII-safe data, and more.\n\n"
                "Try the quick buttons above or type a question below."
            ),
            "fig": None,
            "tbl": None,
        })

    # Text input
    user_input = st.chat_input("e.g. Show top 5 servers by CPU...")

    query = chip_clicked or user_input

    if query:
        st.session_state.history.append({"role": "user", "text": query, "fig": None, "tbl": None})
        text, fig, tbl = answer(query, df)
        st.session_state.history.append({"role": "bot", "text": text, "fig": fig, "tbl": tbl})

    # Render history
    for msg in st.session_state.history:
        if msg["role"] == "user":
            st.markdown(f'<div class="user-bubble">🧑 {msg["text"]}</div>', unsafe_allow_html=True)
        else:
            st.markdown(f'<div class="bot-bubble">🤖 {msg["text"]}</div>', unsafe_allow_html=True)
            if msg.get("fig"):
                st.plotly_chart(msg["fig"], use_container_width=True)
            if msg.get("tbl") is not None and not msg["tbl"].empty:
                st.dataframe(
                    msg["tbl"].style.background_gradient(
                        cmap="Blues", subset=[c for c in msg["tbl"].columns if "%" in c or "MBs" in c or "Pct" in c]
                    ) if any("%" in c or "MBs" in c or "Pct" in c for c in msg["tbl"].columns)
                    else msg["tbl"],
                    use_container_width=True
                )
