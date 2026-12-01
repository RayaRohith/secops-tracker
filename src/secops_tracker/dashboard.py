from datetime import date
from pathlib import Path

import duckdb
import pandas as pd
import streamlit as st

from secops_tracker.metrics import collect

st.set_page_config(page_title="SecOps Tracker", layout="wide")
st.title("NorthBridge Pay: Security Remediation Dashboard")


@st.cache_data(ttl=600)
def load(as_of: date) -> dict:
    return collect(as_of)


as_of = st.sidebar.date_input("Report as of", date.today())
st.sidebar.caption("Change the date to simulate SLA status on a future day.")
m = load(as_of)
k = m["kris"]

row1 = st.columns(4)
row1[0].metric("Open P1 (7-day SLA)", k["open_p1"])
row1[1].metric("Open P2 (14-day SLA)", k["open_p2"])
row1[2].metric("Past deadline", k["breached"])
row1[3].metric("SLA compliance", f"{k['sla_compliance_pct']}%")
row2 = st.columns(4)
row2[0].metric("Mean time to remediate", "n/a" if k["mttr_days"] is None else f"{k['mttr_days']} days")
row2[1].metric("Open actively exploited (KEV)", k["kev_exposure"])
row2[2].metric("Risks above appetite", k["risks_above_appetite"])
row2[3].metric("Approved suppressions", k["suppressed_findings"])

st.subheader("Risk register")
risks = pd.DataFrame(m["risks"])[["id", "title", "owner", "inherent", "current", "target",
                                  "open_actions", "breached", "above_appetite"]]
st.dataframe(risks, hide_index=True)

st.subheader("Overdue fixes")
if m["overdue_items"]:
    st.dataframe(pd.DataFrame(m["overdue_items"]), hide_index=True)
else:
    st.success("No fixes are past their deadline.")

st.subheader("KRI trend")
history_db = Path("secops.duckdb")
if not history_db.exists():
    st.info("No history yet. Run the weekly report to start building trends.")
else:
    try:
        con = duckdb.connect(str(history_db), read_only=True)
        history = con.execute("SELECT snapshot_date, kri, value FROM kri_snapshots").df()
        con.close()
        trend = history.pivot(index="snapshot_date", columns="kri", values="value")
        st.line_chart(trend[[c for c in ["sla_compliance_pct"] if c in trend]])
        st.line_chart(trend[[c for c in ["open_p1", "open_p2", "breached"] if c in trend]])
    except duckdb.Error:
        st.info("No KRI history table yet. Run the weekly report to create it.")