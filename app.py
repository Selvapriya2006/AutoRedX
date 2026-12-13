import json

import streamlit as st

from agents.orchestrator import Orchestrator
from config import DATABASE_PATH, REPORTS_DIR
from database.db import ScanDatabase


st.set_page_config(page_title="AutoRedX", page_icon="shield", layout="wide")

st.title("AutoRedX")
st.caption("Agentic Security Assessment Platform")

DATABASE_PATH.parent.mkdir(parents=True, exist_ok=True)
REPORTS_DIR.mkdir(parents=True, exist_ok=True)
database = ScanDatabase(DATABASE_PATH)

with st.sidebar:
    st.header("Assessment")
    target = st.text_input("Target host or IP", value="127.0.0.1")
    st.warning("Run assessments only against systems you own or are authorized to test.")
    start_assessment = st.button("Start assessment", type="primary", use_container_width=True)

if start_assessment:
    target = target.strip()
    if not target:
        st.error("Enter a target host or IP address.")
    else:
        with st.spinner("Running reconnaissance and risk analysis..."):
            scan_results, findings, score, report = Orchestrator().run(target)

            database.save_scan(
                target,
                score,
                findings,
                scan_results,
                report,
            )

            report_path = REPORTS_DIR / f"autoredx_{target.replace('.', '_')}.txt"
            report_path.write_text(report, encoding="utf-8")

        st.success("Assessment completed")

        metric_columns = st.columns(3)
        metric_columns[0].metric("Risk score", f"{score}/100")
        metric_columns[1].metric("Open services", sum(
            1 for item in scan_results if item.get("state") == "open"
        ))
        metric_columns[2].metric("Findings", len(findings))

        tab_results, tab_findings, tab_report = st.tabs(
            ["Scan results", "Findings", "Report"]
        )

        with tab_results:
            st.dataframe(scan_results, use_container_width=True)

        with tab_findings:
            if findings:
                for finding in findings:
                    st.error(finding)
            else:
                st.info("No high-risk findings were identified.")

        with tab_report:
            st.code(report, language="text")
            st.download_button(
                "Download report",
                data=report,
                file_name=report_path.name,
                mime="text/plain",
            )

st.divider()
st.subheader("Recent assessments")
recent_scans = database.recent_scans()
if recent_scans:
    st.dataframe(recent_scans, use_container_width=True)
else:
    st.info("No assessments have been saved yet.")
