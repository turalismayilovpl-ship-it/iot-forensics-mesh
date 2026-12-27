import re
import httpx
import streamlit as st
from langchain_google_genai import ChatGoogleGenerativeAI
from main import fetch_specific_cve, NVD_BASE_URL
from src.graph import build_forensics_mesh

st.set_page_config(page_title="PrismPillar IoT Forensics Chat", page_icon="logo.png", layout="wide")

col1, col2 = st.columns([1, 10]); col1.image("logo.png", width=72); col2.title("Evolutionary Automotive & IoT Forensics Assistant")
st.caption("Conversational Multi-Agent LangGraph Mesh | Powered by Gemini & NIST NVD 2.0")

if "messages" not in st.session_state:
    st.session_state.messages = [
        {
            "role": "assistant",
            "content": "Welcome! Ask me to investigate any **CVE ID** (e.g., Investigate CVE-2023-29389), search a **hardware/bus topic** (e.g., Check Bosch CAN bus vulnerabilities), or ask follow-up questions about our findings."
        }
    ]
if "last_report" not in st.session_state:
    st.session_state.last_report = ""

def fetch_by_keyword(keyword: str) -> dict:
    headers = {"User-Agent": "PrismPillar-IoT-Forensics-Mesh/1.0"}
    with httpx.Client(timeout=30.0, follow_redirects=True, headers=headers) as client:
        resp = client.get(NVD_BASE_URL, params={"keywordSearch": keyword, "resultsPerPage": 1})
        resp.raise_for_status()
        vulns = resp.json().get("vulnerabilities", [])
    if not vulns:
        return {
            "incident_id": f"QUERY-{keyword[:20]}",
            "raw_text": f"USER RESEARCH REQUEST: {keyword}",
            "loop_count": 0, "search_history": [], "failure_reasons": [],
            "cross_pollination_insights": [], "missing_gaps": [], "next_step_queries": []
        }
    cve = vulns[0].get("cve", {})
    cid = cve.get("id", "UNKNOWN-CVE")
    desc = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
    return {
        "incident_id": cid,
        "raw_text": f"SOURCE: NVD CVE Disclosure\nID: {cid}\nPUBLISHED: {cve.get('published', 'Unknown')}\nDESCRIPTION: {desc}",
        "loop_count": 0, "search_history": [], "failure_reasons": [],
        "cross_pollination_insights": [], "missing_gaps": [], "next_step_queries": []
    }

# Render full conversation history
for msg in st.session_state.messages:
    with st.chat_message(msg["role"]):
        st.markdown(msg["content"])

# Chat input box at the bottom of the screen
if prompt := st.chat_input("Type a CVE ID, hardware topic, or follow-up question..."):
    st.session_state.messages.append({"role": "user", "content": prompt})
    with st.chat_message("user"):
        st.markdown(prompt)

    with st.chat_message("assistant"):
        cve_match = re.search(r"CVE-\d{4}-\d{4,7}", prompt, re.IGNORECASE)
        is_new_investigation = bool(cve_match) or any(
            w in prompt.lower() for w in ["investigate", "scan", "search", "analyze", "check", "cve", "ecu", "can", "iot", "bus"]
        )

        if is_new_investigation or not st.session_state.last_report:
            with st.status("Running 4-Agent Evolutionary Investigation...", expanded=True) as status:
                try:
                    if cve_match:
                        target_cve = cve_match.group(0).upper()
                        st.write(f"?? **Intake Desk:** Fetching {target_cve} from NIST NVD...")
                        state = fetch_specific_cve(target_cve)
                    else:
                        st.write(f"?? **Intake Desk:** Searching NIST NVD for {prompt}...")
                        state = fetch_by_keyword(prompt)

                    mesh = build_forensics_mesh()
                    final_state = {}

                    for step in mesh.stream(state):
                        for node_name, output in step.items():
                            final_state.update(output)
                            if node_name == "telemetry_parser":
                                st.write("?? **Agent 1 (Decoder):** Extracted Attack Graph")
                                st.json(output["structured_attack_graph"])
                            elif node_name == "parallel_researcher":
                                st.write("??? **Agent 2 (3-Branch Scout):** Completed Parallel Live Searches")
                            elif node_name == "cross_pollination_auditor":
                                st.write(f"?? **Agent 3 (Evolutionary Critic — Round {output['loop_count']}):** {output['audit_verdict']}")
                                if output.get("cross_pollination_insights"):
                                    st.success("**Breakthroughs Shared:** " + " | ".join(output["cross_pollination_insights"]))
                            elif node_name == "patch_architect":
                                st.write("?? **Agent 4 (Chief Architect):** Brief Ready")

                    status.update(label="Investigation Complete!", state="complete", expanded=False)
                    brief = final_state.get("forensic_security_brief", "No report generated.")
                    st.session_state.last_report = brief
                    st.markdown(brief)
                    st.session_state.messages.append({"role": "assistant", "content": brief})
                except Exception as e:
                    status.update(label="Error", state="error")
                    err_msg = f"I hit an issue running that search: {e}"
                    st.error(err_msg)
                    st.session_state.messages.append({"role": "assistant", "content": err_msg})
        else:
            # Conversational follow-up on the existing report
            llm = ChatGoogleGenerativeAI(model="gemini-3.5-flash-lite", temperature=0.2)
            followup_prompt = (
                "You are an Automotive & Industrial IoT Security Architect answering a follow-up question "
                "about the investigation report below.\n\n"
                f"REPORT CONTEXT:\n{st.session_state.last_report}\n\n"
                f"USER QUESTION: {prompt}"
            )
            resp = llm.invoke(followup_prompt)
            reply = resp.content if isinstance(resp.content, str) else "".join(
                p.get("text", "") if isinstance(p, dict) else str(p) for p in resp.content
            )
            st.markdown(reply)
            st.session_state.messages.append({"role": "assistant", "content": reply})
