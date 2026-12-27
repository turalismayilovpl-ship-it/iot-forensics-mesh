import os
import re
import json
import httpx
import streamlit as st
from typing import Literal
from pydantic import BaseModel, Field
from langchain_google_genai import ChatGoogleGenerativeAI
from main import fetch_specific_cve, NVD_BASE_URL
from src.graph import build_forensics_mesh

HISTORY_FILE = "chat_history.json"
DEFAULT_GREETING = [
    {
        "role": "assistant",
        "content": "Hi Tural! We can have a **casual deep-dive chat** about automotive/IoT security, industry targets (UN R155, ISO 21434), or architecture—or say **'Investigate CVE-2023-29389'** whenever you want me to launch the full 4-Agent Evolutionary Mesh."
    }
]

def load_history() -> dict:
    if os.path.exists(HISTORY_FILE):
        try:
            with open(HISTORY_FILE, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            pass
    return {"messages": DEFAULT_GREETING, "last_report": ""}

def save_history(messages: list, last_report: str):
    with open(HISTORY_FILE, "w", encoding="utf-8") as f:
        json.dump({"messages": messages, "last_report": last_report}, f, indent=2, ensure_ascii=False)

st.set_page_config(page_title="PrismPillar IoT Forensics Chat", page_icon="logo.png", layout="wide")

col1, col2 = st.columns([1, 10])
with col1:
    st.image("logo.png", width=72)
with col2:
    st.title("Evolutionary Automotive & IoT Forensics Assistant")
    st.caption("Conversational AI + Multi-Agent LangGraph Research Mesh | Persistent Local Memory")

if "messages" not in st.session_state or "last_report" not in st.session_state:
    saved = load_history()
    st.session_state.messages = saved.get("messages", DEFAULT_GREETING)
    st.session_state.last_report = saved.get("last_report", "")

with st.sidebar:
    st.header("Mode Controls")
    force_scan = st.toggle("Force 4-Agent Deep Scan", value=False, help="Turn ON to always trigger the 4-agent NVD investigation mesh.")
    st.caption(f"Saved messages: {len(st.session_state.messages)} (stored locally in chat_history.json)")
    if st.button("Clear & Reset History"):
        st.session_state.messages = DEFAULT_GREETING
        st.session_state.last_report = ""
        save_history(DEFAULT_GREETING, "")
        st.rerun()

class UserIntent(BaseModel):
    mode: Literal["CHAT", "DEEP_SCAN"] = Field(
        description="Choose DEEP_SCAN ONLY if the user explicitly asks to investigate/scan a specific CVE ID or run a vulnerability lookup in NVD. Choose CHAT for all general discussion, industry questions, brainstorming, and follow-up analysis."
    )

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

for msg in st.session_state.messages:
    with st.chat_message(msg["role"]):
        st.markdown(msg["content"])

if prompt := st.chat_input("Chat naturally, ask deep-dive questions, or request a CVE scan..."):
    st.session_state.messages.append({"role": "user", "content": prompt})
    save_history(st.session_state.messages, st.session_state.last_report)
    with st.chat_message("user"):
        st.markdown(prompt)

    with st.chat_message("assistant"):
        llm = ChatGoogleGenerativeAI(model="gemini-3.5-flash-lite", temperature=0.3)
        cve_match = re.search(r"CVE-\d{4}-\d{4,7}", prompt, re.IGNORECASE)

        if force_scan or cve_match:
            chosen_mode = "DEEP_SCAN"
        else:
            router = llm.with_structured_output(UserIntent)
            decision = router.invoke(
                f"Classify whether this user message requires a live NVD database vulnerability scan (DEEP_SCAN) "
                f"or natural conversational discussion/analysis (CHAT):\n\n'{prompt}'"
            )
            chosen_mode = decision.mode

        if chosen_mode == "DEEP_SCAN":
            with st.status("Running 4-Agent Evolutionary Investigation...", expanded=True) as status:
                try:
                    if cve_match:
                        target_cve = cve_match.group(0).upper()
                        st.write(f"**Intake Desk:** Fetching {target_cve} from NIST NVD...")
                        state = fetch_specific_cve(target_cve)
                    else:
                        st.write(f"**Intake Desk:** Searching NIST NVD for {prompt}...")
                        state = fetch_by_keyword(prompt)

                    mesh = build_forensics_mesh()
                    final_state = {}

                    for step in mesh.stream(state):
                        for node_name, output in step.items():
                            final_state.update(output)
                            if node_name == "telemetry_parser":
                                st.write("**Agent 1 (Decoder):** Extracted Attack Graph")
                                st.json(output["structured_attack_graph"])
                            elif node_name == "parallel_researcher":
                                st.write("**Agent 2 (3-Branch Scout):** Completed Parallel Live Searches")
                            elif node_name == "cross_pollination_auditor":
                                st.write(f"**Agent 3 (Evolutionary Critic - Round {output['loop_count']}):** {output['audit_verdict']}")
                                if output.get("cross_pollination_insights"):
                                    st.success("**Breakthroughs Shared:** " + " | ".join(output["cross_pollination_insights"]))
                            elif node_name == "patch_architect":
                                st.write("**Agent 4 (Chief Architect):** Brief Ready")

                    status.update(label="Investigation Complete!", state="complete", expanded=False)
                    brief = final_state.get("forensic_security_brief", "No report generated.")
                    st.session_state.last_report = brief
                    st.markdown(brief)
                    st.session_state.messages.append({"role": "assistant", "content": brief})
                    save_history(st.session_state.messages, st.session_state.last_report)
                except Exception as e:
                    status.update(label="Error", state="error")
                    err_msg = f"I hit an issue running that search: {e}"
                    st.error(err_msg)
                    st.session_state.messages.append({"role": "assistant", "content": err_msg})
                    save_history(st.session_state.messages, st.session_state.last_report)
        else:
            recent_history = "\n".join(
                f"{m['role'].upper()}: {m['content']}" for m in st.session_state.messages[-8:]
            )
            report_context = f"\nLATEST INVESTIGATION REPORT ON FILE:\n{st.session_state.last_report}\n" if st.session_state.last_report else ""
            chat_prompt = (
                "You are a knowledgeable, conversational AI Systems & Security Architect specializing in "
                "automotive, industrial IoT, enterprise supply-chain risk, and regulatory standards (UN R155, ISO/SAE 21434). "
                "Have a natural, insightful conversation to explore topics deeply without generating a rigid formal report unless asked.\n"
                f"{report_context}\n"
                f"CONVERSATION HISTORY:\n{recent_history}\n\n"
                "Respond naturally and helpfully to the user's latest message:"
            )
            resp = llm.invoke(chat_prompt)
            reply = resp.content if isinstance(resp.content, str) else "".join(
                p.get("text", "") if isinstance(p, dict) else str(p) for p in resp.content
            )
            st.markdown(reply)
            st.session_state.messages.append({"role": "assistant", "content": reply})
            save_history(st.session_state.messages, st.session_state.last_report)
