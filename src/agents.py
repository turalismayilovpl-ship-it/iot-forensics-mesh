import json
import httpx
from dotenv import load_dotenv
from langchain_google_genai import ChatGoogleGenerativeAI
from src.state import ForensicsState, AttackGraph, CrossPollinationAudit

load_dotenv()

llm = ChatGoogleGenerativeAI(model="gemini-3.5-flash-lite", temperature=0)

NVD_HOST = "services.nvd.nist.gov"
NVD_PATH = "/rest/json/cves/2.0"
NVD_URL = f"https://{NVD_HOST}{NVD_PATH}"

NHTSA_HOST = "api.nhtsa.gov"
NHTSA_PATH = "/recalls/recallsByVehicle"
NHTSA_URL = f"https://{NHTSA_HOST}{NHTSA_PATH}"

def _live_nvd_search(query: str, limit: int = 3) -> str:
    """Helper that searches the live US Government NVD CVE database."""
    headers = {"User-Agent": "PrismPillar-IoT-Forensics-Mesh/1.0"}
    try:
        with httpx.Client(timeout=20.0, follow_redirects=True, headers=headers) as client:
            resp = client.get(NVD_URL, params={"keywordSearch": query, "resultsPerPage": limit})
            if resp.status_code != 200:
                return f"HTTP_ERROR_{resp.status_code}"
            vulns = resp.json().get("vulnerabilities", [])
            if not vulns:
                return "EMPTY"
            summaries = []
            for v in vulns:
                cve = v.get("cve", {})
                cid = cve.get("id", "UNKNOWN")
                desc = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
                summaries.append(f"{cid}: {desc[:220]}...")
            return " | ".join(summaries)
    except Exception as e:
        return f"SEARCH_EXCEPTION: {str(e)}"

def telemetry_parser_node(state: ForensicsState) -> dict:
    print(f"\n[Agent 1: Decoder] Extracting hardware & bus structure for {state['incident_id']}...")
    structured_llm = llm.with_structured_output(AttackGraph)
    prompt = (
        "Extract the Tier-1 supplier, ECU/chipset, communication bus protocol, trigger condition, "
        "and attack surface from this vulnerability report:\n\n"
        f"{state['raw_text']}"
    )
    result = structured_llm.invoke(prompt)
    return {"structured_attack_graph": result.model_dump()}

def parallel_researcher_node(state: ForensicsState) -> dict:
    loop_num = state.get("loop_count", 0) + 1
    graph = state["structured_attack_graph"]
    print(f"\n[Agent 2: 3-Branch Scout — Round {loop_num}] Running parallel live searches...")

    # On Round 1, build 3 distinct search angles from the hardware graph.
    # On Round 2+, use the upgraded queries created by the Cross-Pollination Auditor!
    if loop_num == 1 or not state.get("next_step_queries"):
        queries = [
            ("Branch-A (Chip/ECU Angle)", f"{graph['ecu_or_chipset']}"),
            ("Branch-B (Protocol/Bus Angle)", f"{graph['bus_protocol']} automotive vulnerability"),
            ("Branch-C (Supplier/Stack Angle)", f"{graph['tier_1_supplier']} {graph['bus_protocol']}")
        ]
    else:
        upgraded = state["next_step_queries"][:3]
        queries = [(f"Upgraded-Branch-{i+1}", q) for i, q in enumerate(upgraded)]

    round_results = []
    for branch_name, q in queries:
        clean_q = q.replace("Unknown", "").strip() or "automotive ECU CAN"
        print(f"   -> Searching {branch_name}: '{clean_q}'")
        raw_hits = _live_nvd_search(clean_q, limit=2)
        status = "FAILED" if raw_hits in ("EMPTY",) or raw_hits.startswith(("HTTP_ERROR", "SEARCH_EXCEPTION")) else "SUCCESS"
        round_results.append({
            "round": loop_num,
            "branch_name": branch_name,
            "query_used": clean_q,
            "status": status,
            "findings_summary": raw_hits
        })
        print(f"      Status: {status}")

    history = state.get("search_history", []) + round_results
    return {"search_history": history}

def cross_pollination_auditor_node(state: ForensicsState) -> dict:
    loop_num = state.get("loop_count", 0) + 1
    print(f"\n[Agent 3: Evolutionary Critic — Round {loop_num}] Analyzing failures & sharing breakthroughs...")
    structured_llm = llm.with_structured_output(CrossPollinationAudit)

    prompt = (
        "You are an Evolutionary Research Auditor. Inspect all search branches executed so far.\n"
        "1. FAILURE REASONS: Explain specifically why any FAILED or weak search branch missed (e.g., query too broad, used 'Unknown', or wrong keyword).\n"
        "2. EXTRA MILE BREAKTHROUGHS: Identify any concrete technical clue, CVE pattern, or component name found by a stronger branch that can help the weaker branches.\n"
        "3. MISSING EVIDENCE GAPS: State what cross-platform fleet or firmware link is still unproven.\n"
        "4. NEXT STEP QUERIES: Write 3 sharper, short keyword search queries (2-4 words each) for NVD CVE search that combine the breakthroughs to close the gaps.\n"
        "5. VERDICT: Set 'CONTINUE_EVOLVING' if important gaps remain and better queries can advance the investigation; set 'CONVERGED' if we have enough solid cross-platform evidence.\n\n"
        f"ORIGINAL ATTACK GRAPH:\n{json.dumps(state['structured_attack_graph'], indent=2)}\n\n"
        f"SEARCH HISTORY ACROSS ROUNDS:\n{json.dumps(state['search_history'], indent=2)}"
    )
    audit = structured_llm.invoke(prompt)
    print(f"   -> Failure Reasons Found : {len(audit.failure_reasons)}")
    print(f"   -> Breakthroughs Shared  : {len(audit.extra_mile_breakthroughs)}")
    print(f"   -> Gaps Still Missing    : {len(audit.missing_evidence_gaps)}")
    print(f"   -> Evolutionary Verdict  : {audit.audit_verdict}")

    return {
        "failure_reasons": audit.failure_reasons,
        "cross_pollination_insights": audit.extra_mile_breakthroughs,
        "missing_gaps": audit.missing_evidence_gaps,
        "next_step_queries": audit.next_step_queries,
        "audit_verdict": audit.audit_verdict,
        "loop_count": loop_num
    }

def patch_architect_node(state: ForensicsState) -> dict:
    print("\n[Agent 4: Chief Architect] Compiling Final Evolutionary Security Brief...")
    prompt = (
        "You are a Principal Automotive & Industrial IoT Security Architect. "
        "Write a clear, authoritative Markdown Security Advisory based on the multi-round investigation below.\n"
        "Include these exact sections:\n"
        "1. Executive Summary\n"
        "2. Extracted Attack Vector Graph\n"
        "3. Evolutionary Research Log (Show what failed in early branches, what 'extra-mile' breakthroughs were cross-pollinated across rounds, and what newly uncovered findings emerged)\n"
        "4. Cross-Platform Exposure & Firmware/Bus Guardrails\n\n"
        f"INCIDENT ID: {state['incident_id']}\n"
        f"ATTACK GRAPH: {json.dumps(state['structured_attack_graph'], indent=2)}\n"
        f"SEARCH HISTORY: {json.dumps(state['search_history'], indent=2)}\n"
        f"FAILURE DIAGNOSTICS: {json.dumps(state.get('failure_reasons', []), indent=2)}\n"
        f"CROSS-POLLINATED BREAKTHROUGHS: {json.dumps(state.get('cross_pollination_insights', []), indent=2)}\n"
        f"REMAINING GAPS: {json.dumps(state.get('missing_gaps', []), indent=2)}"
    )
    response = llm.invoke(prompt)
    text = response.content if isinstance(response.content, str) else "".join(
        p.get("text", "") if isinstance(p, dict) else str(p) for p in response.content
    )
    return {"forensic_security_brief": text}
