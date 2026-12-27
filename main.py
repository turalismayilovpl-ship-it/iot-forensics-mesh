import httpx
from src.graph import build_forensics_mesh

NVD_HOST = "services.nvd.nist.gov"
NVD_PATH = "/rest/json/cves/2.0"
NVD_BASE_URL = f"https://{NVD_HOST}{NVD_PATH}"

def fetch_specific_cve(cve_id: str) -> dict:
    headers = {"User-Agent": "PrismPillar-IoT-Forensics-Mesh/1.0"}
    with httpx.Client(timeout=30.0, follow_redirects=True, headers=headers) as client:
        response = client.get(NVD_BASE_URL, params={"cveId": cve_id})
        response.raise_for_status()
        data = response.json()

    vulns = data.get("vulnerabilities", [])
    if not vulns:
        raise ValueError(f"CVE {cve_id} not found.")

    cve = vulns[0].get("cve", {})
    descriptions = cve.get("descriptions", [])
    en_desc = next(
        (d["value"] for d in descriptions if d.get("lang") == "en"),
        "No English description available."
    )

    return {
        "incident_id": cve_id,
        "raw_text": f"SOURCE: NVD CVE Disclosure\nID: {cve_id}\nPUBLISHED: {cve.get('published', 'Unknown')}\nDESCRIPTION: {en_desc}",
        "loop_count": 0,
        "search_history": [],
        "failure_reasons": [],
        "cross_pollination_insights": [],
        "missing_gaps": [],
        "next_step_queries": [],
    }

if __name__ == "__main__":
    target_cve = "CVE-2022-26269"
    print(f"=== LAUNCHING EVOLUTIONARY CROSS-POLLINATION MESH FOR {target_cve} ===")
    
    initial_state = fetch_specific_cve(target_cve)
    mesh = build_forensics_mesh()
    final_state = mesh.invoke(initial_state)

    report = final_state.get("forensic_security_brief", "No report generated.")
    with open("output_report.md", "w", encoding="utf-8") as f:
        f.write(report)

    print("\n=== EVOLUTIONARY BRIEF SAVED TO output_report.md ===\n")
    print(report)
