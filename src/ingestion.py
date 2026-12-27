import httpx
from typing import Dict, Any, List

NVD_HOST = "services.nvd.nist.gov"
NVD_PATH = "/rest/json/cves/2.0"
NVD_BASE_URL = f"https://{NVD_HOST}{NVD_PATH}"

def fetch_nvd_automotive_cves(keyword: str = "CAN bus", limit: int = 3) -> List[Dict[str, Any]]:
    params = {
        "keywordSearch": keyword,
        "resultsPerPage": limit,
    }
    headers = {
        "User-Agent": "PrismPillar-IoT-Forensics-Mesh/1.0"
    }
    with httpx.Client(timeout=30.0, follow_redirects=True, headers=headers) as client:
        response = client.get(NVD_BASE_URL, params=params)
        response.raise_for_status()
        data = response.json()

    normalized_records = []
    for item in data.get("vulnerabilities", []):
        cve = item.get("cve", {})
        cve_id = cve.get("id", "UNKNOWN-CVE")
        descriptions = cve.get("descriptions", [])
        en_desc = next(
            (d["value"] for d in descriptions if d.get("lang") == "en"),
            "No English description available."
        )

        raw_text = (
            f"SOURCE: NVD CVE Disclosure\n"
            f"ID: {cve_id}\n"
            f"PUBLISHED: {cve.get('published', 'Unknown')}\n"
            f"DESCRIPTION: {en_desc}"
        )

        normalized_records.append({
            "incident_id": cve_id,
            "raw_text": raw_text,
            "loop_count": 0
        })

    return normalized_records

if __name__ == "__main__":
    print("Querying live NVD CVE 2.0 API for automotive/CAN-bus vulnerabilities...")
    records = fetch_nvd_automotive_cves(keyword="CAN bus", limit=2)
    for rec in records:
        print("\n--- NORMALIZED PAYLOAD ---")
        print(f"Incident ID : {rec['incident_id']}")
        print(f"Loop Count  : {rec['loop_count']}")
        print(f"Raw Text    :\n{rec['raw_text'][:350]}...")
