from typing import TypedDict, List, Literal
from pydantic import BaseModel, Field

class AttackGraph(BaseModel):
    tier_1_supplier: str = Field(description="Hardware or ECU manufacturer, e.g., Bosch, Continental, Harman, or Unknown")
    ecu_or_chipset: str = Field(description="Specific electronic control unit, MCU, or chip mentioned")
    bus_protocol: str = Field(description="Communication bus or protocol, e.g., CAN, LIN, Automotive Ethernet, Bluetooth, Wi-Fi")
    trigger_condition: str = Field(description="Exact action or packet that triggers the flaw")
    attack_surface: str = Field(description="Physical, local bus, or remote wireless entry point")

class SearchBranchResult(BaseModel):
    branch_name: str = Field(description="Name of the search angle, e.g., Supplier-Angle, Protocol-Angle, Vehicle-Recall-Angle")
    query_used: str = Field(description="Exact search query executed")
    findings_summary: str = Field(description="Relevant records found, or 'EMPTY' if none")
    status: Literal["SUCCESS", "PARTIAL", "FAILED"] = Field(description="Whether this branch yielded actionable evidence")

class CrossPollinationAudit(BaseModel):
    failure_reasons: List[str] = Field(description="Specific reasons why FAILED or PARTIAL branches missed the mark")
    extra_mile_breakthroughs: List[str] = Field(description="Useful clues found by stronger branches that can upgrade weaker branches")
    missing_evidence_gaps: List[str] = Field(description="What critical link is still missing after combining all branches")
    next_step_queries: List[str] = Field(description="Upgraded search queries for the next iteration combining cross-pollinated clues")
    audit_verdict: Literal["CONTINUE_EVOLVING", "CONVERGED"] = Field(description="CONTINUE_EVOLVING if critical gaps remain and new clues can advance the search; CONVERGED if evidence is complete")

class ForensicsState(TypedDict):
    incident_id: str
    raw_text: str
    loop_count: int
    structured_attack_graph: dict
    search_history: list
    failure_reasons: list
    cross_pollination_insights: list
    missing_gaps: list
    next_step_queries: list
    audit_verdict: str
    forensic_security_brief: str
