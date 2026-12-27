from langgraph.graph import StateGraph, START, END
from src.state import ForensicsState
from src.agents import (
    telemetry_parser_node,
    parallel_researcher_node,
    cross_pollination_auditor_node,
    patch_architect_node,
)

MAX_EVOLUTION_ROUNDS = 3

def route_after_evolution_audit(state: ForensicsState) -> str:
    verdict = state.get("audit_verdict", "CONVERGED")
    loops = state.get("loop_count", 0)
    if verdict == "CONTINUE_EVOLVING" and loops < MAX_EVOLUTION_ROUNDS:
        print(f"   --> [Router] Gaps remain! Advancing to Evolution Round {loops + 1}/{MAX_EVOLUTION_ROUNDS} with cross-pollinated clues...")
        return "parallel_researcher"
    print("   --> [Router] Evolution complete. Sending full research trace to Chief Architect...")
    return "patch_architect"

def build_forensics_mesh():
    workflow = StateGraph(ForensicsState)

    workflow.add_node("telemetry_parser", telemetry_parser_node)
    workflow.add_node("parallel_researcher", parallel_researcher_node)
    workflow.add_node("cross_pollination_auditor", cross_pollination_auditor_node)
    workflow.add_node("patch_architect", patch_architect_node)

    workflow.add_edge(START, "telemetry_parser")
    workflow.add_edge("telemetry_parser", "parallel_researcher")
    workflow.add_edge("parallel_researcher", "cross_pollination_auditor")

    workflow.add_conditional_edges(
        "cross_pollination_auditor",
        route_after_evolution_audit,
        {
            "parallel_researcher": "parallel_researcher",
            "patch_architect": "patch_architect",
        },
    )

    workflow.add_edge("patch_architect", END)
    return workflow.compile()
