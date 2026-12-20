import hmac
import os
import threading
from typing import Literal

from fastapi import APIRouter, Header, HTTPException

from simulation.attacks.login_bruteforce import run_scenario

router = APIRouter()
_SCENARIO_LOCK = threading.Lock()

SimulationScenario = Literal[
    "normal",
    "rate_spike",
    "login_bruteforce",
    "enumeration",
    "bola",
]


@router.post("/{scenario}")
def run_demo_scenario(
    scenario: SimulationScenario,
    x_simulation_token: str | None = Header(default=None),
    x_confirm_simulation_alerts: bool = Header(default=False),
) -> dict[str, int | str]:
    configured_token = os.environ.get("NIGRAANI_SIMULATION_TOKEN", "")
    if not configured_token:
        raise HTTPException(
            status_code=503,
            detail="Dashboard simulations are not configured on this deployment.",
        )
    if not x_simulation_token or not hmac.compare_digest(
        x_simulation_token.encode("utf-8"), configured_token.encode("utf-8")
    ):
        raise HTTPException(status_code=401, detail="Invalid simulation token.")
    if scenario == "rate_spike" and not x_confirm_simulation_alerts:
        raise HTTPException(
            status_code=400,
            detail="Confirm that this scenario may trigger configured voice alerts.",
        )
    if not _SCENARIO_LOCK.acquire(blocking=False):
        raise HTTPException(
            status_code=409,
            detail="A simulation is already running. Try again when it finishes.",
        )

    base_url = f"http://127.0.0.1:{os.environ.get('PORT', '8000')}"
    try:
        result = run_scenario(scenario, base_url, fail_on_errors=False)
    finally:
        _SCENARIO_LOCK.release()

    if result["unexpected_responses_or_errors"]:
        raise HTTPException(
            status_code=502,
            detail="The simulation completed with unexpected responses.",
        )
    return result
