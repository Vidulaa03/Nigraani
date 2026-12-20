import hmac
import math
import os
import threading
import time
from typing import Literal

from fastapi import APIRouter, Header, HTTPException

from simulation.attacks.login_bruteforce import run_scenario

router = APIRouter()
_SCENARIO_LOCK = threading.Lock()
_PUBLIC_DEMO_STATE_LOCK = threading.Lock()
_PUBLIC_DEMO_COOLDOWN_SECONDS = 60
_PUBLIC_DEMO_LAST_RUN: float | None = None

SimulationScenario = Literal[
    "normal",
    "rate_spike",
    "login_bruteforce",
    "enumeration",
    "bola",
]

PublicSimulationScenario = Literal[
    "normal",
    "login_bruteforce",
    "enumeration",
    "bola",
]


def _run_scenario(
    scenario: SimulationScenario,
    *,
    sim_label: str | None = None,
) -> dict[str, int | str]:
    base_url = f"http://127.0.0.1:{os.environ.get('PORT', '8000')}"
    try:
        if sim_label is None:
            result = run_scenario(scenario, base_url, fail_on_errors=False)
        else:
            result = run_scenario(
                scenario,
                base_url,
                fail_on_errors=False,
                sim_label=sim_label,
            )
    finally:
        _SCENARIO_LOCK.release()

    if result["unexpected_responses_or_errors"]:
        raise HTTPException(
            status_code=502,
            detail="The simulation completed with unexpected responses.",
        )
    return result


@router.post("/public/{scenario}")
def run_public_demo_scenario(
    scenario: PublicSimulationScenario,
) -> dict[str, int | str]:
    global _PUBLIC_DEMO_LAST_RUN

    with _PUBLIC_DEMO_STATE_LOCK:
        now = time.monotonic()
        cooldown_remaining = (
            _PUBLIC_DEMO_LAST_RUN + _PUBLIC_DEMO_COOLDOWN_SECONDS - now
            if _PUBLIC_DEMO_LAST_RUN is not None
            else 0
        )
        if cooldown_remaining > 0:
            retry_after = math.ceil(cooldown_remaining)
            raise HTTPException(
                status_code=429,
                detail="A public demo was run recently. Please wait before trying again.",
                headers={"Retry-After": str(retry_after)},
            )
        if not _SCENARIO_LOCK.acquire(blocking=False):
            raise HTTPException(
                status_code=409,
                detail="A simulation is already running. Try again when it finishes.",
            )
        _PUBLIC_DEMO_LAST_RUN = now

    return _run_scenario(
        scenario,
        sim_label=f"public_demo_{scenario}",
    )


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
    return _run_scenario(scenario)
