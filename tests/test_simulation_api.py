import threading
from collections import Counter

from fastapi.testclient import TestClient

import backend.main as main
import backend.simulation_api as simulation_api
import simulation.normal_traffic as normal_traffic


def test_scenario_route_requires_configured_token(monkeypatch):
    monkeypatch.delenv("NIGRAANI_SIMULATION_TOKEN", raising=False)

    with TestClient(main.app) as client:
        response = client.post("/api/simulation/bola")

    assert response.status_code == 503


def test_scenario_route_calls_only_local_api_with_valid_token(monkeypatch):
    monkeypatch.setenv("NIGRAANI_SIMULATION_TOKEN", "test-token")
    monkeypatch.setenv("PORT", "12345")
    calls = []

    def run_scenario(scenario, base_url, *, fail_on_errors):
        calls.append((scenario, base_url))
        assert fail_on_errors is False
        return {
            "scenario": scenario,
            "target": base_url,
            "simulated_ip": "203.0.113.11",
            "request_count": 3,
            "unexpected_responses_or_errors": 0,
        }

    monkeypatch.setattr(simulation_api, "run_scenario", run_scenario)

    with TestClient(main.app) as client:
        denied = client.post(
            "/api/simulation/bola",
            headers={"X-Simulation-Token": "wrong-token"},
        )
        response = client.post(
            "/api/simulation/bola",
            headers={"X-Simulation-Token": "test-token"},
        )

    assert denied.status_code == 401
    assert response.status_code == 200
    assert response.json()["request_count"] == 3
    assert calls == [("bola", "http://127.0.0.1:12345")]


def test_rate_spike_requires_voice_alert_confirmation(monkeypatch):
    monkeypatch.setenv("NIGRAANI_SIMULATION_TOKEN", "test-token")
    calls = []

    def run_scenario(scenario, base_url, *, fail_on_errors):
        calls.append((scenario, fail_on_errors))
        return {
            "scenario": scenario,
            "target": base_url,
            "simulated_ip": "203.0.113.13",
            "request_count": 30,
            "unexpected_responses_or_errors": 0,
        }

    monkeypatch.setattr(
        simulation_api,
        "run_scenario",
        run_scenario,
    )

    with TestClient(main.app) as client:
        response = client.post(
            "/api/simulation/rate_spike",
            headers={"X-Simulation-Token": "test-token"},
        )
        confirmed = client.post(
            "/api/simulation/rate_spike",
            headers={
                "X-Simulation-Token": "test-token",
                "X-Confirm-Simulation-Alerts": "true",
            },
        )

    assert response.status_code == 400
    assert "voice alerts" in response.json()["detail"]
    assert confirmed.status_code == 200
    assert calls == [("rate_spike", False)]


def test_auto_normal_simulation_starts_with_bounded_configuration(monkeypatch):
    monkeypatch.setenv("NIGRAANI_AUTO_SIMULATION", "true")
    monkeypatch.setenv("NIGRAANI_AUTO_SIMULATION_DURATION", "7")
    monkeypatch.setenv("PORT", "12345")
    completed = threading.Event()
    calls = []

    def run(base_url, duration, clients, seed, _stop_event):
        calls.append((base_url, duration, clients, seed))
        completed.set()
        return Counter({200: 1})

    monkeypatch.setattr(normal_traffic, "run", run)
    monkeypatch.setattr(main, "_probe_local_api", lambda _base_url: None)

    with TestClient(main.app):
        assert completed.wait(timeout=5)

    assert calls == [("http://127.0.0.1:12345", 7.0, 6, 42)]
