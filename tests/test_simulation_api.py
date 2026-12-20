import threading
from collections import Counter
from datetime import datetime, timezone

from fastapi.testclient import TestClient

import backend.analyzer as analyzer
from backend.event_preprocessing import normalize_sim_label
import backend.main as main
import backend.simulation_api as simulation_api
import simulation.attacks.login_bruteforce as login_bruteforce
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


def test_public_demo_is_bounded_local_and_rate_limited_without_token(monkeypatch):
    monkeypatch.setenv("PORT", "12345")
    monkeypatch.setattr(simulation_api, "_PUBLIC_DEMO_LAST_RUN", None)
    monkeypatch.setattr(simulation_api.time, "monotonic", lambda: 1000.0)
    calls = []

    def run_scenario(scenario, base_url, *, fail_on_errors, sim_label=None):
        calls.append((scenario, base_url, fail_on_errors, sim_label))
        return {
            "scenario": scenario,
            "target": base_url,
            "simulated_ip": "203.0.113.11",
            "request_count": 3,
            "unexpected_responses_or_errors": 0,
        }

    monkeypatch.setattr(simulation_api, "run_scenario", run_scenario)

    with TestClient(main.app) as client:
        response = client.post("/api/simulation/public/bola")
        limited = client.post("/api/simulation/public/normal")
        rate_spike = client.post("/api/simulation/public/rate_spike")

    assert response.status_code == 200
    assert response.json()["request_count"] == 3
    assert limited.status_code == 429
    assert limited.headers["retry-after"] == "60"
    assert rate_spike.status_code == 422
    assert calls == [
        ("bola", "http://127.0.0.1:12345", False, "public_demo_bola")
    ]


def test_public_scenario_label_is_sent_with_simulated_requests(monkeypatch):
    labels = []

    class Response:
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

    def fake_urlopen(request, timeout):
        assert timeout == login_bruteforce.REQUEST_TIMEOUT_SECONDS
        labels.append(request.get_header("X-sim-label"))
        return Response()

    monkeypatch.setattr(login_bruteforce, "urlopen", fake_urlopen)

    result = login_bruteforce.run_scenario(
        "bola",
        "http://127.0.0.1:12345",
        fail_on_errors=False,
        sim_label="public_demo_bola",
    )

    assert result["request_count"] == 3
    assert labels == ["public_demo_bola"] * 3
    assert normalize_sim_label(labels[0]) == "public_demo_bola"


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


def test_public_demo_notifications_do_not_place_voice_calls(monkeypatch):
    notifications = []
    voice_calls = []
    monkeypatch.setattr(
        analyzer,
        "evaluate_and_notify_incident",
        lambda decision, detections, *, incident_id: (
            notifications.append(incident_id) or {"notification_id": len(notifications)}
        ),
    )
    monkeypatch.setattr(analyzer, "get_last_call_for_incident", lambda _id: None)
    monkeypatch.setattr(
        analyzer,
        "initiate_voice_alert",
        lambda **kwargs: voice_calls.append(kwargs["incident_id"]),
    )
    timestamp = datetime.now(timezone.utc).isoformat()
    event = {
        "timestamp": timestamp,
        "endpoint": "/api/orders/601",
        "sim_label": "public_demo_bola",
    }

    analyzer._alert_incident("203.0.113.11", 1, {}, [], [event])
    event["sim_label"] = "bola"
    analyzer._alert_incident("203.0.113.11", 2, {}, [], [event])

    assert notifications == ["decision-1", "decision-2"]
    assert voice_calls == ["decision-2"]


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
