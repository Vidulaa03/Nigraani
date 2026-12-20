"use client";

import React, { useState } from "react";
import { AlertTriangle, CheckCircle2 } from "lucide-react";
import { AppLayout } from "@/components/layout/AppLayout";
import { api } from "@/lib/api";
import {
  PublicSimulationScenario,
  SimulationResult,
  SimulationScenario,
} from "@/lib/types";

const PUBLIC_SCENARIOS: {
  id: PublicSimulationScenario;
  title: string;
  description: string;
  requests: number;
}[] = [
  {
    id: "normal",
    title: "Normal traffic",
    description: "Three routine page, profile, and order requests.",
    requests: 3,
  },
  {
    id: "login_bruteforce",
    title: "Failed logins",
    description: "Fifteen invalid login attempts from a demo IP.",
    requests: 15,
  },
  {
    id: "enumeration",
    title: "ID enumeration",
    description: "Fifteen lookups for nonexistent demo user IDs.",
    requests: 15,
  },
  {
    id: "bola",
    title: "BOLA demo",
    description: "Three requests for demo orders owned by other users.",
    requests: 3,
  },
];

export default function SimulationPage() {
  const [token, setToken] = useState("");
  const [confirmAlerts, setConfirmAlerts] = useState(false);
  const [running, setRunning] = useState<SimulationScenario | null>(null);
  const [result, setResult] = useState<SimulationResult | null>(null);
  const [error, setError] = useState<string | null>(null);

  const startPublicScenario = async (scenario: PublicSimulationScenario) => {
    setRunning(scenario);
    setResult(null);
    setError(null);
    try {
      const response = await api.runPublicSimulation(scenario);
      setResult(response);
    } catch (simulationError) {
      setError(
        simulationError instanceof Error
          ? simulationError.message
          : "Could not start the demo."
      );
    } finally {
      setRunning(null);
    }
  };

  const startAdminScenario = async (scenario: SimulationScenario) => {
    setRunning(scenario);
    setResult(null);
    setError(null);
    try {
      const response = await api.runSimulation(
        scenario,
        token.trim(),
        confirmAlerts
      );
      setResult(response);
    } catch (simulationError) {
      setError(
        simulationError instanceof Error
          ? simulationError.message
          : "Could not start the simulation."
      );
    } finally {
      setRunning(null);
    }
  };

  return (
    <AppLayout
      title="SIMULATION LAB"
      subtitle="Generate bounded demo traffic on this deployment"
    >
      <div className="space-y-5">
        <section className="rounded border border-[#D5EAE5] bg-white p-5">
          <h2 className="text-sm font-bold uppercase tracking-wide text-[#02353C]">
            Automatic normal traffic
          </h2>
          <p className="mt-2 text-sm text-[#486966]">
            Render is configured to generate normal demo requests for up to
            five minutes after each service start. The analyzer runs alongside
            the API and processes events from the same database.
          </p>
        </section>

        <section className="rounded border border-[#D5EAE5] bg-white p-5">
          <h2 className="text-sm font-bold uppercase tracking-wide text-[#02353C]">
            Try a demo scenario
          </h2>
          <p className="mt-2 text-sm text-[#486966]">
            No key is needed. These fixed scenarios send at most 15 requests to
            this deployment. Public demos are limited to one run per minute
            across all visitors and do not place Twilio voice calls.
          </p>

          <div className="mt-5 grid gap-3 sm:grid-cols-2 xl:grid-cols-3">
            {PUBLIC_SCENARIOS.map((scenario) => {
              const isRunning = running === scenario.id;
              const disabled = running !== null;
              return (
                <button
                  key={scenario.id}
                  type="button"
                  onClick={() => startPublicScenario(scenario.id)}
                  disabled={disabled}
                  className="rounded border border-[#D5EAE5] bg-[#F7FCFA] p-4 text-left transition hover:border-[#2EAF7D] disabled:cursor-not-allowed disabled:opacity-50"
                >
                  <span className="flex items-center justify-between gap-2">
                    <span className="text-sm font-semibold text-[#02353C]">
                      {scenario.title}
                    </span>
                    <span className="text-[11px] text-[#486966]">
                      {isRunning ? "Running…" : `${scenario.requests} requests`}
                    </span>
                  </span>
                  <span className="mt-2 block text-xs text-[#486966]">
                    {scenario.description}
                  </span>
                </button>
              );
            })}
          </div>

          <details className="mt-6 border-t border-[#D5EAE5] pt-4">
            <summary className="cursor-pointer text-xs font-semibold text-[#486966]">
              Admin-only rate-spike test
            </summary>
            <p className="mt-3 text-xs text-[#486966]">
              This protected test may trigger a configured Twilio voice alert.
              Keep the simulation token private.
            </p>
            <label
              className="mt-4 block text-xs font-semibold text-[#02353C]"
              htmlFor="simulation-token"
            >
              Simulation token
            </label>
            <input
              id="simulation-token"
              type="password"
              autoComplete="off"
              value={token}
              onChange={(event) => setToken(event.target.value)}
              className="mt-1 w-full max-w-lg rounded border border-[#B8D7D1] px-3 py-2 text-sm outline-none focus:border-[#2EAF7D]"
              placeholder="Private Render simulation token"
            />
            <label className="mt-4 flex max-w-3xl items-start gap-2 text-xs text-amber-900">
              <input
                type="checkbox"
                checked={confirmAlerts}
                onChange={(event) => setConfirmAlerts(event.target.checked)}
                className="mt-0.5"
              />
              <span>
                I understand this scenario may trigger a Twilio voice alert.
              </span>
            </label>
            <button
              type="button"
              onClick={() => startAdminScenario("rate_spike")}
              disabled={!token.trim() || !confirmAlerts || running !== null}
              className="mt-4 rounded border border-[#D5EAE5] bg-[#F7FCFA] px-4 py-2 text-sm font-semibold text-[#02353C] disabled:cursor-not-allowed disabled:opacity-50"
            >
              {running === "rate_spike" ? "Running…" : "Run rate-spike test"}
            </button>
          </details>

          {error && (
            <div
              role="alert"
              className="mt-4 rounded border border-red-200 bg-red-50 p-3 text-sm text-red-800"
            >
              {error}
            </div>
          )}

          {result && (
            <div
              role="status"
              className="mt-4 flex items-start gap-2 rounded border border-emerald-200 bg-emerald-50 p-3 text-sm text-emerald-900"
            >
              <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0" />
              <span>
                Sent {result.request_count} {result.scenario} requests from{" "}
                {result.simulated_ip}. Refresh Traffic or Threat Intelligence
                to view the processed data.
              </span>
            </div>
          )}
        </section>

        <p className="flex items-start gap-2 text-xs text-amber-900">
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
          Demo requests can add events and detections to this deployment.
          Public controls use fixed local scenarios and cannot target another
          host.
        </p>
      </div>
    </AppLayout>
  );
}
