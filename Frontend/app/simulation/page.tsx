"use client";

import React, { useState } from "react";
import { AlertTriangle, CheckCircle2 } from "lucide-react";
import { AppLayout } from "@/components/layout/AppLayout";
import { api } from "@/lib/api";
import { SimulationResult, SimulationScenario } from "@/lib/types";

const SCENARIOS: {
  id: SimulationScenario;
  title: string;
  description: string;
  requests: number;
}[] = [
  {
    id: "normal",
    title: "Normal traffic",
    description: "A few routine page, profile, and order requests.",
    requests: 3,
  },
  {
    id: "rate_spike",
    title: "Rate spike",
    description: "A bounded burst to exercise rate detection.",
    requests: 30,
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

  const startScenario = async (scenario: SimulationScenario) => {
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
            Run a demo scenario
          </h2>
          <p className="mt-2 text-sm text-[#486966]">
            Enter the simulation token configured in the Render environment.
            It is sent only with your request and is not saved by this page.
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
            placeholder="Set NIGRAANI_SIMULATION_TOKEN in Render"
          />

          <label className="mt-4 flex max-w-3xl items-start gap-2 text-xs text-amber-900">
            <input
              type="checkbox"
              checked={confirmAlerts}
              onChange={(event) => setConfirmAlerts(event.target.checked)}
              className="mt-0.5"
            />
            <span>
              I understand the rate-spike scenario may trigger a Twilio voice
              alert if voice alerting is configured.
            </span>
          </label>

          <div className="mt-5 grid gap-3 sm:grid-cols-2 xl:grid-cols-3">
            {SCENARIOS.map((scenario) => {
              const isRunning = running === scenario.id;
              const disabled =
                !token.trim() ||
                running !== null ||
                (scenario.id === "rate_spike" && !confirmAlerts);
              return (
                <button
                  key={scenario.id}
                  type="button"
                  onClick={() => startScenario(scenario.id)}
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
          These controls are for your own demo deployment only. Scenarios use
          fixed, limited requests and cannot target another host.
        </p>
      </div>
    </AppLayout>
  );
}
