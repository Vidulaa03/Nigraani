"use client";

import React, { useState } from "react";
import { AlertTriangle, CheckCircle2 } from "lucide-react";
import { AppLayout } from "@/components/layout/AppLayout";
import { api } from "@/lib/api";
import {
  PublicSimulationScenario,
  MLBehaviorData,
  SecurityDetection,
  SecurityEvent,
  SimulationResult,
  SimulationScenario,
  ThreatIntelligenceData,
} from "@/lib/types";
import { useOnboarding } from "@/components/onboarding/OnboardingProvider";
import {
  OnboardingCount,
  OnboardingDetection,
  OnboardingSimulationSummary,
} from "@/components/onboarding/onboardingSteps";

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
  const onboarding = useOnboarding();
  const [token, setToken] = useState("");
  const [confirmAlerts, setConfirmAlerts] = useState(false);
  const [running, setRunning] = useState<SimulationScenario | null>(null);
  const [collecting, setCollecting] = useState(false);
  const [result, setResult] = useState<SimulationResult | null>(null);
  const [error, setError] = useState<string | null>(null);

  const startPublicScenario = async (scenario: PublicSimulationScenario) => {
    setRunning(scenario);
    setResult(null);
    setError(null);
    onboarding.clearSimulation();
    try {
      const response = await api.runPublicSimulation(scenario);
      setResult(response);
      if (
        onboarding.status === "active" &&
        onboarding.step === "simulation-options"
      ) {
        setCollecting(true);
        const summary = await collectOnboardingSummary(response, scenario);
        onboarding.recordSimulation(summary);
      }
    } catch (simulationError) {
      const message =
        simulationError instanceof Error
          ? simulationError.message
          : "Could not start the demo.";
      setError(
        message
      );
      onboarding.reportSimulationFailure(message);
    } finally {
      setCollecting(false);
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
          <div data-onboarding-target="simulation-intro">
            <h2 className="text-sm font-bold uppercase tracking-wide text-[#02353C]">
              Try a demo scenario
            </h2>
            <p className="mt-2 text-sm text-[#486966]">
              No key is needed. These fixed scenarios send at most 15 requests
              to this deployment. Public demos are limited to one run per
              minute across all visitors and do not place Twilio voice calls.
            </p>
          </div>

          <div
            data-onboarding-target="simulation-options"
            className="mt-5 grid gap-3 sm:grid-cols-2 xl:grid-cols-3"
          >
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
                      {isRunning
                        ? collecting
                          ? "Checking results…"
                          : "Running…"
                        : `${scenario.requests} requests`}
                    </span>
                  </span>
                  <span className="mt-2 block text-xs text-[#486966]">
                    {scenario.description}
                  </span>
                </button>
              );
            })}
          </div>

          {collecting && (
            <p role="status" className="mt-4 text-xs text-[#486966]">
              Checking the recorded events and any findings linked to this run…
            </p>
          )}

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

async function collectOnboardingSummary(
  result: SimulationResult,
  scenario: PublicSimulationScenario
): Promise<OnboardingSimulationSummary> {
  let recordedEvents: SecurityEvent[] | null = null;
  let telemetryError: string | null = null;
  try {
    const response = await api.getEvents({
      ip: result.simulated_ip,
      limit: 100,
    });
    const label = `public_demo_${scenario}`;
    recordedEvents = response.events
      .filter((event) => event.sim_label === label)
      .slice(0, result.request_count);
  } catch (error) {
    telemetryError = getErrorMessage(error);
  }

  const eventIds = new Set(
    (recordedEvents ?? []).map((event) => event.event_id)
  );
  let detections: OnboardingDetection[] | null = null;
  let detectionError: string | null = null;
  if (recordedEvents && eventIds.size > 0) {
    const attempts = scenario === "normal" ? 1 : 6;
    for (let attempt = 0; attempt < attempts; attempt += 1) {
      try {
        const response: ThreatIntelligenceData = await api.getThreats();
        detections = response.detections
          .filter(
            (detection: SecurityDetection) =>
              detection.ip === result.simulated_ip &&
              detection.event_ids.some((eventId) => eventIds.has(eventId))
          )
          .map(toOnboardingDetection);
        if (detections.length > 0 || attempt === attempts - 1) break;
        await delay(1000);
      } catch (error) {
        detectionError = getErrorMessage(error);
        break;
      }
    }
  } else if (recordedEvents) {
    detectionError = "No matching stored event IDs were available.";
  }

  let mlStatus: OnboardingSimulationSummary["mlStatus"] = "not_checked";
  let anomalousWindows: number | null = null;
  let peakMlScore: number | null = null;
  if (recordedEvents && eventIds.size > 0) {
    try {
      const response: MLBehaviorData = await api.getML();
      mlStatus = response.status;
      const linkedWindows = response.windows.filter((window) =>
        window.event_ids.some((eventId) => eventIds.has(eventId))
      );
      if (linkedWindows.length > 0) {
        anomalousWindows = linkedWindows.filter(
          (window) => window.is_anomalous
        ).length;
        peakMlScore = Math.max(
          ...linkedWindows.map((window) => window.ml_score)
        );
      }
    } catch {
      mlStatus = "error";
    }
  } else if (recordedEvents) {
    mlStatus = "not_checked";
  }

  return {
    scenario: result.scenario,
    requestCount: result.request_count,
    simulatedIp: result.simulated_ip,
    eventCount: recordedEvents?.length ?? null,
    methods: countValues(recordedEvents ?? [], (event) => event.method),
    endpoints: countValues(recordedEvents ?? [], (event) => event.endpoint),
    statuses: countValues(recordedEvents ?? [], (event) =>
      `HTTP ${event.status_code}`
    ),
    detections,
    mlStatus,
    anomalousWindows,
    peakMlScore:
      peakMlScore === null ? null : Number(peakMlScore.toFixed(1)),
    telemetryError,
    detectionError,
  };
}

function countValues<T>(
  values: T[],
  getLabel: (value: T) => string
): OnboardingCount[] {
  const counts = new Map<string, number>();
  for (const value of values) {
    const label = getLabel(value);
    counts.set(label, (counts.get(label) ?? 0) + 1);
  }
  const result: OnboardingCount[] = [];
  counts.forEach((count, label) => result.push({ label, count }));
  return result.sort(
    (left, right) =>
      right.count - left.count || left.label.localeCompare(right.label)
  );
}

function toOnboardingDetection(
  detection: SecurityDetection
): OnboardingDetection {
  return {
    attackType: detection.attack_type,
    severity: detection.severity,
    severityBand: detection.severity_band,
    riskScore: detection.risk_score ?? null,
    riskLevel: detection.risk_level ?? null,
    action: detection.action ?? null,
  };
}

function getErrorMessage(error: unknown): string {
  return error instanceof Error ? error.message : "Unknown service error.";
}

function delay(milliseconds: number): Promise<void> {
  return new Promise((resolve) => window.setTimeout(resolve, milliseconds));
}
