"use client";

import React, {
  createContext,
  ReactNode,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
} from "react";
import { usePathname, useRouter } from "next/navigation";
import {
  ONBOARDING_STEPS,
  OnboardingCount,
  OnboardingDetection,
  OnboardingSimulationSummary,
  OnboardingStepId,
} from "./onboardingSteps";

type OnboardingStatus = "welcome" | "active" | "skipped" | "completed";

interface OnboardingState {
  version: 1;
  status: OnboardingStatus;
  step: OnboardingStepId;
  simulation: OnboardingSimulationSummary | null;
  simulationError: string | null;
}

interface OnboardingContextValue {
  hydrated: boolean;
  status: OnboardingStatus;
  step: OnboardingStepId;
  simulation: OnboardingSimulationSummary | null;
  simulationError: string | null;
  startTour: () => void;
  exploreOnOwn: () => void;
  restartTour: () => void;
  resumeTour: () => void;
  skipTour: () => void;
  nextStep: () => void;
  previousStep: () => void;
  finishTour: () => void;
  clearSimulation: () => void;
  recordSimulation: (summary: OnboardingSimulationSummary) => void;
  reportSimulationFailure: (message: string) => void;
}

const STORAGE_KEY = "nigraani:onboarding:v1";
const INITIAL_STATE: OnboardingState = {
  version: 1,
  status: "welcome",
  step: "simulation-intro",
  simulation: null,
  simulationError: null,
};

const OnboardingContext = createContext<OnboardingContextValue | null>(null);

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null;
}

function isOnboardingStep(value: unknown): value is OnboardingStepId {
  return ONBOARDING_STEPS.some((step) => step.id === value);
}

function isCount(value: unknown): value is OnboardingCount {
  return (
    isRecord(value) &&
    typeof value.label === "string" &&
    typeof value.count === "number" &&
    Number.isFinite(value.count)
  );
}

function isDetection(value: unknown): value is OnboardingDetection {
  return (
    isRecord(value) &&
    typeof value.attackType === "string" &&
    typeof value.severity === "number" &&
    Number.isFinite(value.severity) &&
    typeof value.severityBand === "string" &&
    (value.riskScore === null ||
      (typeof value.riskScore === "number" &&
        Number.isFinite(value.riskScore))) &&
    (value.riskLevel === null || typeof value.riskLevel === "string") &&
    (value.action === null || typeof value.action === "string")
  );
}

function isSimulationSummary(
  value: unknown
): value is OnboardingSimulationSummary {
  if (!isRecord(value)) return false;
  const validMlStatus =
    value.mlStatus === "healthy" ||
    value.mlStatus === "ready" ||
    value.mlStatus === "unavailable" ||
    value.mlStatus === "error" ||
    value.mlStatus === "not_checked";
  const validNullableNumber = (item: unknown) =>
    item === null || (typeof item === "number" && Number.isFinite(item));
  const validNullableString = (item: unknown) =>
    item === null || typeof item === "string";

  return (
    typeof value.scenario === "string" &&
    typeof value.requestCount === "number" &&
    Number.isFinite(value.requestCount) &&
    value.requestCount >= 0 &&
    typeof value.simulatedIp === "string" &&
    validNullableNumber(value.eventCount) &&
    Array.isArray(value.methods) &&
    value.methods.every(isCount) &&
    Array.isArray(value.endpoints) &&
    value.endpoints.every(isCount) &&
    Array.isArray(value.statuses) &&
    value.statuses.every(isCount) &&
    (value.detections === null ||
      (Array.isArray(value.detections) && value.detections.every(isDetection))) &&
    validMlStatus &&
    validNullableNumber(value.anomalousWindows) &&
    validNullableNumber(value.peakMlScore) &&
    validNullableString(value.telemetryError) &&
    validNullableString(value.detectionError)
  );
}

function isOnboardingState(value: unknown): value is OnboardingState {
  if (!isRecord(value)) return false;
  const validStatus =
    value.status === "welcome" ||
    value.status === "active" ||
    value.status === "skipped" ||
    value.status === "completed";
  return (
    value.version === 1 &&
    validStatus &&
    isOnboardingStep(value.step) &&
    (value.simulation === null || isSimulationSummary(value.simulation)) &&
    (value.simulationError === null ||
      typeof value.simulationError === "string")
  );
}

function readSavedState(): OnboardingState {
  try {
    const saved = window.localStorage.getItem(STORAGE_KEY);
    if (!saved) return INITIAL_STATE;
    const parsed: unknown = JSON.parse(saved);
    if (isOnboardingState(parsed)) return parsed;
    console.warn("Ignoring invalid Nigraani onboarding state.");
  } catch (error) {
    console.error("Could not read Nigraani onboarding state.", error);
  }
  return INITIAL_STATE;
}

function routeForStep(stepId: OnboardingStepId): string {
  return ONBOARDING_STEPS.find((step) => step.id === stepId)?.route ?? "/";
}

function nextStepId(
  stepId: OnboardingStepId,
  hasSimulation: boolean
): OnboardingStepId {
  if (stepId === "simulation-options") {
    return hasSimulation ? "simulation-results" : "command-kpis";
  }
  return (
    ONBOARDING_STEPS[
      Math.min(
        ONBOARDING_STEPS.findIndex((step) => step.id === stepId) + 1,
        ONBOARDING_STEPS.length - 1
      )
    ]?.id ?? "completion"
  );
}

function previousStepId(
  stepId: OnboardingStepId,
  hasSimulation: boolean
): OnboardingStepId | null {
  if (stepId === "simulation-intro") return null;
  if (stepId === "simulation-results") return "simulation-options";
  if (stepId === "command-kpis") {
    return hasSimulation ? "simulation-results" : "simulation-options";
  }
  const index = ONBOARDING_STEPS.findIndex((step) => step.id === stepId);
  return index > 0 ? ONBOARDING_STEPS[index - 1].id : null;
}

export function OnboardingProvider({ children }: { children: ReactNode }) {
  const router = useRouter();
  const pathname = usePathname();
  const [hydrated, setHydrated] = useState(false);
  const [state, setState] = useState<OnboardingState>(INITIAL_STATE);

  useEffect(() => {
    setState(readSavedState());
    setHydrated(true);
  }, []);

  useEffect(() => {
    if (!hydrated) return;
    try {
      window.localStorage.setItem(STORAGE_KEY, JSON.stringify(state));
    } catch (error) {
      console.error("Could not save Nigraani onboarding state.", error);
    }
  }, [hydrated, state]);

  const moveToStep = useCallback(
    (step: OnboardingStepId) => {
      setState((current) => ({
        ...current,
        status: "active",
        step,
        simulationError: null,
      }));
      const route = routeForStep(step);
      if (pathname !== route) router.push(route);
    },
    [pathname, router]
  );

  const startTour = useCallback(() => {
    setState({
      version: 1,
      status: "active",
      step: "simulation-intro",
      simulation: null,
      simulationError: null,
    });
    if (pathname !== "/simulation") router.push("/simulation");
  }, [pathname, router]);

  const exploreOnOwn = useCallback(() => {
    setState((current) => ({
      ...current,
      status: "skipped",
      simulationError: null,
    }));
  }, []);

  const restartTour = useCallback(() => {
    setState({
      version: 1,
      status: "welcome",
      step: "simulation-intro",
      simulation: null,
      simulationError: null,
    });
  }, []);

  const resumeTour = useCallback(() => {
    if (pathname !== routeForStep(state.step)) {
      router.push(routeForStep(state.step));
    }
  }, [pathname, router, state.step]);

  const skipTour = useCallback(() => {
    setState((current) => ({
      ...current,
      status: "skipped",
      simulationError: null,
    }));
  }, []);

  const nextStep = useCallback(() => {
    if (state.step === "completion") {
      setState((current) => ({ ...current, status: "completed" }));
      router.push("/");
      return;
    }
    moveToStep(nextStepId(state.step, state.simulation !== null));
  }, [moveToStep, router, state.simulation, state.step]);

  const previousStep = useCallback(() => {
    if (state.step === "simulation-intro") {
      setState((current) => ({ ...current, status: "welcome" }));
      return;
    }
    const previous = previousStepId(state.step, state.simulation !== null);
    if (previous) moveToStep(previous);
  }, [moveToStep, state.simulation, state.step]);

  const finishTour = useCallback(() => {
    setState((current) => ({ ...current, status: "completed" }));
    router.push("/");
  }, [router]);

  const clearSimulation = useCallback(() => {
    setState((current) => {
      if (current.status !== "active" || current.step !== "simulation-options") {
        return current;
      }
      return { ...current, simulation: null, simulationError: null };
    });
  }, []);

  const recordSimulation = useCallback((summary: OnboardingSimulationSummary) => {
    setState((current) => {
      if (current.status !== "active" || current.step !== "simulation-options") {
        return current;
      }
      return {
        ...current,
        step: "simulation-results",
        simulation: summary,
        simulationError: null,
      };
    });
  }, []);

  const reportSimulationFailure = useCallback((message: string) => {
    setState((current) => {
      if (current.status !== "active" || current.step !== "simulation-options") {
        return current;
      }
      return { ...current, simulationError: message };
    });
  }, []);

  const value = useMemo<OnboardingContextValue>(
    () => ({
      hydrated,
      status: state.status,
      step: state.step,
      simulation: state.simulation,
      simulationError: state.simulationError,
      startTour,
      exploreOnOwn,
      restartTour,
      resumeTour,
      skipTour,
      nextStep,
      previousStep,
      finishTour,
      clearSimulation,
      recordSimulation,
      reportSimulationFailure,
    }),
    [
      hydrated,
      state,
      startTour,
      exploreOnOwn,
      restartTour,
      resumeTour,
      skipTour,
      nextStep,
      previousStep,
      finishTour,
      clearSimulation,
      recordSimulation,
      reportSimulationFailure,
    ]
  );

  return (
    <OnboardingContext.Provider value={value}>
      {children}
    </OnboardingContext.Provider>
  );
}

export function useOnboarding(): OnboardingContextValue {
  const context = useContext(OnboardingContext);
  if (!context) {
    throw new Error("useOnboarding must be used within OnboardingProvider.");
  }
  return context;
}
