"use client";

import React, { useEffect, useState } from "react";
import {
  Activity,
  ArrowLeft,
  ArrowRight,
  Eye,
  Search,
  ShieldAlert,
  Sparkles,
} from "lucide-react";
import { usePathname } from "next/navigation";
import {
  ONBOARDING_STEPS,
  OnboardingStepId,
} from "./onboardingSteps";
import { useOnboarding } from "./OnboardingProvider";

const TOUR_DURATION_LABEL = "About 2–3 minutes";

export function OnboardingExperience() {
  const pathname = usePathname();
  const onboarding = useOnboarding();

  if (!onboarding.hydrated) return null;

  if (onboarding.status === "welcome") {
    return <WelcomeScreen />;
  }
  if (onboarding.status !== "active") return null;

  const step = ONBOARDING_STEPS.find((item) => item.id === onboarding.step);
  if (!step) return null;

  if (pathname !== step.route) {
    return <PausedTour step={onboarding.step} />;
  }
  if (onboarding.step === "simulation-results") {
    return <SimulationResultsGuide />;
  }
  if (onboarding.step === "completion") {
    return <CompletionScreen />;
  }

  return <SpotlightStep stepId={onboarding.step} />;
}

function WelcomeScreen() {
  const { startTour, exploreOnOwn } = useOnboarding();

  useEffect(() => {
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") exploreOnOwn();
    };
    window.addEventListener("keydown", handleKeyDown);
    return () => window.removeEventListener("keydown", handleKeyDown);
  }, [exploreOnOwn]);

  return (
    <div className="fixed inset-0 z-[90] flex items-center justify-center overflow-y-auto bg-[#02353C]/60 p-4 backdrop-blur-[2px]">
      <section
        role="dialog"
        aria-modal="true"
        aria-labelledby="nigraani-welcome-title"
        className="my-auto w-full max-w-xl overflow-y-auto rounded-lg border border-[#D5EAE5] bg-white p-5 shadow-2xl sm:p-7"
        style={{ maxHeight: "calc(100dvh - 2rem)" }}
      >
        <div className="mb-4 flex items-center gap-2 text-xs font-semibold uppercase tracking-[0.16em] text-[#2EAF7D]">
          <Sparkles className="h-4 w-4" />
          {TOUR_DURATION_LABEL}
        </div>
        <h2
          id="nigraani-welcome-title"
          className="text-xl font-bold tracking-tight text-[#02353C] sm:text-2xl"
        >
          Welcome to Nigraani
        </h2>
        <p className="mt-1 text-sm font-medium text-[#2EAF7D]">
          Understand what&apos;s happening behind your APIs.
        </p>
        <p className="mt-3 text-sm leading-6 text-[#486966]">
          Nigraani monitors API traffic, identifies unusual behavior, detects
          potential abuse, and helps you investigate security findings.
        </p>

        <div className="mt-5 grid gap-2 sm:grid-cols-3">
          <ConceptCard
            icon={<Eye className="h-4 w-4" />}
            title="Monitor"
            body="Observe requests and traffic patterns."
          />
          <ConceptCard
            icon={<ShieldAlert className="h-4 w-4" />}
            title="Detect"
            body="Surface unusual behavior for review."
          />
          <ConceptCard
            icon={<Search className="h-4 w-4" />}
            title="Investigate"
            body="Trace events and understand decisions."
          />
        </div>

        <div className="mt-6 flex flex-col-reverse gap-2 sm:flex-row sm:justify-end">
          <button
            type="button"
            onClick={exploreOnOwn}
            className="rounded border border-[#D5EAE5] px-4 py-2.5 text-sm font-medium text-[#486966] transition hover:bg-[#F2FBF9]"
          >
            Explore on My Own
          </button>
          <button
            type="button"
            onClick={startTour}
            autoFocus
            className="inline-flex items-center justify-center gap-2 rounded bg-[#02353C] px-4 py-2.5 text-sm font-semibold text-white transition hover:bg-[#15565D]"
          >
            Start Interactive Tour
            <ArrowRight className="h-4 w-4" />
          </button>
        </div>
      </section>
    </div>
  );
}

function ConceptCard({
  icon,
  title,
  body,
}: {
  icon: React.ReactNode;
  title: string;
  body: string;
}) {
  return (
    <div className="rounded border border-[#D5EAE5] bg-[#F7FCFA] p-3">
      <div className="flex items-center gap-2 text-xs font-bold text-[#02353C]">
        <span className="text-[#2EAF7D]">{icon}</span>
        {title}
      </div>
      <p className="mt-1.5 text-[11px] leading-4 text-[#486966]">{body}</p>
    </div>
  );
}

function SpotlightStep({ stepId }: { stepId: OnboardingStepId }) {
  const step = ONBOARDING_STEPS.find((item) => item.id === stepId);
  const {
    simulationError,
    nextStep,
    previousStep,
    skipTour,
  } = useOnboarding();
  const { index, total } = getProgress(stepId);

  if (!step) return null;
  const nextLabel =
    stepId === "simulation-options" ? "Continue without demo" : "Next";

  return (
    <Spotlight
      target={step.target}
      title={step.title}
      body={step.body}
      progress={{ index, total }}
      fallback={
        step.target
          ? "This section is still loading. You can continue the tour or wait for it to appear."
          : undefined
      }
      error={stepId === "simulation-options" ? simulationError : null}
      footer={
        <>
          <button
            type="button"
            onClick={previousStep}
            className="inline-flex items-center gap-1 rounded px-2 py-2 text-xs font-medium text-[#486966] hover:bg-[#F2FBF9]"
          >
            <ArrowLeft className="h-3.5 w-3.5" />
            Back
          </button>
          <button
            type="button"
            onClick={skipTour}
            className="rounded px-2 py-2 text-xs font-medium text-[#486966] hover:bg-[#F2FBF9]"
          >
            Skip Tour
          </button>
          <button
            type="button"
            onClick={nextStep}
            className="inline-flex items-center gap-1 rounded bg-[#02353C] px-3 py-2 text-xs font-semibold text-white hover:bg-[#15565D]"
          >
            {nextLabel}
            <ArrowRight className="h-3.5 w-3.5" />
          </button>
        </>
      }
    />
  );
}

function Spotlight({
  target,
  title,
  body,
  progress,
  fallback,
  error,
  footer,
}: {
  target: string | null;
  title: string;
  body: string;
  progress: { index: number; total: number };
  fallback?: string;
  error?: string | null;
  footer: React.ReactNode;
}) {
  const [rect, setRect] = useState<{
    top: number;
    left: number;
    width: number;
    height: number;
  } | null>(null);
  const [viewport, setViewport] = useState({ width: 0, height: 0 });
  const [targetMissing, setTargetMissing] = useState(false);

  useEffect(() => {
    let element: HTMLElement | null = null;
    let hasScrolled = false;
    let resizeObserver: ResizeObserver | null = null;

    const updateRect = () => {
      if (!target) {
        setRect(null);
        setTargetMissing(false);
        return;
      }
      if (!element || !element.isConnected) {
        element = document.querySelector<HTMLElement>(
          `[data-onboarding-target="${target}"]`
        );
      }
      if (!element) {
        setRect(null);
        setTargetMissing(true);
        return;
      }
      setTargetMissing(false);
      if (!hasScrolled) {
        hasScrolled = true;
        element.scrollIntoView({ block: "center", inline: "nearest", behavior: "smooth" });
      }
      const bounds = element.getBoundingClientRect();
      setRect({
        top: bounds.top,
        left: bounds.left,
        width: bounds.width,
        height: bounds.height,
      });
      if (!resizeObserver && typeof ResizeObserver !== "undefined") {
        resizeObserver = new ResizeObserver(() => {
          if (element?.isConnected) updateRect();
        });
        resizeObserver.observe(element);
      }
    };

    const updateViewport = () =>
      setViewport({ width: window.innerWidth, height: window.innerHeight });
    const mutationObserver = new MutationObserver(updateRect);
    mutationObserver.observe(document.body, { childList: true, subtree: true });
    updateViewport();
    updateRect();
    window.addEventListener("resize", updateViewport);
    window.addEventListener("resize", updateRect);
    window.addEventListener("scroll", updateRect, true);

    return () => {
      mutationObserver.disconnect();
      resizeObserver?.disconnect();
      window.removeEventListener("resize", updateViewport);
      window.removeEventListener("resize", updateRect);
      window.removeEventListener("scroll", updateRect, true);
    };
  }, [target]);

  const tooltipWidth = Math.min(380, Math.max(viewport.width - 32, 0));
  const tooltipHeight = Math.min(340, Math.max(viewport.height - 32, 0));
  const tooltipPosition = getTooltipPosition(
    rect,
    viewport,
    tooltipWidth,
    tooltipHeight
  );

  return (
    <>
      <div
        aria-hidden="true"
        className={`pointer-events-none fixed inset-0 z-[80] ${
          rect ? "" : "bg-[#02353C]/55"
        }`}
      >
        {rect && (
          <div
            className="absolute rounded-md border-2 border-[#2EAF7D] shadow-[0_0_0_9999px_rgba(2,53,60,0.62)] transition-all duration-200"
            style={{
              top: Math.max(rect.top - 6, 4),
              left: Math.max(rect.left - 6, 4),
              width: Math.min(rect.width + 12, viewport.width - 8),
              height: Math.min(rect.height + 12, viewport.height - 8),
            }}
          />
        )}
      </div>
      <section
        role="dialog"
        aria-modal="false"
        aria-live="polite"
        aria-labelledby="onboarding-step-title"
        className="fixed z-[81] flex flex-col overflow-y-auto rounded-lg border border-[#D5EAE5] bg-white p-4 shadow-2xl sm:p-5"
        style={{
          left: tooltipPosition.left,
          top: tooltipPosition.top,
          width: tooltipWidth,
          maxHeight: tooltipHeight,
        }}
      >
        <div className="mb-3">
          <div className="mb-2 flex items-center justify-between gap-3 text-[10px] font-semibold uppercase tracking-[0.14em] text-[#486966]">
            <span>Product tour</span>
            <span>
              Step {progress.index} of {progress.total}
            </span>
          </div>
          <div className="h-1 overflow-hidden rounded bg-[#EAF8F5]">
            <div
              className="h-full rounded bg-[#2EAF7D] transition-all"
              style={{ width: `${(progress.index / progress.total) * 100}%` }}
            />
          </div>
        </div>
        <h2
          id="onboarding-step-title"
          className="text-sm font-bold text-[#02353C]"
        >
          {title}
        </h2>
        <p className="mt-2 text-xs leading-5 text-[#486966]">{body}</p>
        {targetMissing && fallback && (
          <p className="mt-3 rounded border border-amber-200 bg-amber-50 p-2 text-[11px] leading-4 text-amber-900">
            {fallback}
          </p>
        )}
        {error && (
          <p
            role="alert"
            className="mt-3 rounded border border-red-200 bg-red-50 p-2 text-[11px] leading-4 text-red-800"
          >
            The demo did not finish: {error} You can retry from the highlighted
            controls or continue without it.
          </p>
        )}
        <div className="mt-4 flex items-center justify-between gap-1 border-t border-[#EAF8F5] pt-3">
          {footer}
        </div>
      </section>
    </>
  );
}

function getTooltipPosition(
  rect: { top: number; left: number; width: number; height: number } | null,
  viewport: { width: number; height: number },
  width: number,
  height: number
) {
  if (!viewport.width || !viewport.height || !rect) {
    return {
      left: Math.max(16, (viewport.width - width) / 2),
      top: Math.max(16, (viewport.height - Math.min(height, 260)) / 2),
    };
  }
  const left = Math.min(
    Math.max(16, rect.left + rect.width / 2 - width / 2),
    viewport.width - width - 16
  );
  const availableBelow = viewport.height - rect.top - rect.height;
  const proposedTop =
    availableBelow > 230
      ? rect.top + rect.height + 14
      : rect.top - Math.min(height, 270) - 14;
  const top = Math.min(
    Math.max(16, proposedTop),
    viewport.height - Math.min(height, 260) - 16
  );
  return { left, top };
}

function SimulationResultsGuide() {
  const { simulation, previousStep, nextStep, skipTour } = useOnboarding();
  const { index, total } = getProgress("simulation-results");

  if (!simulation) {
    return (
      <TourDialog
        title="Simulation results are not available"
        body="The tour could not restore a completed demo. You can return to the Simulation Lab and run one, or continue exploring without results."
        progress={{ index, total }}
        onBack={previousStep}
        onNext={nextStep}
        onSkip={skipTour}
        nextLabel="Continue"
      />
    );
  }

  const ruleText =
    simulation.detections === null
      ? "Detection results could not be loaded."
      : simulation.detections.length > 0
        ? simulation.detections
            .map(
              (detection) =>
                `${detection.attackType} (severity ${detection.severity})`
            )
            .join(", ")
        : simulation.scenario === "normal"
          ? "No rule detection was linked to these events at check time; normal traffic is expected to be clean."
          : "No rule detection was linked yet. Analysis may still be pending, or the requests may not have met a rule threshold.";

  let mlText = "ML results were not checked.";
  if (simulation.mlStatus === "unavailable") {
    mlText = "The ML model is unavailable; rule-based detection can still run.";
  } else if (simulation.mlStatus === "error") {
    mlText = "ML results could not be loaded.";
  } else if (simulation.mlStatus === "not_checked") {
    mlText = "ML results were not checked.";
  } else if (simulation.anomalousWindows === null) {
    mlText = "No ML window was linked to these events at check time.";
  } else if (simulation.anomalousWindows > 0) {
    mlText = `${simulation.anomalousWindows} linked ML window(s) were flagged anomalous. An anomaly differs from learned patterns; it is not proof of an attack. Peak linked score: ${simulation.peakMlScore ?? "—"}/100.`;
  } else {
    mlText = `No linked ML window was flagged anomalous at check time. Peak linked score: ${simulation.peakMlScore ?? "—"}/100.`;
  }

  return (
    <TourDialog
      title="What happened to your requests?"
      body="This run's result is separated into recorded traffic, analysis, and findings. Detection and ML results can arrive after the requests are logged."
      progress={{ index, total }}
      onBack={previousStep}
      onNext={nextStep}
      onSkip={skipTour}
      nextLabel="Explore the dashboard"
      wide
    >
      <div className="mt-4 grid gap-2 sm:grid-cols-2">
        <ResultCard
          number="1"
          title="Traffic recorded"
          body={`${simulation.requestCount} ${plural(simulation.requestCount, "request")} sent from ${simulation.simulatedIp}.`}
        >
          {simulation.eventCount === null ? (
            <p className="mt-2 text-[11px] leading-4 text-amber-900">
              Event details could not be loaded
              {simulation.telemetryError ? `: ${simulation.telemetryError}` : "."}
            </p>
          ) : (
            <>
              <p className="mt-2 text-[11px] text-[#486966]">
                {simulation.eventCount} of {simulation.requestCount} matching
                request events found in telemetry.
              </p>
              <CountList label="Methods" items={simulation.methods} />
              <CountList label="Endpoints" items={simulation.endpoints} />
              <CountList label="HTTP status" items={simulation.statuses} />
            </>
          )}
        </ResultCard>
        <ResultCard
          number="2"
          title="Requests analyzed"
          body="The API middleware records normalized events in SQLite. The analyzer checks per-IP 60-second windows about every five seconds."
        >
          <p className="mt-2 text-[11px] leading-4 text-[#486966]">
            The ML page separately scores 30-second per-IP windows when a model
            is available.
          </p>
        </ResultCard>
        <ResultCard
          number="3"
          title="Findings evaluated"
          body={ruleText}
        >
          <p className="mt-2 text-[11px] leading-4 text-[#486966]">{mlText}</p>
          {simulation.detectionError && (
            <p className="mt-2 text-[11px] leading-4 text-amber-900">
              Detection data could not be refreshed: {simulation.detectionError}
            </p>
          )}
        </ResultCard>
        <ResultCard
          number="4"
          title="Explore the evidence"
          body="API Traffic shows individual requests; Threat Intelligence shows saved rule findings; ML Behavior shows model windows; Command Center summarizes risk decisions."
        />
      </div>
    </TourDialog>
  );
}

function ResultCard({
  number,
  title,
  body,
  children,
}: {
  number: string;
  title: string;
  body: string;
  children?: React.ReactNode;
}) {
  return (
    <section className="rounded border border-[#D5EAE5] bg-[#F7FCFA] p-3">
      <div className="flex items-center gap-2">
        <span className="flex h-5 w-5 shrink-0 items-center justify-center rounded-full bg-[#2EAF7D]/15 text-[10px] font-bold text-[#02353C]">
          {number}
        </span>
        <h3 className="text-xs font-bold text-[#02353C]">{title}</h3>
      </div>
      <p className="mt-2 text-[11px] leading-4 text-[#486966]">{body}</p>
      {children}
    </section>
  );
}

function CountList({
  label,
  items,
}: {
  label: string;
  items: Array<{ label: string; count: number }>;
}) {
  if (!items.length) return null;
  return (
    <p className="mt-2 break-words text-[10px] leading-4 text-[#486966]">
      <span className="font-semibold text-[#02353C]">{label}: </span>
      {items
        .slice(0, 3)
        .map((item) => `${item.label} × ${item.count}`)
        .join(" · ")}
    </p>
  );
}

function TourDialog({
  title,
  body,
  progress,
  onBack,
  onNext,
  onSkip,
  nextLabel,
  wide = false,
  children,
}: {
  title: string;
  body: string;
  progress: { index: number; total: number };
  onBack: () => void;
  onNext: () => void;
  onSkip: () => void;
  nextLabel: string;
  wide?: boolean;
  children?: React.ReactNode;
}) {
  return (
    <div className="fixed inset-0 z-[90] flex items-center justify-center overflow-y-auto bg-[#02353C]/65 p-3 backdrop-blur-[2px] sm:p-5">
      <section
        role="dialog"
        aria-modal="true"
        aria-labelledby="tour-dialog-title"
        className={`my-auto w-full rounded-lg border border-[#D5EAE5] bg-white p-4 shadow-2xl sm:p-6 ${
          wide ? "max-w-3xl" : "max-w-lg"
        }`}
      >
        <TourProgress progress={progress} />
        <h2
          id="tour-dialog-title"
          className="mt-4 text-base font-bold text-[#02353C]"
        >
          {title}
        </h2>
        <p className="mt-2 text-xs leading-5 text-[#486966]">{body}</p>
        {children}
        <TourFooter
          onBack={onBack}
          onNext={onNext}
          onSkip={onSkip}
          nextLabel={nextLabel}
        />
      </section>
    </div>
  );
}

function TourProgress({
  progress,
}: {
  progress: { index: number; total: number };
}) {
  return (
    <div>
      <div className="mb-2 flex items-center justify-between text-[10px] font-semibold uppercase tracking-[0.14em] text-[#486966]">
        <span>Product tour</span>
        <span>
          Step {progress.index} of {progress.total}
        </span>
      </div>
      <div className="h-1 overflow-hidden rounded bg-[#EAF8F5]">
        <div
          className="h-full rounded bg-[#2EAF7D] transition-all"
          style={{ width: `${(progress.index / progress.total) * 100}%` }}
        />
      </div>
    </div>
  );
}

function TourFooter({
  onBack,
  onNext,
  onSkip,
  nextLabel,
}: {
  onBack: () => void;
  onNext: () => void;
  onSkip: () => void;
  nextLabel: string;
}) {
  return (
    <div className="mt-5 flex items-center justify-between gap-1 border-t border-[#EAF8F5] pt-3">
      <button
        type="button"
        onClick={onBack}
        className="inline-flex items-center gap-1 rounded px-2 py-2 text-xs font-medium text-[#486966] hover:bg-[#F2FBF9]"
      >
        <ArrowLeft className="h-3.5 w-3.5" />
        Back
      </button>
      <div className="flex items-center gap-1">
        <button
          type="button"
          onClick={onSkip}
          className="rounded px-2 py-2 text-xs font-medium text-[#486966] hover:bg-[#F2FBF9]"
        >
          Skip Tour
        </button>
        <button
          type="button"
          onClick={onNext}
          className="inline-flex items-center gap-1 rounded bg-[#02353C] px-3 py-2 text-xs font-semibold text-white hover:bg-[#15565D]"
        >
          {nextLabel}
          <ArrowRight className="h-3.5 w-3.5" />
        </button>
      </div>
    </div>
  );
}

function CompletionScreen() {
  const { finishTour, previousStep, skipTour } = useOnboarding();
  const { index, total } = getProgress("completion");
  const pipeline = [
    "API requests",
    "Traffic monitoring",
    "Request analysis",
    "Rule + ML signals",
    "Risk evaluation",
    "Dashboard, investigation, alerts",
  ];

  return (
    <TourDialog
      title="That’s how Nigraani works"
      body="Nigraani continuously records API activity, evaluates request behavior, and helps teams investigate potential misuse."
      progress={{ index, total }}
      onBack={previousStep}
      onNext={finishTour}
      onSkip={skipTour}
      nextLabel="Start Exploring Nigraani"
      wide
    >
      <div className="mt-5 grid gap-2 sm:grid-cols-3">
        {pipeline.map((stage, index) => (
          <div
            key={stage}
            className="flex min-h-16 items-center gap-2 rounded border border-[#D5EAE5] bg-[#F7FCFA] p-3"
          >
            <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-full bg-[#2EAF7D]/15 text-[10px] font-bold text-[#02353C]">
              {index + 1}
            </span>
            <span className="text-xs font-semibold leading-4 text-[#02353C]">
              {stage}
            </span>
          </div>
        ))}
      </div>
      <div className="mt-3 flex items-center gap-2 text-[11px] text-[#486966]">
        <Activity className="h-3.5 w-3.5 text-[#2EAF7D]" />
        Anomaly signals support investigation; they do not prove an attack.
      </div>
    </TourDialog>
  );
}

function PausedTour({ step }: { step: OnboardingStepId }) {
  const { resumeTour, skipTour } = useOnboarding();
  const stepData = ONBOARDING_STEPS.find((item) => item.id === step);

  return (
    <div className="fixed bottom-4 right-4 z-[90] w-[min(360px,calc(100vw-2rem))] rounded-lg border border-[#D5EAE5] bg-white p-4 shadow-xl">
      <h2 className="text-sm font-bold text-[#02353C]">Tour paused</h2>
      <p className="mt-1 text-xs leading-5 text-[#486966]">
        {stepData?.title ?? "Continue the guided product tour"} is on another
        page. Resume when you&apos;re ready.
      </p>
      <div className="mt-3 flex justify-end gap-2">
        <button
          type="button"
          onClick={skipTour}
          className="rounded px-2 py-2 text-xs font-medium text-[#486966] hover:bg-[#F2FBF9]"
        >
          Skip Tour
        </button>
        <button
          type="button"
          onClick={resumeTour}
          className="inline-flex items-center gap-1 rounded bg-[#02353C] px-3 py-2 text-xs font-semibold text-white hover:bg-[#15565D]"
        >
          Resume
          <ArrowRight className="h-3.5 w-3.5" />
        </button>
      </div>
    </div>
  );
}

function getProgress(stepId: OnboardingStepId) {
  const index = ONBOARDING_STEPS.findIndex((step) => step.id === stepId);
  return {
    index: Math.max(index + 1, 1),
    total: ONBOARDING_STEPS.length,
  };
}

function plural(count: number, singular: string) {
  return count === 1 ? singular : `${singular}s`;
}
