export const ONBOARDING_STEPS = [
  {
    id: "simulation-intro",
    route: "/simulation",
    target: "simulation-intro",
    title: "Start with a simulation",
    body: "Public demos send small, fixed sample requests to this deployment's API. You start a run; the tour does not generate traffic automatically. Nigraani records the requests so you can trace their events.",
  },
  {
    id: "simulation-options",
    route: "/simulation",
    target: "simulation-options",
    title: "Choose a public demo",
    body: "Normal traffic is a clean baseline. Failed logins, ID enumeration, and BOLA demonstrate fixed suspicious patterns. The rate-spike control is admin-only and stays out of this tour.",
  },
  {
    id: "simulation-results",
    route: "/simulation",
    target: null,
    title: "What happened to your requests?",
    body: "Review the events and findings actually returned by this run.",
  },
  {
    id: "command-kpis",
    route: "/",
    target: "command-kpis",
    title: "Your security overview",
    body: "API Requests counts stored events. ML Windows are 30-second analysis windows; ML anomalies and rule detections are separate signals. High and Critical are severity bands, not attack confirmations.",
  },
  {
    id: "command-risk",
    route: "/",
    target: "command-posture",
    title: "Risk decisions",
    body: "The posture and distribution show each IP's latest saved ALLOW, MONITOR, THROTTLE, or BLOCK decision. These are risk outcomes; actual enforcement requires a separate integration.",
  },
  {
    id: "traffic-kpis",
    route: "/traffic",
    target: "traffic-kpis",
    title: "Understand API activity",
    body: "These aggregates summarize stored requests: clients, endpoints, methods, 4xx/5xx error rate, and average latency. They describe the recorded dataset, not a single request.",
  },
  {
    id: "traffic-events",
    route: "/traffic",
    target: "traffic-events",
    title: "Inspect individual requests",
    body: "The event feed contains individual records. Search it to see each request's endpoint, client IP, method, status, and response time.",
  },
  {
    id: "threats-summary",
    route: "/threats",
    target: "threats-summary",
    title: "Read detection summaries",
    body: "Detections are rule findings, grouped by type and severity. Bands are Critical ≥80, High ≥60, Medium ≥30, and Low below 30. A finding merits review; it is not proof of malicious intent.",
  },
  {
    id: "threats-detections",
    route: "/threats",
    target: "threats-detections",
    title: "Review the evidence",
    body: "Filter the detection register by attack type and inspect its evidence, source, and OWASP mapping to understand why a rule matched.",
  },
  {
    id: "rate-analysis",
    route: "/rate-analysis",
    target: "rate-dimensions",
    title: "Look for traffic concentration",
    body: "The active dimensions are client IP, endpoint, and user ID; API-key and tenant data are pending. The rate rule checks ≥30 requests per IP in a rolling 10 seconds. A spike is a signal to investigate, not proof of an attack.",
  },
  {
    id: "ml-behavior",
    route: "/ml",
    target: "ml-method",
    title: "Understand ML anomalies",
    body: "Isolation Forest scores per-IP windows of 30 seconds (at least 3 requests) from 0–100; scores above 50 are anomalous. An anomaly is not automatically malicious. Rule detection still works if the model is unavailable.",
  },
  {
    id: "investigation-search",
    route: "/investigate",
    target: "investigation-search",
    title: "Find an event",
    body: "Search by event ID, IP, or endpoint, then narrow results by status or HTTP method. This page searches recorded events; it does not itself decide whether traffic is malicious.",
  },
  {
    id: "investigation-trace",
    route: "/investigate",
    target: "investigation-events",
    title: "Trace and explain",
    body: "Use Trace + Report on an event to inspect its six-stage lifecycle. Gemini reports are optional, require configuration, and explain evidence rather than performing detection.",
  },
  {
    id: "alerts-notifications",
    route: "/calls",
    target: "alerts-notifications",
    title: "In-app security notifications",
    body: "The bell shows generated notifications, with unread and severity filters. Not every request or detection creates a notification; it depends on the saved risk decision.",
  },
  {
    id: "alerts-history",
    route: "/calls",
    target: "calls-history-table",
    title: "Optional voice-call alerts",
    body: "This page shows call status and history. Twilio is optional and calls depend on its configuration and alert policy. The tour never places a call.",
  },
  {
    id: "monitoring-health",
    route: "/monitoring",
    target: "monitoring-health",
    title: "Check Nigraani's health",
    body: "These cards report backend, database, analyzer, and ML availability. Healthy monitoring services do not mean API traffic is clean; security posture and system health are different.",
  },
  {
    id: "monitoring-inventory",
    route: "/monitoring",
    target: "monitoring-inventory",
    title: "Check telemetry and metrics",
    body: "The inventory counts stored events, detections, and decisions. Prometheus/Grafana observability is separate and depends on a reachable Grafana setup.",
  },
  {
    id: "completion",
    route: "/",
    target: null,
    title: "That's how Nigraani works",
    body: "Requests become telemetry, then rule and ML analysis, risk decisions, and finally dashboard findings, investigations, and optional alerts.",
  },
] as const;

export type OnboardingStepId = (typeof ONBOARDING_STEPS)[number]["id"];

export interface OnboardingCount {
  label: string;
  count: number;
}

export interface OnboardingDetection {
  attackType: string;
  severity: number;
  severityBand: string;
  riskScore: number | null;
  riskLevel: string | null;
  action: string | null;
}

export interface OnboardingSimulationSummary {
  scenario: string;
  requestCount: number;
  simulatedIp: string;
  eventCount: number | null;
  methods: OnboardingCount[];
  endpoints: OnboardingCount[];
  statuses: OnboardingCount[];
  detections: OnboardingDetection[] | null;
  mlStatus: "healthy" | "ready" | "unavailable" | "error" | "not_checked";
  anomalousWindows: number | null;
  peakMlScore: number | null;
  telemetryError: string | null;
  detectionError: string | null;
}
