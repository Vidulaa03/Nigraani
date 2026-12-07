"use client";

import { FileSearch } from "lucide-react";
import { EmptyState } from "@/components/cards/EmptyState";
import { SeverityBadge } from "@/components/badges/SeverityBadge";
import { InvestigationTrail } from "@/lib/types";
import { GeminiInvestigationPanel } from "./GeminiInvestigationPanel";

interface InvestigationReportPanelProps {
  trail: InvestigationTrail;
}

export function InvestigationReportPanel({
  trail,
}: InvestigationReportPanelProps) {
  return (
    <section
      className="space-y-4 border border-[#D5EAE5] bg-[#F2FBF9] rounded-sm p-4 sm:p-5 shadow-sm"
      aria-labelledby="investigation-report-title"
    >
      <div className="flex items-start gap-3 border-b border-[#D5EAE5] pb-4">
        <span className="flex h-9 w-9 shrink-0 items-center justify-center border border-[#D5EAE5] bg-white rounded-sm text-[#2EAF7D]">
          <FileSearch className="h-4 w-4" />
        </span>
        <div>
          <h3
            id="investigation-report-title"
            className="text-sm font-bold uppercase tracking-wide text-[#02353C]"
          >
            LLM Investigation Report
          </h3>
          <p className="mt-1 text-xs leading-5 text-[#486966]">
            Generate a Gemini report from each saved detection and its linked
            event evidence.
          </p>
        </div>
      </div>

      <p
        className="border border-amber-300 bg-amber-50 rounded-sm px-3 py-2.5 text-xs leading-5 text-amber-950"
        role="note"
      >
        Requesting a report sends bounded, sanitized incident evidence,
        including source IP and endpoint metadata, to the configured Google
        Gemini model. Do not use real personal data or credentials.
      </p>

      {trail.detections.length === 0 ? (
        <EmptyState
          title="No detections to investigate"
          message="A Gemini report can be generated after a saved security detection is linked to this event."
          icon={FileSearch}
          className="bg-white"
        />
      ) : (
        <div className="space-y-3">
          {trail.detections.map((detection) => (
            <article
              key={detection.detection_id}
              className="border border-[#D5EAE5] bg-white rounded-sm p-3"
            >
              <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
                <div>
                  <p className="text-xs font-semibold text-[#02353C]">
                    {detection.attack_type}
                  </p>
                  <p className="mt-1 text-[11px] text-[#486966]">
                    Detection #{detection.detection_id} · {detection.detector}
                  </p>
                </div>
                <SeverityBadge
                  band={detection.severity_band}
                  score={detection.severity}
                />
              </div>
              <GeminiInvestigationPanel
                detectionId={detection.detection_id}
              />
            </article>
          ))}
        </div>
      )}
    </section>
  );
}
