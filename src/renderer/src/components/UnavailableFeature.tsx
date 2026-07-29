import { ArrowLeft, LockKeyhole } from "lucide-react";
import type { Feature } from "../types";

interface UnavailableFeatureProps {
  feature: Feature;
  onBack: () => void;
}

export function UnavailableFeature({
  feature,
  onBack
}: UnavailableFeatureProps) {
  return (
    <section className="unavailable-state">
      <LockKeyhole aria-hidden="true" />
      <p className="eyebrow">FEATURE UNAVAILABLE</p>
      <h1>{feature.label}</h1>
      <p>{`To be built in Phase ${String(feature.phase).padStart(2, "0")}: ${feature.phaseName}.`}</p>
      <button className="secondary-button" type="button" onClick={onBack}>
        <ArrowLeft aria-hidden="true" />
        System overview
      </button>
    </section>
  );
}
