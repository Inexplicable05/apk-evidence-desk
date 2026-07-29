import {
  AlertCircle,
  CheckCircle2,
  CircleDashed,
  LockKeyhole
} from "lucide-react";
import type { ReadinessStatus } from "../types";

interface StatusMarkProps {
  status: ReadinessStatus;
}

export function StatusMark({ status }: StatusMarkProps) {
  if (status === "ready") {
    return <CheckCircle2 aria-label="Ready" className="status-icon ready" />;
  }

  if (status === "warning") {
    return <AlertCircle aria-label="Warning" className="status-icon warning" />;
  }

  if (status === "blocked") {
    return <LockKeyhole aria-label="Blocked" className="status-icon blocked" />;
  }

  return (
    <CircleDashed
      aria-label="Not checked"
      className="status-icon not-checked"
    />
  );
}
