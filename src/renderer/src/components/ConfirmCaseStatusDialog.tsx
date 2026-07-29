import { Archive, RotateCcw, X } from "lucide-react";
import type { CaseSummary } from "../types";

interface ConfirmCaseStatusDialogProps {
  target: CaseSummary;
  busy: boolean;
  onCancel: () => void;
  onConfirm: () => void;
}

export function ConfirmCaseStatusDialog({
  target,
  busy,
  onCancel,
  onConfirm
}: ConfirmCaseStatusDialogProps) {
  const archiving = target.case_status === "active";
  const ActionIcon = archiving ? Archive : RotateCcw;

  return (
    <div className="dialog-backdrop" role="presentation">
      <section
        className="confirmation-dialog"
        role="dialog"
        aria-modal="true"
        aria-labelledby="case-status-dialog-title"
      >
        <button
          className="dialog-close"
          type="button"
          onClick={onCancel}
          disabled={busy}
          aria-label="Close confirmation"
          title="Close confirmation"
        >
          <X aria-hidden="true" />
        </button>
        <ActionIcon aria-hidden="true" />
        <h2 id="case-status-dialog-title">
          {archiving ? "Archive this case?" : "Restore this case?"}
        </h2>
        <p>
          {archiving
            ? "The case will leave the active list. Its records and evidence will remain unchanged."
            : "The case will return to the active list."}
        </p>
        <div className="dialog-actions">
          <button
            className="secondary-button"
            type="button"
            onClick={onCancel}
            disabled={busy}
          >
            Cancel
          </button>
          <button
            className="primary-button"
            type="button"
            onClick={onConfirm}
            disabled={busy}
          >
            <ActionIcon aria-hidden="true" />
            {archiving ? "Archive case" : "Restore case"}
          </button>
        </div>
      </section>
    </div>
  );
}
