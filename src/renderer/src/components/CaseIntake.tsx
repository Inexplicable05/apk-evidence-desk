import {
  AlertTriangle,
  CheckCircle2,
  FileArchive,
  FilePlus2,
  LoaderCircle,
  ShieldCheck,
  Trash2,
  X
} from "lucide-react";
import { FormEvent, useEffect, useMemo, useState } from "react";
import { cancelIntake, getIntake, startIntake } from "../api";
import type { IntakeJob, SelectedFile } from "../types";

interface CaseIntakeProps {
  apiBaseUrl: string | null;
  serviceError: string | null;
  onCancel: () => void;
  onCompleted: (caseId: string) => void;
}

interface SupportingFile extends SelectedFile {
  sourceDescription: string;
}

const terminalStatuses = new Set([
  "completed",
  "failed",
  "cancelled",
  "duplicate"
]);

function formatBytes(bytes: number): string {
  if (bytes < 1024 * 1024) {
    return `${Math.max(1, Math.round(bytes / 1024))} KB`;
  }
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

export function CaseIntake({
  apiBaseUrl,
  serviceError,
  onCancel,
  onCompleted
}: CaseIntakeProps) {
  const [apk, setApk] = useState<SelectedFile | null>(null);
  const [attachments, setAttachments] = useState<SupportingFile[]>([]);
  const [job, setJob] = useState<IntakeJob | null>(null);
  const [formError, setFormError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const timezone = useMemo(
    () => Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC",
    []
  );
  const busy = Boolean(
    job && !terminalStatuses.has(job.status)
  );

  useEffect(() => {
    if (!apiBaseUrl || !job || terminalStatuses.has(job.status)) {
      return;
    }
    const timer = window.setTimeout(async () => {
      try {
        setJob(await getIntake(apiBaseUrl, job.id));
      } catch (error) {
        setFormError(
          error instanceof Error
            ? error.message
            : "Intake status could not be refreshed."
        );
      }
    }, 450);
    return () => window.clearTimeout(timer);
  }, [apiBaseUrl, job]);

  async function chooseApk() {
    const selected = await window.apkAnalysis.selectApk();
    if (selected) {
      setApk(selected);
      setFormError(null);
    }
  }

  async function chooseAttachments() {
    const selected = await window.apkAnalysis.selectSupportingEvidence();
    setAttachments((current) => {
      const paths = new Set(current.map((file) => file.path.toLowerCase()));
      return [
        ...current,
        ...selected
          .filter((file) => !paths.has(file.path.toLowerCase()))
          .slice(0, Math.max(0, 20 - current.length))
          .map((file) => ({ ...file, sourceDescription: "" }))
      ];
    });
  }

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!apiBaseUrl) {
      setFormError("The local service is unavailable.");
      return;
    }
    if (!apk) {
      setFormError("Select the APK evidence file before starting intake.");
      return;
    }
    if (attachments.some((file) => !file.sourceDescription.trim())) {
      setFormError("Describe the source of every supporting evidence file.");
      return;
    }

    const values = new FormData(event.currentTarget);
    setSubmitting(true);
    setFormError(null);
    try {
      setJob(
        await startIntake(apiBaseUrl, {
          case_number: String(values.get("caseNumber")).trim(),
          title: String(values.get("title")).trim(),
          officer_name: String(values.get("officerName")).trim(),
          agency_unit: String(values.get("agencyUnit")).trim() || null,
          source_description: String(values.get("sourceDescription")).trim(),
          case_notes: String(values.get("caseNotes")).trim() || null,
          legal_authorization:
            String(values.get("legalAuthorization")).trim() || null,
          collection_timezone: timezone,
          apk_path: apk.path,
          attachments: attachments.map((file) => ({
            path: file.path,
            source_description: file.sourceDescription.trim()
          }))
        })
      );
    } catch (error) {
      setFormError(
        error instanceof Error ? error.message : "APK intake could not start."
      );
    } finally {
      setSubmitting(false);
    }
  }

  async function stopIntake() {
    if (apiBaseUrl && job) {
      setJob(await cancelIntake(apiBaseUrl, job.id));
    }
  }

  if (job?.status === "completed" && job.result) {
    return (
      <section className="intake-result" aria-live="polite">
        <CheckCircle2 />
        <p className="eyebrow">Evidence preserved</p>
        <h1>Case {job.result.case_number} is ready</h1>
        <p>
          The original APK was copied without execution and verified by
          SHA-256.
        </p>
        <code>{job.result.sha256}</code>
        <button
          className="primary-button"
          onClick={() => onCompleted(job.result!.case_id)}
        >
          Open case
        </button>
      </section>
    );
  }

  return (
    <form className="intake-page" onSubmit={submit}>
      <header className="page-header intake-header">
        <div>
          <p className="eyebrow">Evidence intake</p>
          <h1>New case</h1>
          <p>
            Record provenance and preserve an APK without opening or executing
            it.
          </p>
        </div>
        <div className="workspace-header-actions">
          <button
            className="secondary-button"
            type="button"
            onClick={onCancel}
            disabled={busy}
          >
            <X />
            Cancel
          </button>
          <button
            className="primary-button"
            type="submit"
            disabled={busy || submitting || !apiBaseUrl}
          >
            {busy || submitting ? <LoaderCircle className="spin" /> : <ShieldCheck />}
            Preserve evidence
          </button>
        </div>
      </header>

      {(formError || serviceError || job?.status === "failed") && (
        <div className="case-error intake-error" role="alert">
          <AlertTriangle />
          <span>{formError || job?.message || serviceError}</span>
        </div>
      )}

      {job?.status === "duplicate" && (
        <div className="intake-warning" role="alert">
          <AlertTriangle />
          <div>
            <strong>Duplicate evidence detected</strong>
            <p>{job.message}</p>
          </div>
          {job.existing_case_id && (
            <button
              className="secondary-button"
              type="button"
              onClick={() => onCompleted(job.existing_case_id!)}
            >
              Open existing case
            </button>
          )}
        </div>
      )}

      {job && !terminalStatuses.has(job.status) && (
        <section className="intake-progress" aria-live="polite">
          <div>
            <LoaderCircle className="spin" />
            <strong>{job.message}</strong>
            <span>{job.progress}%</span>
          </div>
          <progress max="100" value={job.progress} />
          <button className="secondary-button" type="button" onClick={stopIntake}>
            Cancel intake
          </button>
        </section>
      )}

      <div className="intake-grid">
        <section className="intake-section">
          <div className="section-heading">
            <div>
              <span>Case record</span>
              <h2>Investigation details</h2>
            </div>
          </div>
          <div className="form-grid">
            <label>
              Case number
              <input name="caseNumber" required maxLength={100} disabled={busy} />
            </label>
            <label>
              Case title
              <input name="title" required maxLength={200} disabled={busy} />
            </label>
            <label>
              Collecting officer
              <input name="officerName" required maxLength={150} disabled={busy} />
            </label>
            <label>
              Agency or unit
              <input name="agencyUnit" maxLength={200} disabled={busy} />
            </label>
            <label className="form-span">
              APK source and collection method
              <textarea
                name="sourceDescription"
                required
                maxLength={1000}
                rows={3}
                disabled={busy}
              />
            </label>
            <label className="form-span">
              Legal authority or reference
              <input name="legalAuthorization" maxLength={1000} disabled={busy} />
            </label>
            <label className="form-span">
              Case notes
              <textarea name="caseNotes" maxLength={4000} rows={3} disabled={busy} />
            </label>
          </div>
        </section>

        <section className="intake-section">
          <div className="section-heading">
            <div>
              <span>Primary evidence</span>
              <h2>APK file</h2>
            </div>
            <button
              className="secondary-button"
              type="button"
              onClick={chooseApk}
              disabled={busy}
            >
              <FileArchive />
              Select APK
            </button>
          </div>
          {apk ? (
            <div className="selected-file">
              <FileArchive />
              <div>
                <strong>{apk.name}</strong>
                <span>{formatBytes(apk.size)}</span>
                <code>{apk.path}</code>
              </div>
              <button
                className="table-icon-button"
                type="button"
                aria-label={`Remove ${apk.name}`}
                onClick={() => setApk(null)}
                disabled={busy}
              >
                <Trash2 />
              </button>
            </div>
          ) : (
            <div className="file-empty">
              <FileArchive />
              <p>No APK selected</p>
            </div>
          )}
        </section>

        <section className="intake-section">
          <div className="section-heading">
            <div>
              <span>Optional evidence</span>
              <h2>Supporting files</h2>
            </div>
            <button
              className="secondary-button"
              type="button"
              onClick={chooseAttachments}
              disabled={busy || attachments.length >= 20}
            >
              <FilePlus2 />
              Add files
            </button>
          </div>
          {attachments.length === 0 ? (
            <div className="file-empty compact">
              <p>No supporting evidence selected</p>
            </div>
          ) : (
            <div className="attachment-list">
              {attachments.map((file, index) => (
                <div className="attachment-row" key={file.path}>
                  <FilePlus2 />
                  <div>
                    <strong>{file.name}</strong>
                    <span>{formatBytes(file.size)}</span>
                    <input
                      aria-label={`Source description for ${file.name}`}
                      placeholder="Where this file came from"
                      required
                      maxLength={500}
                      value={file.sourceDescription}
                      disabled={busy}
                      onChange={(event) =>
                        setAttachments((current) =>
                          current.map((item, itemIndex) =>
                            itemIndex === index
                              ? {
                                  ...item,
                                  sourceDescription: event.target.value
                                }
                              : item
                          )
                        )
                      }
                    />
                  </div>
                  <button
                    className="table-icon-button"
                    type="button"
                    aria-label={`Remove ${file.name}`}
                    disabled={busy}
                    onClick={() =>
                      setAttachments((current) =>
                        current.filter((_, itemIndex) => itemIndex !== index)
                      )
                    }
                  >
                    <Trash2 />
                  </button>
                </div>
              ))}
            </div>
          )}
        </section>
      </div>
    </form>
  );
}
