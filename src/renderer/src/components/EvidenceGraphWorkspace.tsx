import {
  Background,
  Controls,
  Handle,
  MarkerType,
  MiniMap,
  Position,
  ReactFlow,
  type Edge,
  type Node,
  type NodeProps
} from "@xyflow/react";
import {
  AlertTriangle,
  Archive,
  ArrowUpRight,
  Database,
  Eye,
  EyeOff,
  FileCheck2,
  FileSearch,
  Fingerprint,
  FolderOpen,
  Hash,
  LoaderCircle,
  Network,
  Package,
  RadioTower,
  RefreshCw,
  Save,
  Scale,
  ShieldAlert,
  ShieldCheck,
  TriangleAlert
} from "lucide-react";
import type { LucideIcon } from "lucide-react";
import { useCallback, useEffect, useMemo, useState } from "react";
import {
  loadEvidenceGraph,
  saveGraphRelationshipReview
} from "../api";
import type {
  GraphCase,
  GraphFilters,
  GraphNodeRecord,
  GraphNodeType,
  GraphRelationship,
  GraphReviewDisposition,
  GraphWorkspace
} from "../types";

interface EvidenceGraphWorkspaceProps {
  apiBaseUrl: string | null;
  serviceError: string | null;
  initialCaseId: string | null;
  onNavigate: (path: string) => void;
  onSelectCase: (caseId: string | null) => void;
}

type EvidenceFlowNode = Node<
  { record: GraphNodeRecord },
  "evidenceGraphNode"
>;

const NODE_ICONS: Record<GraphNodeType, LucideIcon> = {
  case: FolderOpen,
  sample: Package,
  hash: Hash,
  package: Package,
  certificate: Fingerprint,
  indicator: RadioTower,
  finding: TriangleAlert,
  evidence: Database
};

const NODE_COLUMNS: Record<GraphNodeType, number> = {
  case: 0,
  sample: 250,
  hash: 500,
  package: 750,
  certificate: 750,
  indicator: 750,
  finding: 750,
  evidence: 500
};

const NODE_TYPE_LABELS: Record<GraphNodeType, string> = {
  case: "Case",
  sample: "APK sample",
  hash: "File hash",
  package: "Package",
  certificate: "Certificate",
  indicator: "Indicator",
  finding: "Finding",
  evidence: "Evidence"
};

const REVIEW_LABELS: Record<GraphReviewDisposition, string> = {
  unreviewed: "Unreviewed",
  confirmed: "Confirmed relationship",
  not_relevant: "Not relevant",
  needs_expert: "Needs expert review",
  referred: "Referred"
};

const DATE_FORMAT = new Intl.DateTimeFormat(undefined, {
  dateStyle: "medium",
  timeStyle: "short"
});

const DEFAULT_FILTERS: GraphFilters = {
  caseId: "",
  source: "all",
  confidence: "all",
  observedFrom: "",
  observedTo: "",
  includeArchived: false,
  includeSuppressed: false
};

function label(value: string): string {
  return value.replaceAll("_", " ").replace(/\b\w/g, (letter) =>
    letter.toUpperCase()
  );
}

function EvidenceGraphNode({
  data,
  selected
}: NodeProps<EvidenceFlowNode>) {
  const record = data.record;
  const Icon = NODE_ICONS[record.node_type];
  return (
    <div
      className={`evidence-graph-node ${record.node_type}${
        selected ? " selected" : ""
      }`}
    >
      <Handle type="target" position={Position.Left} />
      <div className="evidence-node-icon">
        <Icon aria-hidden="true" />
      </div>
      <div>
        <span>{NODE_TYPE_LABELS[record.node_type]}</span>
        <strong title={record.label}>{record.label}</strong>
        {record.secondary_label && <small>{record.secondary_label}</small>}
      </div>
      {record.redacted && <EyeOff aria-label="Sensitive value redacted" />}
      <Handle type="source" position={Position.Right} />
    </div>
  );
}

const NODE_TYPES = { evidenceGraphNode: EvidenceGraphNode };

function flowElements(workspace: GraphWorkspace): {
  nodes: EvidenceFlowNode[];
  edges: Edge[];
} {
  const laneCounts = new Map<GraphNodeType, number>();
  const nodes: EvidenceFlowNode[] = workspace.nodes.map((record) => {
    const laneIndex = laneCounts.get(record.node_type) ?? 0;
    laneCounts.set(record.node_type, laneIndex + 1);
    const laneOffset =
      record.node_type === "certificate" ||
      record.node_type === "indicator" ||
      record.node_type === "finding" ||
      record.node_type === "package"
        ? ["package", "certificate", "indicator", "finding"].indexOf(
            record.node_type
          ) * 26
        : 0;
    return {
      id: record.id,
      type: "evidenceGraphNode",
      position: {
        x: NODE_COLUMNS[record.node_type],
        y: laneIndex * 112 + laneOffset
      },
      data: { record },
      draggable: true
    };
  });
  const edges: Edge[] = workspace.relationships.map((relationship) => ({
    id: relationship.id,
    source: relationship.source_node_id,
    target: relationship.target_node_id,
    label: label(relationship.relationship_type),
    type: "smoothstep",
    markerEnd: {
      type: MarkerType.ArrowClosed,
      color: relationship.suppressed
        ? "#bd3345"
        : relationship.relationship_class === "observed"
          ? "#087f8c"
          : "#9b6700"
    },
    style: {
      stroke: relationship.suppressed
        ? "#bd3345"
        : relationship.relationship_class === "observed"
          ? "#087f8c"
          : "#9b6700",
      strokeWidth: relationship.confidence === "high" ? 2.4 : 1.8,
      strokeDasharray:
        relationship.relationship_class === "inferred" ? "7 5" : undefined
    },
    labelStyle: {
      fill: "#24333d",
      fontSize: 10,
      fontWeight: 700
    },
    labelBgStyle: {
      fill: "#fbf8f7",
      fillOpacity: 0.92
    },
    data: { relationship }
  }));
  return { nodes, edges };
}

function GraphFiltersBar({
  filters,
  cases,
  loading,
  onChange,
  onRefresh
}: {
  filters: GraphFilters;
  cases: GraphCase[];
  loading: boolean;
  onChange: (filters: GraphFilters) => void;
  onRefresh: () => void;
}) {
  const update = <Key extends keyof GraphFilters>(
    key: Key,
    value: GraphFilters[Key]
  ) => onChange({ ...filters, [key]: value });

  return (
    <section className="graph-filter-bar" aria-label="Evidence graph filters">
      <label>
        <span>Case scope</span>
        <select
          value={filters.caseId}
          onChange={(event) => update("caseId", event.target.value)}
        >
          <option value="">All active cases</option>
          {cases.map((item) => (
            <option key={item.id} value={item.id}>
              {item.case_number}
              {item.case_status === "archived" ? " (Archived)" : ""}
            </option>
          ))}
        </select>
      </label>
      <label>
        <span>Evidence source</span>
        <select
          value={filters.source}
          onChange={(event) =>
            update("source", event.target.value as GraphFilters["source"])
          }
        >
          <option value="all">All sources</option>
          <option value="case">Case and intake</option>
          <option value="static">Static analysis</option>
          <option value="dynamic">Automated runtime</option>
          <option value="guided">Guided runtime</option>
        </select>
      </label>
      <label>
        <span>Confidence</span>
        <select
          value={filters.confidence}
          onChange={(event) =>
            update(
              "confidence",
              event.target.value as GraphFilters["confidence"]
            )
          }
        >
          <option value="all">All confidence</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
        </select>
      </label>
      <label>
        <span>From</span>
        <input
          type="date"
          value={filters.observedFrom}
          onChange={(event) => update("observedFrom", event.target.value)}
        />
      </label>
      <label>
        <span>To</span>
        <input
          type="date"
          value={filters.observedTo}
          onChange={(event) => update("observedTo", event.target.value)}
        />
      </label>
      <div className="graph-filter-toggles">
        <label>
          <input
            type="checkbox"
            checked={filters.includeArchived}
            onChange={(event) =>
              update("includeArchived", event.target.checked)
            }
          />
          <Archive aria-hidden="true" />
          Archived
        </label>
        <label>
          <input
            type="checkbox"
            checked={filters.includeSuppressed}
            onChange={(event) =>
              update("includeSuppressed", event.target.checked)
            }
          />
          <Eye aria-hidden="true" />
          Suppressed
        </label>
      </div>
      <button
        className="icon-button graph-refresh"
        type="button"
        title="Refresh graph"
        aria-label="Refresh evidence graph"
        disabled={loading}
        onClick={onRefresh}
      >
        <RefreshCw className={loading ? "spin" : ""} aria-hidden="true" />
      </button>
    </section>
  );
}

function NodeDetail({
  node,
  onNavigate
}: {
  node: GraphNodeRecord;
  onNavigate: (path: string) => void;
}) {
  const route =
    typeof node.metadata.route === "string" ? node.metadata.route : null;
  const localPath =
    typeof node.metadata.local_path === "string"
      ? node.metadata.local_path
      : null;
  const facts = [
    ["Case", node.metadata.case_number],
    ["Source", node.metadata.source_kind],
    ["Category", node.metadata.category],
    ["Confidence", node.metadata.confidence],
    ["SHA-256", node.metadata.sha256],
    ["Artifact", node.metadata.artifact_type]
  ].filter((item): item is [string, string] => typeof item[1] === "string");

  return (
    <aside className="graph-detail-panel">
      <header>
        <span>{NODE_TYPE_LABELS[node.node_type]}</span>
        <h2>{node.label}</h2>
        {node.secondary_label && <p>{node.secondary_label}</p>}
      </header>
      {node.redacted && (
        <div className="graph-redaction-notice">
          <EyeOff aria-hidden="true" />
          <span>Sensitive value withheld; fingerprint correlation only.</span>
        </div>
      )}
      {facts.length > 0 && (
        <dl className="graph-node-facts">
          {facts.map(([factLabel, value]) => (
            <div key={factLabel}>
              <dt>{factLabel}</dt>
              <dd title={value}>{value}</dd>
            </div>
          ))}
        </dl>
      )}
      <div className="graph-detail-actions">
        {route && (
          <button
            className="secondary-button"
            type="button"
            onClick={() => onNavigate(route)}
          >
            <ArrowUpRight aria-hidden="true" />
            Open record
          </button>
        )}
        {localPath && (
          <>
            <button
              className="icon-button"
              type="button"
              title="Open preserved artifact"
              aria-label="Open preserved graph artifact"
              onClick={() => void window.apkAnalysis.openReportFile(localPath)}
            >
              <FileSearch aria-hidden="true" />
            </button>
            <button
              className="icon-button"
              type="button"
              title="Show artifact in folder"
              aria-label="Show graph artifact in folder"
              onClick={() => void window.apkAnalysis.showReportFile(localPath)}
            >
              <FolderOpen aria-hidden="true" />
            </button>
          </>
        )}
      </div>
    </aside>
  );
}

function RelationshipDetail({
  relationship,
  nodes,
  cases,
  saving,
  onNavigate,
  onSave
}: {
  relationship: GraphRelationship;
  nodes: Map<string, GraphNodeRecord>;
  cases: GraphCase[];
  saving: boolean;
  onNavigate: (path: string) => void;
  onSave: (
    relationshipId: string,
    caseId: string,
    disposition: GraphReviewDisposition,
    note: string | null
  ) => Promise<void>;
}) {
  const sourceNode = nodes.get(relationship.source_node_id);
  const targetNode = nodes.get(relationship.target_node_id);
  const supportedCaseIds = Array.from(
    new Set(
      relationship.sources
        .map((source) => source.detail.case_id)
        .filter((value): value is string => typeof value === "string")
    )
  );
  const supportedCases = cases.filter((item) =>
    supportedCaseIds.includes(item.id)
  );
  const [caseId, setCaseId] = useState(supportedCases[0]?.id ?? "");
  const currentReview =
    relationship.reviews.find((review) => review.case_id === caseId) ?? null;
  const [disposition, setDisposition] =
    useState<GraphReviewDisposition>("unreviewed");
  const [note, setNote] = useState("");

  useEffect(() => {
    const nextCaseId = supportedCases.some((item) => item.id === caseId)
      ? caseId
      : supportedCases[0]?.id ?? "";
    setCaseId(nextCaseId);
  }, [caseId, relationship.id, supportedCases]);

  useEffect(() => {
    const review =
      relationship.reviews.find((item) => item.case_id === caseId) ?? null;
    setDisposition(review?.disposition ?? "unreviewed");
    setNote(review?.note ?? "");
  }, [caseId, relationship]);

  const selectedCase = supportedCases.find((item) => item.id === caseId);
  return (
    <aside className="graph-detail-panel relationship-detail">
      <header>
        <div className="graph-relationship-badges">
          <span className={relationship.relationship_class}>
            {relationship.relationship_class === "observed"
              ? "Observed link"
              : "Inferred correlation"}
          </span>
          <span className={`confidence ${relationship.confidence}`}>
            {relationship.confidence} confidence
          </span>
        </div>
        <h2>{label(relationship.relationship_type)}</h2>
        <p>
          {sourceNode?.label ?? "Source"} <span aria-hidden="true">→</span>{" "}
          {targetNode?.label ?? "Target"}
        </p>
      </header>

      <div className="graph-basis">
        <Scale aria-hidden="true" />
        <div>
          <strong>Evidence basis</strong>
          <p>{relationship.basis}</p>
        </div>
      </div>
      {relationship.suppressed && (
        <div className="graph-suppression">
          <ShieldAlert aria-hidden="true" />
          <div>
            <strong>Suppressed correlation</strong>
            <p>{relationship.suppression_reason}</p>
          </div>
        </div>
      )}

      <section className="graph-provenance">
        <div className="graph-detail-heading">
          <div>
            <span>Reproducible sources</span>
            <h3>Preserved evidence</h3>
          </div>
          <strong>{relationship.sources.length}</strong>
        </div>
        <div className="graph-source-list">
          {relationship.sources.map((source) => (
            <article key={source.id}>
              <FileCheck2 aria-hidden="true" />
              <div>
                <strong>{source.evidence_label}</strong>
                <span>
                  {label(source.source_family)} |{" "}
                  {DATE_FORMAT.format(new Date(source.occurred_at))}
                </span>
                <code title={source.source_record_id}>
                  {source.source_record_id}
                </code>
              </div>
              {source.local_path && (
                <div className="graph-source-actions">
                  <button
                    className="icon-button"
                    type="button"
                    title="Open source artifact"
                    aria-label={`Open ${source.evidence_label}`}
                    onClick={() =>
                      void window.apkAnalysis.openReportFile(source.local_path!)
                    }
                  >
                    <FileSearch aria-hidden="true" />
                  </button>
                  <button
                    className="icon-button"
                    type="button"
                    title="Show source in folder"
                    aria-label={`Show ${source.evidence_label} in folder`}
                    onClick={() =>
                      void window.apkAnalysis.showReportFile(source.local_path!)
                    }
                  >
                    <FolderOpen aria-hidden="true" />
                  </button>
                </div>
              )}
            </article>
          ))}
        </div>
      </section>

      <div className="graph-detail-actions">
        {[sourceNode, targetNode].map((node) => {
          const route =
            typeof node?.metadata.route === "string"
              ? node.metadata.route
              : null;
          return route ? (
            <button
              key={node!.id}
              className="secondary-button"
              type="button"
              onClick={() => onNavigate(route)}
            >
              <ArrowUpRight aria-hidden="true" />
              Open {NODE_TYPE_LABELS[node!.node_type].toLowerCase()}
            </button>
          ) : null;
        })}
      </div>

      {supportedCases.length > 0 && (
        <form
          className="graph-review-form"
          onSubmit={(event) => {
            event.preventDefault();
            if (caseId) {
              void onSave(
                relationship.id,
                caseId,
                disposition,
                note.trim() || null
              );
            }
          }}
        >
          <div className="graph-detail-heading">
            <div>
              <span>Separate from source evidence</span>
              <h3>Officer review</h3>
            </div>
            <ShieldCheck aria-hidden="true" />
          </div>
          <label>
            <span>Case context</span>
            <select
              value={caseId}
              onChange={(event) => setCaseId(event.target.value)}
            >
              {supportedCases.map((item) => (
                <option key={item.id} value={item.id}>
                  {item.case_number}
                </option>
              ))}
            </select>
          </label>
          <label>
            <span>Disposition</span>
            <select
              value={disposition}
              disabled={selectedCase?.case_status === "archived"}
              onChange={(event) =>
                setDisposition(
                  event.target.value as GraphReviewDisposition
                )
              }
            >
              {Object.entries(REVIEW_LABELS).map(([value, text]) => (
                <option key={value} value={value}>
                  {text}
                </option>
              ))}
            </select>
          </label>
          <label>
            <span>Review note</span>
            <textarea
              value={note}
              maxLength={2000}
              disabled={selectedCase?.case_status === "archived"}
              placeholder="Record verification, relevance, or lawful next step."
              onChange={(event) => setNote(event.target.value)}
            />
          </label>
          {selectedCase?.case_status === "archived" && (
            <div className="graph-review-locked">
              <Archive aria-hidden="true" />
              Archived cases are read-only.
            </div>
          )}
          <div className="graph-review-footer">
            <span>
              {currentReview
                ? `Saved ${DATE_FORMAT.format(new Date(currentReview.updated_at))}`
                : "Not reviewed in this case"}
            </span>
            <button
              className="primary-button"
              type="submit"
              disabled={saving || selectedCase?.case_status === "archived"}
            >
              {saving ? (
                <LoaderCircle className="spin" aria-hidden="true" />
              ) : (
                <Save aria-hidden="true" />
              )}
              Save review
            </button>
          </div>
        </form>
      )}
    </aside>
  );
}

export function EvidenceGraphWorkspace({
  apiBaseUrl,
  serviceError,
  initialCaseId,
  onNavigate,
  onSelectCase
}: EvidenceGraphWorkspaceProps) {
  const [filters, setFilters] = useState<GraphFilters>({
    ...DEFAULT_FILTERS,
    caseId: initialCaseId ?? ""
  });
  const [workspace, setWorkspace] = useState<GraphWorkspace | null>(null);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const [selectedRelationshipId, setSelectedRelationshipId] =
    useState<string | null>(null);
  const [refreshKey, setRefreshKey] = useState(0);

  useEffect(() => {
    setFilters((current) => ({
      ...current,
      caseId: initialCaseId ?? ""
    }));
  }, [initialCaseId]);

  const reload = useCallback(async () => {
    if (!apiBaseUrl) {
      setLoading(false);
      return;
    }
    const controller = new AbortController();
    setLoading(true);
    setError(null);
    try {
      const result = await loadEvidenceGraph(
        apiBaseUrl,
        filters,
        controller.signal
      );
      setWorkspace(result);
      setSelectedRelationshipId((current) =>
        current &&
        result.relationships.some((relationship) => relationship.id === current)
          ? current
          : result.relationships.find(
                (relationship) =>
                  relationship.relationship_class === "inferred"
              )?.id ??
              result.relationships[0]?.id ??
              null
      );
      setSelectedNodeId((current) =>
        current && result.nodes.some((node) => node.id === current)
          ? current
          : null
      );
    } catch (loadError) {
      if ((loadError as Error).name !== "AbortError") {
        setError(
          loadError instanceof Error
            ? loadError.message
            : "The evidence graph could not be loaded."
        );
      }
    } finally {
      setLoading(false);
    }
    return () => controller.abort();
  }, [apiBaseUrl, filters, refreshKey]);

  useEffect(() => {
    void reload();
  }, [reload]);

  const updateFilters = (next: GraphFilters) => {
    setFilters(next);
    if (next.caseId !== filters.caseId) {
      onSelectCase(next.caseId || null);
    }
  };

  const elements = useMemo(
    () => (workspace ? flowElements(workspace) : { nodes: [], edges: [] }),
    [workspace]
  );
  const nodesById = useMemo(
    () =>
      new Map(
        (workspace?.nodes ?? []).map((node) => [node.id, node] as const)
      ),
    [workspace]
  );
  const selectedRelationship =
    workspace?.relationships.find(
      (relationship) => relationship.id === selectedRelationshipId
    ) ?? null;
  const selectedNode =
    workspace?.nodes.find((node) => node.id === selectedNodeId) ?? null;

  const saveReview = async (
    relationshipId: string,
    caseId: string,
    disposition: GraphReviewDisposition,
    note: string | null
  ) => {
    if (!apiBaseUrl) return;
    setSaving(true);
    setError(null);
    try {
      const review = await saveGraphRelationshipReview(
        apiBaseUrl,
        relationshipId,
        caseId,
        disposition,
        note
      );
      setWorkspace((current) =>
        current
          ? {
              ...current,
              relationships: current.relationships.map((relationship) =>
                relationship.id === relationshipId
                  ? {
                      ...relationship,
                      reviews: [
                        ...relationship.reviews.filter(
                          (item) => item.case_id !== caseId
                        ),
                        review
                      ]
                    }
                  : relationship
              )
            }
          : current
      );
    } catch (saveError) {
      setError(
        saveError instanceof Error
          ? saveError.message
          : "The relationship review could not be saved."
      );
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="evidence-graph-page">
      <header className="page-header graph-page-header">
        <div>
          <p className="eyebrow">EVIDENCE CORRELATION</p>
          <h1>Evidence graph</h1>
          <p className="page-summary">
            Explainable links across preserved APK evidence
          </p>
        </div>
        <div className="graph-legend" aria-label="Relationship legend">
          <span className="observed">Observed</span>
          <span className="inferred">Inferred</span>
        </div>
      </header>

      {(serviceError || error) && (
        <div className="case-error" role="alert">
          <AlertTriangle aria-hidden="true" />
          <span>{error ?? serviceError}</span>
        </div>
      )}

      <GraphFiltersBar
        filters={filters}
        cases={workspace?.cases ?? []}
        loading={loading}
        onChange={updateFilters}
        onRefresh={() => setRefreshKey((value) => value + 1)}
      />

      <section className="graph-summary" aria-label="Graph totals">
        <div>
          <span>Nodes</span>
          <strong>{workspace?.summary.node_count ?? 0}</strong>
        </div>
        <div>
          <span>Observed links</span>
          <strong>{workspace?.summary.observed_count ?? 0}</strong>
        </div>
        <div>
          <span>Inferred links</span>
          <strong>{workspace?.summary.inferred_count ?? 0}</strong>
        </div>
        <div>
          <span>Suppressed</span>
          <strong>{workspace?.summary.suppressed_count ?? 0}</strong>
        </div>
      </section>

      {workspace && (
        <section className="graph-attribution-guardrail">
          <ShieldAlert aria-hidden="true" />
          <div>
            <strong>Investigative correlation, not identity proof</strong>
            <p>{workspace.guardrail}</p>
          </div>
        </section>
      )}

      {loading && !workspace ? (
        <div className="workspace-loading">
          <LoaderCircle className="spin" aria-hidden="true" />
          <span>Building evidence relationships...</span>
        </div>
      ) : workspace && workspace.relationships.length === 0 ? (
        <section className="graph-empty">
          <Network aria-hidden="true" />
          <h2>No relationships in this scope</h2>
          <p>Completed analysis evidence will appear here when available.</p>
        </section>
      ) : workspace ? (
        <div className="graph-workspace">
          <section className="graph-canvas" aria-label="Evidence relationship graph">
            <ReactFlow
              key={`${workspace.generated_at}-${filters.caseId}-${filters.source}-${filters.confidence}`}
              nodes={elements.nodes}
              edges={elements.edges}
              nodeTypes={NODE_TYPES}
              nodesConnectable={false}
              elementsSelectable
              defaultViewport={{ x: 28, y: 24, zoom: 0.72 }}
              minZoom={0.2}
              maxZoom={1.8}
              onlyRenderVisibleElements
              onNodeClick={(_, node) => {
                setSelectedNodeId(node.id);
                setSelectedRelationshipId(null);
              }}
              onEdgeClick={(_, edge) => {
                setSelectedRelationshipId(edge.id);
                setSelectedNodeId(null);
              }}
            >
              <Background color="#cad5d9" gap={24} size={1} />
              <MiniMap
                pannable
                zoomable
                nodeColor={(node) => {
                  const record = (node.data as { record: GraphNodeRecord }).record;
                  if (record.node_type === "case") return "#1b6f8d";
                  if (record.node_type === "sample") return "#17a4bd";
                  if (record.node_type === "finding") return "#c74d56";
                  if (record.node_type === "evidence") return "#738189";
                  return "#6274b7";
                }}
              />
              <Controls showInteractive={false} />
            </ReactFlow>
          </section>
          {selectedRelationship ? (
            <RelationshipDetail
              key={selectedRelationship.id}
              relationship={selectedRelationship}
              nodes={nodesById}
              cases={workspace.cases}
              saving={saving}
              onNavigate={onNavigate}
              onSave={saveReview}
            />
          ) : selectedNode ? (
            <NodeDetail node={selectedNode} onNavigate={onNavigate} />
          ) : (
            <aside className="graph-detail-panel graph-selection-empty">
              <Network aria-hidden="true" />
              <h2>No relationship selected</h2>
            </aside>
          )}
        </div>
      ) : null}
    </div>
  );
}
