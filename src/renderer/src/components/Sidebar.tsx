import {
  Activity,
  Cloud,
  FilePlus2,
  FileSearch2,
  FileText,
  FolderKanban,
  LockKeyhole,
  Network,
  RadioTower,
  ScanSearch,
  Settings,
  ShieldCheck,
  TriangleAlert
} from "lucide-react";
import type { LucideIcon } from "lucide-react";
import { features } from "../featureRegistry";

interface SidebarProps {
  currentPath: string;
  onNavigate: (path: string) => void;
}

const icons: Record<string, LucideIcon> = {
  overview: Activity,
  cases: FolderKanban,
  "new-case": FilePlus2,
  "static-analysis": ScanSearch,
  findings: TriangleAlert,
  indicators: RadioTower,
  reports: FileText,
  sandbox: ShieldCheck,
  "evidence-graph": Network,
  sync: Cloud,
  settings: Settings
};

export function Sidebar({ currentPath, onNavigate }: SidebarProps) {
  return (
    <aside className="sidebar">
      <div className="brand">
        <div className="brand-mark" aria-hidden="true">
          <FileSearch2 />
        </div>
        <div>
          <strong>APK Evidence Desk</strong>
          <span>Local investigation workspace</span>
        </div>
      </div>

      <nav aria-label="Primary navigation">
        {features.map((feature) => {
          const Icon = icons[feature.id];
          const isActive =
            currentPath === feature.route ||
            (feature.id === "cases" && currentPath.startsWith("/cases/")) ||
            (feature.id === "static-analysis" &&
              currentPath.startsWith("/static-analysis/"));
          return (
            <button
              className={`nav-item${isActive ? " active" : ""}`}
              key={feature.id}
              onClick={() => onNavigate(feature.route)}
              type="button"
              aria-current={isActive ? "page" : undefined}
            >
              <Icon aria-hidden="true" />
              <span>{feature.label}</span>
              {!feature.available && (
                <LockKeyhole
                  aria-label={`Available in Phase ${feature.phase}`}
                  className="nav-lock"
                />
              )}
            </button>
          );
        })}
      </nav>

      <div className="sidebar-foot">
        <ShieldCheck aria-hidden="true" />
        <span>Local-only mode</span>
      </div>
    </aside>
  );
}
