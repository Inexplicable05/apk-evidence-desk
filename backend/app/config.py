from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Settings:
    data_directory: Path
    database_path: Path
    evidence_directory: Path
    sandbox_directory: Path | None = None
    service_version: str = "0.1.0"
    max_apk_bytes: int = 500 * 1024 * 1024
    max_attachment_bytes: int = 100 * 1024 * 1024
    max_total_intake_bytes: int = 1024 * 1024 * 1024
    static_analysis_timeout_seconds: int = 180
    sandbox_command_timeout_seconds: int = 10
    sandbox_boot_timeout_seconds: int = 180
    sandbox_minimum_disk_bytes: int = 20 * 1024 * 1024 * 1024
    sandbox_minimum_ram_bytes: int = 8 * 1024 * 1024 * 1024
    dynamic_run_timeout_seconds: int = 90
    dynamic_boot_timeout_seconds: int = 180
    dynamic_max_artifact_bytes: int = 512 * 1024 * 1024
    dynamic_screen_record_seconds: int = 30
    guided_session_timeout_seconds: int = 300
    guided_frame_interval_seconds: float = 1.0

    def __post_init__(self) -> None:
        if self.sandbox_directory is None:
            object.__setattr__(
                self,
                "sandbox_directory",
                self.data_directory / "sandbox",
            )

    @classmethod
    def from_environment(cls) -> "Settings":
        data_directory = Path(
            os.environ.get("APK_ANALYSIS_DATA_DIR", Path.cwd() / "data")
        ).resolve()
        return cls(
            data_directory=data_directory,
            database_path=data_directory / "apk_evidence_desk.sqlite3",
            evidence_directory=data_directory / "evidence",
            sandbox_directory=data_directory / "sandbox",
        )

    def ensure_directories(self) -> None:
        self.data_directory.mkdir(parents=True, exist_ok=True)
        self.evidence_directory.mkdir(parents=True, exist_ok=True)
        if self.sandbox_directory is not None:
            self.sandbox_directory.mkdir(parents=True, exist_ok=True)
