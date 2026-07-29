from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Settings:
    data_directory: Path
    database_path: Path
    evidence_directory: Path
    service_version: str = "0.1.0"

    @classmethod
    def from_environment(cls) -> "Settings":
        data_directory = Path(
            os.environ.get("APK_ANALYSIS_DATA_DIR", Path.cwd() / "data")
        ).resolve()
        return cls(
            data_directory=data_directory,
            database_path=data_directory / "apk_evidence_desk.sqlite3",
            evidence_directory=data_directory / "evidence",
        )

    def ensure_directories(self) -> None:
        self.data_directory.mkdir(parents=True, exist_ok=True)
        self.evidence_directory.mkdir(parents=True, exist_ok=True)
