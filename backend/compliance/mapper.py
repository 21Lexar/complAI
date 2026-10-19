"""Compliance Mapper module for Compl-AI.

Separates policy (controls.json) from mechanism (mapping logic) (SSD Week 4).
Performs defensive input validation on policy catalogue (SSD Weeks 5-6, SR-12).
Maps normalized scanner findings to PISF 2026 controls (PRD FR-12).
"""

from __future__ import annotations

import fnmatch
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Union

from backend.api.schemas import Control, ExcludedControl, Finding


DEFAULT_CONTROLS_PATH = Path(__file__).parent / "controls.json"


class CompliancePolicyError(Exception):
    """Raised when the compliance policy file is malformed or invalid."""


@dataclass
class MappingResult:
    """Outcome of mapping findings to controls."""

    control_findings: Dict[str, List[Finding]] = field(default_factory=dict)
    unmapped_findings: List[Finding] = field(default_factory=list)


class ComplianceMapper:
    """Loads controls policy and maps scanner findings to PISF controls."""

    def __init__(self, controls_path: Optional[Union[str, Path]] = None) -> None:
        self.controls_path = Path(controls_path) if controls_path else DEFAULT_CONTROLS_PATH
        self.controls: List[Control] = []
        self.excluded_controls: List[ExcludedControl] = []
        self.metadata: Dict[str, str] = {}
        self.load_catalogue()

    def load_catalogue(self) -> None:
        if not self.controls_path.exists():
            raise CompliancePolicyError(
                f"Compliance catalogue file not found at: {self.controls_path}"
            )

        try:
            with open(self.controls_path, "r", encoding="utf-8") as f:
                raw_data = json.load(f)
        except json.JSONDecodeError as exc:
            raise CompliancePolicyError(
                f"Failed to parse JSON in {self.controls_path}: {exc}"
            ) from exc
        except Exception as exc:
            raise CompliancePolicyError(
                f"Unexpected error reading {self.controls_path}: {exc}"
            ) from exc

        if not isinstance(raw_data, dict):
            raise CompliancePolicyError("Catalogue root must be a JSON object.")

        raw_controls = raw_data.get("controls")
        if not isinstance(raw_controls, list) or len(raw_controls) == 0:
            raise CompliancePolicyError(
                "Catalogue 'controls' field must be a non-empty list."
            )

        validated_controls: List[Control] = []
        seen_ids: set = set()
        for idx, item in enumerate(raw_controls):
            try:
                ctrl = Control.model_validate(item)
            except Exception as exc:
                raise CompliancePolicyError(
                    f"Malformed control at index {idx} in catalogue: {exc}"
                ) from exc

            if ctrl.id in seen_ids:
                raise CompliancePolicyError(f"Duplicate control ID detected: '{ctrl.id}'")
            seen_ids.add(ctrl.id)
            validated_controls.append(ctrl)

        validated_excluded: List[ExcludedControl] = []
        for idx, item in enumerate(raw_data.get("excluded_controls", [])):
            try:
                ex_ctrl = ExcludedControl.model_validate(item)
                validated_excluded.append(ex_ctrl)
            except Exception as exc:
                raise CompliancePolicyError(
                    f"Malformed excluded control at index {idx}: {exc}"
                ) from exc

        self.controls = validated_controls
        self.excluded_controls = validated_excluded
        self.metadata = {
            "framework": str(raw_data.get("framework", "PISF 2026")),
            "version": str(raw_data.get("version", "1.0.0")),
            "description": str(raw_data.get("description", "")),
        }

    def _rule_matches(self, finding: Finding, pattern: str) -> bool:
        """Determines if a finding matches a scanner rule pattern."""
        scanner_prefix = finding.scanner.value
        candidate_keys = [
            f"{scanner_prefix}:{finding.rule_id}",
            f"{scanner_prefix}:{finding.rule_id.lower()}",
            finding.rule_id,
            finding.rule_id.lower(),
        ]
        pattern_lower = pattern.lower()

        for candidate in candidate_keys:
            if candidate == pattern_lower or fnmatch.fnmatch(candidate, pattern_lower):
                return True

        return False

    def map_findings(self, findings: List[Finding]) -> MappingResult:
        result = MappingResult(
            control_findings={ctrl.id: [] for ctrl in self.controls},
            unmapped_findings=[],
        )

        for finding in findings:
            matched = False
            for control in self.controls:
                for pattern in control.related_scanner_rules:
                    if self._rule_matches(finding, pattern):
                        result.control_findings[control.id].append(finding)
                        matched = True
                        break

            if not matched:
                result.unmapped_findings.append(finding)

        return result
