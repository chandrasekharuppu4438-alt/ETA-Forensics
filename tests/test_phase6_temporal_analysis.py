"""Automated Phase 6 Test Suite — Windowed Clock Offset & Temporal Boundary Analysis.

Tests every Phase 6 engine, repository, migration, edge case, and preservation guarantee
using strictly synthetic forensic data:
1. Fixed-window & sliding-window clock offset estimation + MAD outlier downweighting
2. Insufficient anchor coverage & missing anchors (strictly withholding unreliable estimates)
3. Stable offset vs. gradual linear drift (s/hr, s/day, R²) + strict 2-anchor guardrail
4. Abrupt offset transitions, interval-bounded boundary estimation, and observed OS EVTX 4616 distinction
5. Conflicting references & near-simultaneous conflicting anchors
6. All 8 deterministic temporal anomaly types + 8-part explainability + live review status updates
7. Piecewise clock model segmentation & non-destructive Observed vs. Estimated Corrected UTC math
8. Edge cases: duplicate anchors, large uncertainty, uneven spacing, timezone/DST references, malformed inputs
9. Safe v5 -> v6 migration, investigation isolation, and Phase 3/4/5 immutability (SHA-256, normalized UTC, anchors)
10. Python AST syntax validation of all Phase 6 modules
"""

from __future__ import annotations

import ast
import json
import sqlite3
import struct
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List

from config.settings import PROJECT_ROOT
from database.anchor_repository import AnchorRepository
from database.db import EXPECTED_TABLES, DatabaseManager
from database.event_repository import EventRepository
from database.evidence_repository import EvidenceRepository
from database.models import (
    VALID_TEMPORAL_ANOMALY_TYPES,
    ValidationError,
    utc_now_iso,
)
from database.repository import InvestigationRepository
from database.temporal_repository import TemporalAnalysisRepository
from forensic_engine.clock_drift import analyze_clock_drift
from forensic_engine.clock_offset import format_utc_iso
from forensic_engine.piecewise_clock_model import (
    build_piecewise_clock_model,
    estimate_corrected_events,
)
from forensic_engine.temporal_anomaly import detect_temporal_anomalies
from forensic_engine.temporal_boundary import detect_temporal_boundaries
from forensic_engine.windowed_offset import compute_windowed_offsets, normalize_anchor_points


def _make_anchor(
    anchor_id: str,
    sys_dt: datetime,
    offset_seconds: float,
    *,
    uncertainty_seconds: float = 1.0,
    confidence_score: float = 0.9,
    confidence_level: str = "high",
    detection_status: str = "validated",
    anchor_type: str = "ntp_sync_record",
    reference_source: str = "ntp.research.test",
    reference_timezone: str = "UTC",
) -> Dict[str, Any]:
    sys_iso = format_utc_iso(sys_dt)
    ref_iso = format_utc_iso(sys_dt + timedelta(seconds=offset_seconds))
    return {
        "anchor_id": anchor_id,
        "system_timestamp_utc": sys_iso,
        "external_timestamp_utc": ref_iso,
        "calculated_offset_seconds": offset_seconds,
        "uncertainty_seconds": uncertainty_seconds,
        "confidence_score": confidence_score,
        "confidence_level": confidence_level,
        "detection_status": detection_status,
        "anchor_type": anchor_type,
        "reference_source": reference_source,
        "reference_timezone": reference_timezone,
    }


def _make_event(
    event_id: str,
    obs_dt: datetime,
    *,
    evidence_id: str = "EV-SYN-01",
    source_artifact: str = "windows_evtx",
    event_type: str = "evtx_event",
    source_record_id: str = "",
    metadata: Dict[str, Any] | None = None,
) -> Dict[str, Any]:
    ts = format_utc_iso(obs_dt)
    return {
        "event_id": event_id,
        "evidence_id": evidence_id,
        "source_artifact": source_artifact,
        "event_type": event_type,
        "object_name": "System.evtx",
        "object_path": "C:/Windows/System32/winevt/Logs/System.evtx",
        "original_timestamp": ts,
        "normalized_timestamp_utc": ts,
        "normalized_utc": ts,
        "source_record_id": source_record_id,
        "extraction_status": "parsed",
        "metadata": metadata or {},
    }


def _build_synthetic_evtx_bytes() -> bytes:
    """Builds a minimal valid EVTX container with a 4616 system clock-change XML record."""
    xml_payload = (
        '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
        "<System>"
        '<Provider Name="Microsoft-Windows-Security-Auditing" />'
        "<EventID>4616</EventID>"
        "<EventRecordID>101</EventRecordID>"
        '<TimeCreated SystemTime="2025-05-01T12:00:00.000000Z" />'
        "<Channel>Security</Channel>"
        "<Computer>LAB-HOST-01</Computer>"
        "</System>"
        "<EventData>"
        '<Data Name="PreviousTime">2025-05-01T11:59:50.000000Z</Data>'
        '<Data Name="NewTime">2025-05-01T12:02:50.000000Z</Data>'
        "</EventData>"
        "</Event>"
    ).encode("utf-8")
    total_size = 24 + len(xml_payload) + 4
    filetime = 133905744000000000
    record = (
        b"\x2a\x2a\x00\x00"
        + struct.pack("<IQQ", total_size, 101, filetime)
        + xml_payload
        + struct.pack("<I", total_size)
    )
    header = bytearray(4096)
    header[0:8] = b"ElfFile\x00"
    chunk = bytearray(65536)
    chunk[0:8] = b"ElfChnk\x00"
    chunk[512 : 512 + len(record)] = record
    return bytes(header) + bytes(chunk)


class TestPhase6TemporalAnalysis(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.base_dir = Path(self._tmp.name)
        self.db_path = self.base_dir / "phase6_test.db"
        self.upload_dir = self.base_dir / "uploads"
        self.upload_dir.mkdir(parents=True, exist_ok=True)
        self.db = DatabaseManager(db_path=self.db_path, schema_version=6)
        self.db.initialize()
        self.inv_repo = InvestigationRepository(db=self.db)
        self.ev_repo = EvidenceRepository(db=self.db, upload_dir=self.upload_dir)
        self.event_repo = EventRepository(db=self.db, upload_dir=self.upload_dir)
        self.anchor_repo = AnchorRepository(db=self.db)
        self.temp_repo = TemporalAnalysisRepository(db=self.db)
        self.base_dt = datetime(2025, 5, 1, 10, 0, 0, tzinfo=timezone.utc)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_01_fixed_and_sliding_window_offsets_with_mad_outlier_resistance(self) -> None:
        """Verifies fixed vs. sliding windows, uncertainty propagation, and MAD downweighting."""
        anchors = [
            _make_anchor("ANC-1", self.base_dt + timedelta(minutes=10), 42.0, uncertainty_seconds=1.0),
            _make_anchor("ANC-2", self.base_dt + timedelta(minutes=25), 42.5, uncertainty_seconds=1.0),
            _make_anchor("ANC-3", self.base_dt + timedelta(minutes=40), 41.8, uncertainty_seconds=1.0),
            # Window 2 has an isolated outlier (+120s) among +42s anchors
            _make_anchor("ANC-4", self.base_dt + timedelta(minutes=70), 42.1, uncertainty_seconds=1.0),
            _make_anchor("ANC-5", self.base_dt + timedelta(minutes=85), 42.3, uncertainty_seconds=1.0),
            _make_anchor("ANC-6", self.base_dt + timedelta(minutes=100), 41.9, uncertainty_seconds=1.0),
            _make_anchor("ANC-7", self.base_dt + timedelta(minutes=115), 120.0, uncertainty_seconds=2.0),
        ]

        fixed = compute_windowed_offsets(
            investigation_id="INV-SYN-001",
            run_id="TRUN-TEST-1",
            anchors=anchors,
            window_duration_seconds=3600.0,
            overlap_seconds=0.0,
            min_anchor_count=2,
        )
        self.assertEqual(fixed.window_mode, "fixed")
        self.assertEqual(len(fixed.windows), 2)
        w0, w1 = fixed.windows[0], fixed.windows[1]
        self.assertEqual(w0.coverage_status, "sufficient_stable")
        self.assertEqual(w0.measurement_basis, "measured")
        self.assertAlmostEqual(w0.weighted_offset_seconds or 0.0, 42.1, delta=0.5)
        self.assertLess(w0.uncertainty_seconds or 99.0, 2.0)

        # Window 2 flags conflict/outlier and MAD downweights +120s so weighted offset stays near +42s
        self.assertEqual(w1.coverage_status, "conflicting")
        self.assertAlmostEqual(w1.median_offset_seconds or 0.0, 42.2, delta=0.5)
        self.assertLess(w1.weighted_offset_seconds or 999.0, 50.0)
        self.assertTrue(any("Outlier" in warn for warn in w1.warnings))

        # Sliding windows (1800s overlap) produce more windows than fixed
        sliding = compute_windowed_offsets(
            investigation_id="INV-SYN-001",
            run_id="TRUN-TEST-2",
            anchors=anchors,
            window_duration_seconds=3600.0,
            overlap_seconds=1800.0,
            min_anchor_count=2,
        )
        self.assertEqual(sliding.window_mode, "sliding")
        self.assertGreater(len(sliding.windows), len(fixed.windows))

    def test_02_insufficient_coverage_and_missing_anchors_withhold_estimates(self) -> None:
        """Must NEVER generate reliable estimates when anchor coverage is insufficient."""
        events = [
            _make_event("EVT-1", self.base_dt),
            _make_event("EVT-2", self.base_dt + timedelta(hours=3)),
        ]
        # Case A: Zero anchors
        res_empty = compute_windowed_offsets(
            investigation_id="INV-SYN-002",
            run_id="TRUN-EMPTY",
            anchors=[],
            forensic_events=events,
            window_duration_seconds=3600.0,
            min_anchor_count=2,
        )
        self.assertEqual(res_empty.supported_window_count, 0)
        self.assertGreaterEqual(res_empty.insufficient_window_count, 3)
        for w in res_empty.windows:
            self.assertEqual(w.measurement_basis, "insufficient")
            self.assertEqual(w.coverage_status, "insufficient_coverage")
            self.assertIsNone(w.weighted_offset_seconds)
            self.assertIsNone(w.mean_offset_seconds)

        # Case B: Single valid anchor when min_anchor_count=2
        single_anchor = [_make_anchor("ANC-SOLO", self.base_dt + timedelta(minutes=15), -30.0)]
        res_solo = compute_windowed_offsets(
            investigation_id="INV-SYN-002",
            run_id="TRUN-SOLO",
            anchors=single_anchor,
            forensic_events=events,
            window_duration_seconds=3600.0,
            min_anchor_count=2,
        )
        self.assertEqual(res_solo.supported_window_count, 0)
        self.assertEqual(res_solo.windows[0].coverage_status, "insufficient_anchors")
        self.assertIsNone(res_solo.windows[0].weighted_offset_seconds)

    def test_03_stable_vs_gradual_drift_and_two_anchor_guardrail(self) -> None:
        """Verifies stable offset, gradual linear drift rate (s/hr & s/day), and refusal to overfit 2 anchors."""
        # Stable anchors (+15s +/- 0.3s over 5 hours)
        stable_raw = [
            _make_anchor(f"ANC-ST-{i}", self.base_dt + timedelta(hours=i), 15.0 + (i % 2) * 0.2)
            for i in range(6)
        ]
        _, stable_pts, _ = normalize_anchor_points(stable_raw)
        stable_drift = analyze_clock_drift(stable_pts, drift_rate_threshold_sec_per_hour=2.0)
        self.assertEqual(stable_drift.classification, "stable_clock_offset")
        self.assertEqual(stable_drift.confidence_level, "high")

        # Gradual drift: +10s/hr (+240s/day) over 6 hours
        drift_raw = [
            _make_anchor(
                f"ANC-DR-{i}",
                self.base_dt + timedelta(hours=i),
                5.0 + 10.0 * i,
                uncertainty_seconds=0.8,
            )
            for i in range(7)
        ]
        _, drift_pts, _ = normalize_anchor_points(drift_raw)
        gradual = analyze_clock_drift(drift_pts, drift_rate_threshold_sec_per_hour=2.0)
        self.assertEqual(gradual.classification, "gradual_clock_drift")
        self.assertAlmostEqual(gradual.drift_rate_sec_per_hour or 0.0, 10.0, delta=0.1)
        self.assertAlmostEqual(gradual.drift_rate_sec_per_day or 0.0, 240.0, delta=2.4)
        self.assertGreater(gradual.r_squared or 0.0, 0.99)
        self.assertEqual(gradual.confidence_level, "high")

        # Strict 2-anchor guardrail: 2 unreliable anchors MUST NOT infer gradual drift
        two_unreliable = [
            _make_anchor("ANC-U1", self.base_dt, 10.0, confidence_score=0.35, confidence_level="low"),
            _make_anchor(
                "ANC-U2",
                self.base_dt + timedelta(hours=2),
                45.0,
                confidence_score=0.35,
                confidence_level="low",
            ),
        ]
        _, two_pts, _ = normalize_anchor_points(two_unreliable)
        guarded = analyze_clock_drift(two_pts)
        self.assertEqual(guarded.classification, "insufficient_evidence")
        self.assertIsNone(guarded.drift_rate_sec_per_hour)

    def test_04_abrupt_offset_transition_boundaries_and_observed_os_event_distinction(self) -> None:
        """Verifies interval-bounded transition detection and distinction from observed EVTX 4616 events."""
        anchors = [
            _make_anchor("ANC-A1", self.base_dt + timedelta(minutes=10), 10.0),
            _make_anchor("ANC-A2", self.base_dt + timedelta(minutes=30), 10.5),
            _make_anchor("ANC-A3", self.base_dt + timedelta(minutes=50), 9.8),
            # Abrupt jump of +180s between 10:50 and 11:30
            _make_anchor("ANC-B1", self.base_dt + timedelta(minutes=90), 190.0),
            _make_anchor("ANC-B2", self.base_dt + timedelta(minutes=110), 190.4),
            _make_anchor("ANC-B3", self.base_dt + timedelta(minutes=130), 189.7),
        ]
        # Observed EVTX 4616 clock change at 11:10 UTC
        events = [
            _make_event(
                "EVT-4616",
                self.base_dt + timedelta(minutes=70),
                event_type="evtx_system_time_change",
                source_record_id="50",
                metadata={
                    "event_id": 4616,
                    "provider_name": "Microsoft-Windows-Security-Auditing",
                    "time_change_indicator": True,
                    "previous_time": "2025-05-01T11:10:00Z",
                    "new_time": "2025-05-01T11:07:00Z",
                },
            )
        ]

        win_res = compute_windowed_offsets(
            investigation_id="INV-SYN-004",
            run_id="TRUN-BND",
            anchors=anchors,
            forensic_events=events,
            window_duration_seconds=3600.0,
            min_anchor_count=2,
        )
        drift_res = analyze_clock_drift(win_res.valid_anchor_points)
        self.assertEqual(drift_res.classification, "abrupt_clock_offset_change")

        boundaries = detect_temporal_boundaries(
            investigation_id="INV-SYN-004",
            run_id="TRUN-BND",
            valid_points=win_res.valid_anchor_points,
            windows=win_res.windows,
            forensic_events=events,
            drift_result=drift_res,
            offset_change_threshold_seconds=15.0,
            window_duration_seconds=3600.0,
        )
        obs_b = [b for b in boundaries if b.is_observed_system_event]
        alg_b = [b for b in boundaries if not b.is_observed_system_event and b.boundary_type == "abrupt_offset_transition"]
        self.assertEqual(len(obs_b), 1)
        self.assertEqual(obs_b[0].boundary_type, "system_time_change_event")
        self.assertEqual(len(alg_b), 1)
        # Algorithmic boundary MUST express a true interval [10:50, 11:30] with midpoint & uncertainty
        self.assertLess(alg_b[0].earliest_possible_time, alg_b[0].latest_possible_time)
        self.assertAlmostEqual(alg_b[0].offset_change_seconds or 0.0, 180.2, delta=1.0)
        self.assertGreater(alg_b[0].transition_time_uncertainty or 0.0, 1000.0)
        self.assertIn("EVT-4616", alg_b[0].supporting_event_ids)
        # Verify complete 8-part explainability keys
        for key in (
            "what_was_observed",
            "supporting_events_and_anchors",
            "analysis_method",
            "thresholds_applied",
            "estimated_time_range",
            "remaining_uncertainty",
            "alternative_explanations",
            "conclusions_and_non_conclusions",
        ):
            self.assertIn(key, alg_b[0].explanation_details)

    def test_05_all_8_anomaly_types_and_piecewise_clock_model_math(self) -> None:
        """Exercises all 8 anomaly classifications and piecewise non-destructive event estimation."""
        # Build a rich synthetic scenario triggering abrupt jump, wide uncertainty, conflict,
        # sequence inversion, and events outside supported clock periods.
        anchors = [
            # Window 0: stable +60s
            _make_anchor("ANC-1", self.base_dt + timedelta(hours=1, minutes=10), 60.0),
            _make_anchor("ANC-2", self.base_dt + timedelta(hours=1, minutes=20), 60.5),
            # Window 2 (after 1-hour coverage gap -> uncertain_transition + boundary uncertainty): +360s
            _make_anchor("ANC-3", self.base_dt + timedelta(hours=3, minutes=10), 360.0),
            _make_anchor("ANC-4", self.base_dt + timedelta(hours=3, minutes=20), 360.2),
            # Near-simultaneous conflict in window 4
            _make_anchor("ANC-5", self.base_dt + timedelta(hours=4, minutes=10), 360.0, reference_source="ntp1"),
            _make_anchor("ANC-6", self.base_dt + timedelta(hours=4, minutes=11), 20.0, reference_source="proxy_bad"),
            # Window 5: unstable high uncertainty
            _make_anchor("ANC-7", self.base_dt + timedelta(hours=5, minutes=10), 355.0, uncertainty_seconds=18.0),
            _make_anchor("ANC-8", self.base_dt + timedelta(hours=5, minutes=20), 365.0, uncertainty_seconds=18.0),
        ]
        events = [
            # Leading unanchored event (outside supported period)
            _make_event("EVT-EARLY", self.base_dt, source_record_id="10"),
            # Supported event inside Segment 1 (+60s offset)
            _make_event("EVT-SEG1", self.base_dt + timedelta(hours=1, minutes=15), source_record_id="11"),
            # Backward timestamp sequence inversion (record 12 earlier than record 11 by 300s)
            _make_event("EVT-INV", self.base_dt + timedelta(hours=1, minutes=10), source_record_id="12"),
            # Trailing unanchored event (outside supported period)
            _make_event("EVT-LATE", self.base_dt + timedelta(hours=8), source_record_id="13"),
        ]

        win_res = compute_windowed_offsets(
            investigation_id="INV-SYN-005",
            run_id="TRUN-ALL",
            anchors=anchors,
            forensic_events=events,
            window_duration_seconds=3600.0,
            min_anchor_count=2,
            max_uncertainty_seconds=10.0,
            conflict_threshold_seconds=15.0,
        )
        drift_res = analyze_clock_drift(win_res.valid_anchor_points)
        boundaries = detect_temporal_boundaries(
            investigation_id="INV-SYN-005",
            run_id="TRUN-ALL",
            valid_points=win_res.valid_anchor_points,
            windows=win_res.windows,
            forensic_events=events,
            drift_result=drift_res,
            offset_change_threshold_seconds=15.0,
            window_duration_seconds=3600.0,
        )
        segments = build_piecewise_clock_model(
            investigation_id="INV-SYN-005",
            run_id="TRUN-ALL",
            valid_points=win_res.valid_anchor_points,
            windows=win_res.windows,
            boundaries=boundaries,
            timeline_start_utc=win_res.timeline_start_utc,
            timeline_end_utc=win_res.timeline_end_utc,
            min_anchor_count=2,
        )
        anomalies = detect_temporal_anomalies(
            investigation_id="INV-SYN-005",
            run_id="TRUN-ALL",
            valid_points=win_res.valid_anchor_points,
            all_points=win_res.all_anchor_points,
            windows=win_res.windows,
            boundaries=boundaries,
            segments=segments,
            drift_result=drift_res,
            forensic_events=events,
            min_anchor_count=2,
            offset_change_threshold_seconds=15.0,
            uncertainty_threshold_seconds=10.0,
            window_duration_seconds=3600.0,
        )

        found_types = {a.anomaly_type for a in anomalies}
        for expected in (
            "abrupt_clock_offset_change",
            "inconsistent_clock_offset",
            "conflicting_time_anchors",
            "unexpected_timestamp_sequence",
            "timestamp_outside_supported_clock_period",
            "temporal_boundary_uncertainty",
        ):
            self.assertIn(expected, found_types, f"Expected anomaly type '{expected}' not detected.")

        # Verify non-accusatory framing & 8-part explainability on every anomaly
        for a in anomalies:
            self.assertIn(a.anomaly_type, VALID_TEMPORAL_ANOMALY_TYPES)
            self.assertEqual(a.review_status, "unreviewed")
            self.assertGreaterEqual(len(a.alternative_explanations), 1)
            self.assertIn("conclusions_and_non_conclusions", a.explanation_details)

        # Verify piecewise corrected timestamp math (Observed + Offset) and extrapolation withholding
        corrections = estimate_corrected_events(segments=segments, forensic_events=events)
        by_id = {row["event_id"]: row for row in corrections["event_estimates"]}
        # EVT-EARLY is before first anchor -> extrapolation strictly withheld
        self.assertIsNone(by_id["EVT-EARLY"]["estimated_corrected_utc"])
        self.assertTrue(by_id["EVT-EARLY"]["is_extrapolated"])
        self.assertTrue(len(by_id["EVT-EARLY"]["warning"]) > 10)
        # EVT-SEG1 at 11:15:00Z + ~60.25s -> ~11:16:00Z
        self.assertFalse(by_id["EVT-SEG1"]["is_extrapolated"])
        self.assertAlmostEqual(by_id["EVT-SEG1"]["applied_offset_seconds"], 60.25, delta=0.5)
        self.assertTrue(by_id["EVT-SEG1"]["estimated_corrected_utc"].startswith("2025-05-01T11:16:00"))
        # EVT-LATE is after last anchor -> extrapolation strictly withheld
        self.assertIsNone(by_id["EVT-LATE"]["estimated_corrected_utc"])

        # Also test gradual_clock_drift + insufficient_temporal_evidence explicitly
        gradual_anchors = [
            _make_anchor(f"G-{i}", self.base_dt + timedelta(hours=i), 10.0 + 12.0 * i)
            for i in range(5)
        ]
        g_win = compute_windowed_offsets("INV-G", "TRUN-G", gradual_anchors, window_duration_seconds=3600.0, min_anchor_count=2)
        g_drift = analyze_clock_drift(g_win.valid_anchor_points, drift_rate_threshold_sec_per_hour=2.0)
        g_segs = build_piecewise_clock_model(
            "INV-G", "TRUN-G", g_win.valid_anchor_points, g_win.windows, [], g_win.timeline_start_utc, g_win.timeline_end_utc, min_anchor_count=2
        )
        g_anoms = detect_temporal_anomalies(
            "INV-G", "TRUN-G", g_win.valid_anchor_points, g_win.all_anchor_points, g_win.windows, [], g_segs, g_drift, [], min_anchor_count=2
        )
        g_types = {a.anomaly_type for a in g_anoms}
        self.assertIn("gradual_clock_drift", g_types)
        self.assertIn("insufficient_temporal_evidence", g_types)
        # Gradual drift piecewise segment interpolates offset linearly at mid-span (t = +2.5h -> 10 + 12*2.5 = +40s)
        self.assertEqual(g_segs[0].segment_type, "gradual_drift")
        g_corr = estimate_corrected_events(
            g_segs, [_make_event("EVT-MID", self.base_dt + timedelta(hours=2, minutes=30))]
        )
        self.assertAlmostEqual(g_corr["event_estimates"][0]["applied_offset_seconds"], 40.0, delta=0.5)

    def test_06_edge_cases_duplicates_malformed_and_dst_timezone_references(self) -> None:
        """Verifies duplicate exclusion, malformed input resilience, and timezone/DST reference handling."""
        # Duplicate anchors + invalid/unknown-timezone anchors + malformed entries
        raw_anchors: List[Any] = [
            _make_anchor("ANC-DUP-1", self.base_dt, 25.0, reference_source="ntp.a"),
            _make_anchor("ANC-DUP-2", self.base_dt, 25.0, reference_source="ntp.a"),  # exact duplicate
            _make_anchor("ANC-UNK", self.base_dt + timedelta(minutes=10), 25.0, reference_timezone="UNKNOWN"),
            {"anchor_id": "ANC-BAD-TS", "system_timestamp_utc": "not-a-timestamp", "calculated_offset_seconds": 10.0},
            "malformed_non_dict",
            _make_anchor("ANC-VALID-2", self.base_dt + timedelta(minutes=20), 25.2, reference_source="ntp.b"),
        ]
        _, valid_pts, warns = normalize_anchor_points(raw_anchors)
        self.assertEqual([p.anchor_id for p in valid_pts], ["ANC-DUP-1", "ANC-VALID-2"])
        self.assertTrue(any("duplicate" in w.lower() for w in warns))

    def test_07_end_to_end_persistence_isolation_review_and_phase345_preservation(self) -> None:
        """End-to-end DB test: upload EVTX, extract events, import Phase 5 refs (incl. timezone offset),
        run Phase 6 analysis, update review status, verify investigation isolation & Phase 3/4/5 immutability."""
        case_a = self.inv_repo.create_investigation(
            case_title="Phase 6 Preservation Case A",
            investigator_name="Analyst Alpha",
            case_type="Clock Skew & Timeline Reconstruction",
        )
        case_b = self.inv_repo.create_investigation(
            case_title="Phase 6 Isolated Case B",
            investigator_name="Analyst Beta",
            case_type="General Digital Forensics",
        )

        # Phase 3: Upload synthetic EVTX into Case A
        ev_file = self.ev_repo.register_evidence_from_bytes(
            investigation_id=case_a.investigation_id,
            original_filename="Security_ClockChange.evtx",
            content=_build_synthetic_evtx_bytes(),
            declared_category="windows_evtx",
            actor="unittest",
        )
        orig_sha256 = ev_file.sha256_hash

        # Phase 4: Extract EVTX events
        ext_res = self.event_repo.run_extraction(
            investigation_id=case_a.investigation_id,
            evidence_id=ev_file.evidence_id,
            actor="unittest",
        )
        self.assertGreaterEqual(ext_res["run"]["events_extracted"], 1)
        before_events = self.event_repo.list_events(investigation_id=case_a.investigation_id)["events"]
        before_norm_ts = {e["event_id"]: e["normalized_timestamp_utc"] for e in before_events}

        # Phase 5: Import synthetic external references spanning a clock jump + timezone offset (+05:30 IST)
        refs = [
            {
                "anchor_type": "ntp_sync_record",
                "reference_source": "time.nist.gov",
                "system_timestamp": "2025-05-01T10:15:00Z",
                "reference_timestamp": "2025-05-01T15:45:10+05:30",  # == 10:15:10Z -> +10s offset
                "reference_timezone": "Asia/Kolkata",
                "uncertainty_seconds": 1.0,
                "source_reliability": "high",
            },
            {
                "anchor_type": "ntp_sync_record",
                "reference_source": "time.nist.gov",
                "system_timestamp": "2025-05-01T10:45:00Z",
                "reference_timestamp": "2025-05-01T10:45:10.5Z",
                "reference_timezone": "UTC",
                "uncertainty_seconds": 1.0,
                "source_reliability": "high",
            },
            {
                "anchor_type": "external_server_timestamp",
                "reference_source": "mail.gateway.test",
                "system_timestamp": "2025-05-01T12:15:00Z",
                "reference_timestamp": "2025-05-01T12:18:10Z",  # +190s offset (after 12:00 EVTX 4616)
                "reference_timezone": "UTC",
                "uncertainty_seconds": 1.0,
                "source_reliability": "high",
            },
            {
                "anchor_type": "external_server_timestamp",
                "reference_source": "mail.gateway.test",
                "system_timestamp": "2025-05-01T12:45:00Z",
                "reference_timestamp": "2025-05-01T12:48:11Z",  # +191s offset
                "reference_timezone": "UTC",
                "uncertainty_seconds": 1.0,
                "source_reliability": "high",
            },
        ]
        imp = self.anchor_repo.import_references(
            investigation_id=case_a.investigation_id,
            raw_content=json.dumps(refs),
            filename="phase6_refs.json",
            actor="unittest",
        )
        self.assertEqual(imp["imported_count"], 4)
        before_anchor_count = len(self.anchor_repo.list_anchors(investigation_id=case_a.investigation_id))

        # Phase 6: Run full windowed analysis on Case A
        run_out = self.temp_repo.run_analysis(
            investigation_id=case_a.investigation_id,
            window_duration_seconds=3600.0,
            overlap_seconds=0.0,
            min_anchor_count=2,
            offset_change_threshold_seconds=15.0,
            uncertainty_threshold_seconds=10.0,
            actor="unittest",
        )
        run_id = run_out["run"]["run_id"]
        self.assertEqual(run_out["run"]["drift_classification"], "abrupt_clock_offset_change")
        self.assertGreaterEqual(len(run_out["windows"]), 2)
        self.assertGreaterEqual(len(run_out["boundaries"]), 2)
        self.assertGreaterEqual(len(run_out["anomalies"]), 1)
        self.assertGreaterEqual(len(run_out["segments"]), 2)

        # Verify Case B isolation (Case B has zero runs/windows/boundaries/anomalies)
        sum_b = self.temp_repo.get_summary(investigation_id=case_b.investigation_id)
        self.assertFalse(sum_b["has_run"])
        self.assertEqual(len(self.temp_repo.list_runs(investigation_id=case_b.investigation_id)), 0)

        # Verify anomaly review update persists cleanly
        target_anom = run_out["anomalies"][0]
        reviewed = self.temp_repo.update_anomaly_review(
            anomaly_id=target_anom["anomaly_id"],
            review_status="explained_benign",
            review_notes="Confirmed against scheduled W32Time domain sync.",
            actor="unittest",
        )
        self.assertEqual(reviewed["anomaly"]["review_status"], "explained_benign")
        self.assertIn("W32Time", reviewed["anomaly"]["review_notes"])

        # Verify validation rejects invalid parameters
        with self.assertRaises(ValidationError):
            self.temp_repo.run_analysis(
                investigation_id=case_a.investigation_id,
                window_duration_seconds=600.0,
                overlap_seconds=600.0,  # overlap >= duration must fail
            )

        # Verify Phase 3 SHA-256 integrity PASS, Phase 4 normalized timestamps untouched, Phase 5 anchors intact
        ver_res = self.ev_repo.verify_evidence(evidence_id=ev_file.evidence_id, actor="unittest")
        self.assertEqual(ver_res["verification"]["status"], "PASS")
        self.assertEqual(ver_res["verification"]["current_sha256"], orig_sha256)

        after_events = self.event_repo.list_events(investigation_id=case_a.investigation_id)["events"]
        after_norm_ts = {e["event_id"]: e["normalized_timestamp_utc"] for e in after_events}
        self.assertEqual(before_norm_ts, after_norm_ts)

        after_anchor_count = len(self.anchor_repo.list_anchors(investigation_id=case_a.investigation_id))
        self.assertEqual(before_anchor_count, after_anchor_count)

        # Verify audit log recorded temporal_analysis_executed & temporal_anomaly_reviewed
        with self.db.connect() as conn:
            actions = {
                str(r["action"])
                for r in conn.execute(
                    "SELECT action FROM audit_logs WHERE investigation_id = ?",
                    (case_a.investigation_id,),
                ).fetchall()
            }
        self.assertIn("temporal_analysis_executed", actions)
        self.assertIn("temporal_anomaly_reviewed", actions)

        # Verify clock-model query returns segments + event comparisons
        cm = self.temp_repo.get_clock_model(investigation_id=case_a.investigation_id, run_id=run_id)
        self.assertEqual(cm["run_id"], run_id)
        self.assertGreaterEqual(len(cm["segments"]), 2)

    def test_08_safe_v5_to_v6_migration_preserves_existing_records(self) -> None:
        """Simulates upgrading a v5 SQLite database to v6 without losing pre-existing data."""
        mig_path = self.base_dir / "legacy_v5.db"
        db_v5 = DatabaseManager(db_path=mig_path, schema_version=5)
        db_v5.initialize()
        now = utc_now_iso()
        with db_v5.connect() as conn:
            conn.execute(
                """
                INSERT INTO investigations (
                    investigation_id, case_title, investigator_name, case_description,
                    case_type, status, investigation_status, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                ("INV-V5-001", "Legacy v5 Case", "Analyst V5", "Pre-upgrade", "General Digital Forensics", "open", "open", now, now),
            )

        db_v6 = DatabaseManager(db_path=mig_path, schema_version=6)
        res = db_v6.initialize()
        self.assertTrue(res["newly_migrated"])
        self.assertEqual(set(res["tables"]), set(EXPECTED_TABLES))
        self.assertEqual(res["table_count"], len(EXPECTED_TABLES))
        # Re-running is idempotent
        res2 = db_v6.initialize()
        self.assertFalse(res2["newly_migrated"])

        with db_v6.connect() as conn:
            row = conn.execute(
                "SELECT case_title FROM investigations WHERE investigation_id = ?",
                ("INV-V5-001",),
            ).fetchone()
            self.assertIsNotNone(row)
            self.assertEqual(str(row["case_title"]), "Legacy v5 Case")

    def test_09_phase6_python_sources_pass_ast_validation(self) -> None:
        """Verifies all new and updated Phase 6 Python files parse cleanly without syntax errors."""
        phase6_files = [
            PROJECT_ROOT / "config" / "settings.py",
            PROJECT_ROOT / "database" / "models.py",
            PROJECT_ROOT / "database" / "db.py",
            PROJECT_ROOT / "database" / "temporal_repository.py",
            PROJECT_ROOT / "database" / "temporal_cli.py",
            PROJECT_ROOT / "forensic_engine" / "windowed_offset.py",
            PROJECT_ROOT / "forensic_engine" / "clock_drift.py",
            PROJECT_ROOT / "forensic_engine" / "temporal_boundary.py",
            PROJECT_ROOT / "forensic_engine" / "temporal_anomaly.py",
            PROJECT_ROOT / "forensic_engine" / "piecewise_clock_model.py",
            PROJECT_ROOT / "modules" / "temporal_analysis.py",
            PROJECT_ROOT / "app.py",
        ]
        for path in phase6_files:
            ast.parse(path.read_text(encoding="utf-8"), filename=str(path))


if __name__ == "__main__":
    unittest.main()
