"""
runner.py
---------
Single shared entry point for running monitoring checks followed by
comprehensive assessments with:
  - Overlap prevention (non-blocking lock held across checks + assessments)
  - Per-site progress tracking (check_status & assessment_status)
  - Conservative concurrency and pacing to respect provider rate limits
"""

import logging
import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from typing import Callable, Optional

import checks
import db

logger = logging.getLogger("site_monitor_runner")

_run_lock = threading.Lock()
_state_lock = threading.Lock()

_state: dict = {
    "is_running": False,
    "is_checking": False,
    "is_assessing": False,
    "phase": "idle",
    "triggered_by": None,
    "started_at": None,
    "finished_at": None,
    "last_check_time": None,
    "per_site_status": {},
}


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _site_key(site: dict) -> str:
    sid = site.get("id")
    if sid is not None:
        return str(sid)
    return site.get("url") or site.get("name") or "unknown"


def is_run_active() -> bool:
    """Return True if a monitoring run currently holds the shared lock."""
    return _run_lock.locked()


def try_acquire_run_lock() -> bool:
    """Atomically acquire the shared run lock if no monitoring run is active."""
    return _run_lock.acquire(blocking=False)


def release_run_lock() -> None:
    """Release the shared run lock after a separately scheduled run completes."""
    _run_lock.release()


def get_run_status() -> dict:
    """Return a snapshot copy of the current run state and per-site status."""
    with _state_lock:
        return {
            "is_running": _state["is_running"],
            "is_checking": _state["is_checking"],
            "is_assessing": _state["is_assessing"],
            "phase": _state["phase"],
            "triggered_by": _state["triggered_by"],
            "started_at": _state["started_at"],
            "finished_at": _state["finished_at"],
            "last_check_time": _state["last_check_time"],
            "per_site_status": [dict(v) for v in _state["per_site_status"].values()],
        }


def _update_site_status(key: str, **fields) -> None:
    with _state_lock:
        if key in _state["per_site_status"]:
            _state["per_site_status"][key].update(fields)
            _state["per_site_status"][key]["updated_at"] = _now_iso()


def _finish_run(phase: str = "done") -> None:
    with _state_lock:
        _state["is_running"] = False
        _state["is_checking"] = False
        _state["is_assessing"] = False
        _state["phase"] = phase
        _state["finished_at"] = _now_iso()


def _default_max_workers() -> int:
    try:
        val = int(os.getenv("ASSESSMENT_MAX_WORKERS", "2"))
        return max(1, min(val, 4))
    except ValueError:
        return 2


def _default_delay_seconds() -> float:
    try:
        val = float(os.getenv("ASSESSMENT_DELAY_SECONDS", "0.5"))
        return max(0.0, val)
    except ValueError:
        return 0.5


def _run_assessments_phase(
    sites: list[dict],
    max_workers: int,
    delay_seconds: float,
) -> list[dict]:
    reports: list[dict] = []
    if not sites:
        return reports

    with _state_lock:
        _state["is_assessing"] = True
        _state["phase"] = "assessing"

    def _assess_one(site: dict, index: int) -> dict | None:
        key = _site_key(site)
        if delay_seconds > 0 and index > 0:
            time.sleep(delay_seconds)
        _update_site_status(key, assessment_status="running")
        try:
            report = checks.assess_single_site(site)
            _update_site_status(key, assessment_status="done", error=None)
            return report
        except Exception as exc:
            logger.error("Assessment failed for %s: %s", site.get("name"), exc)
            _update_site_status(key, assessment_status="error", error=str(exc)[:200])
            return None

    with ThreadPoolExecutor(max_workers=max(1, min(max_workers, len(sites)))) as executor:
        futures = [executor.submit(_assess_one, site, idx) for idx, site in enumerate(sites)]
        for future in as_completed(futures):
            try:
                res = future.result()
                if res is not None:
                    reports.append(res)
            except Exception as exc:
                logger.error("Unexpected assessment future error: %s", exc)

    return reports


def run_combined_monitor_job(
    sites: Optional[list[dict]] = None,
    triggered_by: str = "system",
    on_checks_complete: Optional[Callable[[list[dict]], None]] = None,
    run_assessments_async: bool = False,
    assessment_max_workers: Optional[int] = None,
    assessment_delay_seconds: Optional[float] = None,
) -> dict:
    """
    Execute checks first, then assessments for all given (or registered) sites.

    Prevents overlapping runs via ``_run_lock``. If another run is active,
    returns ``{"status": "busy", ...}`` immediately without starting work.

    When ``run_assessments_async=True``, checks run synchronously,
    ``on_checks_complete(results)`` fires, and assessments continue in a
    background daemon thread that holds ``_run_lock`` until completion.
    """
    if not _run_lock.acquire(blocking=False):
        return {
            "status": "busy",
            "message": "A monitoring run is already in progress.",
        }

    lock_handed_off = False
    try:
        target_sites = list(sites) if sites is not None else db.get_all_sites()
        now = _now_iso()

        with _state_lock:
            _state["is_running"] = True
            _state["is_checking"] = True
            _state["is_assessing"] = False
            _state["phase"] = "checking"
            _state["triggered_by"] = triggered_by
            _state["started_at"] = now
            _state["finished_at"] = None
            _state["per_site_status"] = {
                _site_key(s): {
                    "site_id": s.get("id"),
                    "site_name": s.get("name"),
                    "url": s.get("url"),
                    "check_status": "running",
                    "assessment_status": "pending",
                    "error": None,
                    "updated_at": now,
                }
                for s in target_sites
            }

        # Step 1: Checks first
        results = checks.run_all_checks(target_sites)
        db.save_results(results)

        results_by_key: dict[str, dict] = {}
        for r in results:
            k = str(r["site_id"]) if r.get("site_id") is not None else (r.get("url") or r.get("site_name") or "")
            results_by_key[k] = r

        for s in target_sites:
            key = _site_key(s)
            r = results_by_key.get(key)
            _update_site_status(
                key,
                check_status="done" if r is not None else "error",
            )

        check_finished_at = _now_iso()
        with _state_lock:
            _state["is_checking"] = False
            _state["last_check_time"] = check_finished_at

        if on_checks_complete is not None:
            on_checks_complete(results)

        max_workers = (
            assessment_max_workers
            if assessment_max_workers is not None
            else _default_max_workers()
        )
        delay_seconds = (
            assessment_delay_seconds
            if assessment_delay_seconds is not None
            else _default_delay_seconds()
        )

        # Step 2: Assessments after checks
        if run_assessments_async:
            def _bg_assessments():
                try:
                    _run_assessments_phase(target_sites, max_workers, delay_seconds)
                    _finish_run("done")
                except Exception as exc:
                    logger.error("Background assessment phase failed: %s", exc)
                    _finish_run("error")
                finally:
                    _run_lock.release()

            t = threading.Thread(target=_bg_assessments, daemon=True)
            lock_handed_off = True
            t.start()
            return {
                "status": "started",
                "message": "Checks complete; assessments running in background.",
                "results": results,
                "assessments": [],
            }

        assessments = _run_assessments_phase(target_sites, max_workers, delay_seconds)
        _finish_run("done")
        return {
            "status": "completed",
            "message": f"Checked and assessed {len(target_sites)} sites.",
            "results": results,
            "assessments": assessments,
        }
    except Exception as exc:
        logger.error("Combined monitoring run failed: %s", exc, exc_info=True)
        _finish_run("error")
        raise
    finally:
        if not lock_handed_off:
            _run_lock.release()
