"""
assessments/scoring.py
----------------------
Category-level and overall composite website health scoring engine.
Ensures missing assessments are never counted as healthy, and clearly
derives scores from successfully evaluated categories only.
"""

from typing import Dict, List, Optional
from pydantic import BaseModel
from assessments.base import CategoryResult, AssessmentStatus, Finding


class OverallAssessmentReport(BaseModel):
    url: str
    domain: str
    site_name: str
    overall_score: Optional[float] = None
    overall_status: AssessmentStatus = AssessmentStatus.UNKNOWN
    category_scores: Dict[str, Optional[float]] = {}
    category_statuses: Dict[str, AssessmentStatus] = {}
    categories: Dict[str, CategoryResult] = {}
    total_findings: int = 0
    findings: List[Finding] = []
    assessed_categories_count: int = 0
    unassessed_categories: List[str] = []


# The two security sub-categories are combined into one weighted "security"
# category so a site cannot be rewarded twice for the same control area.
CATEGORY_WEIGHTS = {
    "availability": 0.25,
    "security": 0.25,          # combined http_security + vulnerability
    "ssl_tls": 0.15,
    "dns": 0.15,
    "malware_reputation": 0.10,
    "performance": 0.10,
    # Sub-categories are reported for transparency but never double-counted.
    "http_security": 0.0,
    "vulnerability": 0.0,
    # Technology detection is informational only and must not change health.
    "technology": 0.0,
}

SECURITY_COMPONENT_WEIGHTS = {
    "http_security": 0.60,
    "vulnerability": 0.40,
}

_USABLE_STATUSES = {
    AssessmentStatus.HEALTHY,
    AssessmentStatus.WARNING,
    AssessmentStatus.CRITICAL,
}


def combine_security_results(category_results: Dict[str, CategoryResult]) -> Optional[CategoryResult]:
    """
    Combine HTTP security posture and vulnerability-scan results into a single
    weighted security category. Missing providers do not dilute the score of
    providers that did return a usable result.
    """
    components = {
        key: category_results[key]
        for key in SECURITY_COMPONENT_WEIGHTS
        if key in category_results
    }
    if not components:
        return None

    usable = [r for r in components.values() if r.status in _USABLE_STATUSES]
    combined = CategoryResult(
        category="security",
        provider="combined_security",
        raw_metadata={
            "components": {
                key: {
                    "provider": result.provider,
                    "status": result.status.value,
                    "score": result.score,
                    "error": result.error_message,
                }
                for key, result in components.items()
            }
        },
    )

    for result in components.values():
        combined.findings.extend(result.findings)

    if not usable:
        if any(r.status == AssessmentStatus.FAILED for r in components.values()):
            combined.status = AssessmentStatus.FAILED
            combined.error_message = "All security assessment providers failed."
        else:
            combined.status = AssessmentStatus.NOT_ASSESSED
            combined.error_message = "No security assessment providers returned a result."
        return combined

    weighted_sum = 0.0
    weight_used = 0.0
    for key, result in components.items():
        if result.status not in _USABLE_STATUSES or result.score is None:
            continue
        weight = SECURITY_COMPONENT_WEIGHTS[key]
        weighted_sum += result.score * weight
        weight_used += weight

    combined.score = round(weighted_sum / weight_used, 1) if weight_used else None

    statuses = {r.status for r in usable}
    if AssessmentStatus.CRITICAL in statuses:
        combined.status = AssessmentStatus.CRITICAL
    elif AssessmentStatus.WARNING in statuses:
        combined.status = AssessmentStatus.WARNING
    else:
        combined.status = AssessmentStatus.HEALTHY

    failed = [key for key, r in components.items() if r.status == AssessmentStatus.FAILED]
    if failed:
        combined.error_message = (
            "Security score derived from available providers; failed component(s): "
            + ", ".join(failed)
        )
    return combined


def calculate_overall_assessment(
    url: str,
    domain: str,
    site_name: str,
    category_results: Dict[str, CategoryResult],
) -> OverallAssessmentReport:
    """
    Compute category scores and a weighted composite overall health score.
    Missing/unassessed categories do not boost the score or count as healthy.
    """
    report = OverallAssessmentReport(
        url=url,
        domain=domain,
        site_name=site_name,
        categories=dict(category_results),
    )

    # Support callers that only supply the raw security sub-categories.
    effective_results = dict(category_results)
    if "security" not in effective_results:
        combined_security = combine_security_results(category_results)
        if combined_security is not None:
            effective_results["security"] = combined_security
            report.categories["security"] = combined_security

    weighted_score_sum = 0.0
    total_weight_used = 0.0
    all_findings: List[Finding] = []
    has_critical = False
    has_warning = False

    for cat_name, result in effective_results.items():
        report.category_statuses[cat_name] = result.status
        report.category_scores[cat_name] = result.score
        all_findings.extend(result.findings)

        if result.status == AssessmentStatus.CRITICAL:
            has_critical = True
        elif result.status == AssessmentStatus.WARNING:
            has_warning = True

        if result.status in (AssessmentStatus.NOT_ASSESSED, AssessmentStatus.UNKNOWN, AssessmentStatus.FAILED):
            report.unassessed_categories.append(cat_name)
        else:
            report.assessed_categories_count += 1
            weight = CATEGORY_WEIGHTS.get(cat_name, 0.0)
            if result.score is not None and weight > 0:
                weighted_score_sum += result.score * weight
                total_weight_used += weight

    report.findings = all_findings
    report.total_findings = len(all_findings)

    # Derive overall score normalized to the weights of assessed categories
    if total_weight_used > 0:
        report.overall_score = round(weighted_score_sum / total_weight_used, 1)
    else:
        report.overall_score = None

    # Derive overall status
    if has_critical:
        report.overall_status = AssessmentStatus.CRITICAL
    elif has_warning:
        report.overall_status = AssessmentStatus.WARNING
    elif report.overall_score is not None and report.overall_score >= 80.0:
        report.overall_status = AssessmentStatus.HEALTHY
    elif report.assessed_categories_count == 0:
        report.overall_status = AssessmentStatus.NOT_ASSESSED
    else:
        report.overall_status = AssessmentStatus.UNKNOWN

    return report
