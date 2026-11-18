"""
assessments/base.py
-------------------
Standardized internal data structures and base adapter contract for all
website observability, health, and security assessment providers.
"""

from abc import ABC, abstractmethod
from enum import Enum
from datetime import datetime, timezone
from typing import Optional, List, Dict, Any
from pydantic import BaseModel, Field


class AssessmentStatus(str, Enum):
    HEALTHY = "healthy"
    WARNING = "warning"
    CRITICAL = "critical"
    UNKNOWN = "unknown"
    FAILED = "failed"
    NOT_ASSESSED = "not_assessed"


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Finding(BaseModel):
    category: str
    severity: Severity = Severity.INFO
    description: str
    affected_component: str
    evidence: Optional[str] = None
    remediation: Optional[str] = None
    provider: str


class CategoryResult(BaseModel):
    category: str
    provider: str
    status: AssessmentStatus = AssessmentStatus.NOT_ASSESSED
    score: Optional[float] = None  # 0.0 to 100.0
    findings: List[Finding] = Field(default_factory=list)
    evidence: Optional[str] = None
    error_message: Optional[str] = None
    raw_metadata: Dict[str, Any] = Field(default_factory=dict)
    duration_ms: float = 0.0
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    def add_finding(
        self,
        description: str,
        affected_component: str,
        severity: Severity = Severity.INFO,
        evidence: Optional[str] = None,
        remediation: Optional[str] = None,
    ):
        self.findings.append(
            Finding(
                category=self.category,
                severity=severity,
                description=description,
                affected_component=affected_component,
                evidence=evidence,
                remediation=remediation,
                provider=self.provider,
            )
        )


class BaseAssessmentAdapter(ABC):
    """
    Abstract interface for all assessment providers.
    Adapters isolate provider-specific API calls, format mapping, and error handling.
    """

    category: str = "general"
    provider_name: str = "base"

    def __init__(self, is_enabled: bool = True, timeout: float = 10.0):
        self.is_enabled = is_enabled
        self.timeout = timeout

    @abstractmethod
    def assess(self, url: str, domain: str) -> CategoryResult:
        """
        Execute the assessment for the given target URL and domain.
        Must return a standardized CategoryResult. Must not raise exceptions to callers.
        """
        pass
