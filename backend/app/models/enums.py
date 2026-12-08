"""Closed value sets shared by the database models and API schemas.

Values are stored as short strings with CHECK constraints (not native Postgres
enums), so adding a value later is a one-line migration.
"""

from __future__ import annotations

from enum import Enum


class UserRole(str, Enum):
    VIEWER = "viewer"
    ANALYST = "analyst"
    ADMIN = "admin"


class DataMode(str, Enum):
    """Where data came from. Shown on every event so demo data is never mistaken for real traffic."""

    LIVE = "live"
    UPLOADED = "uploaded"
    HISTORICAL = "historical"
    DEMO = "demo"


class SourceType(str, Enum):
    PCAP = "pcap"
    ZEEK = "zeek"
    SURICATA = "suricata"
    JSON = "json"


class JobStatus(str, Enum):
    PENDING = "pending"
    PROCESSING = "processing"
    COMPLETED = "completed"
    FAILED = "failed"


class AttackCategory(str, Enum):
    DDOS = "ddos"
    DOS = "dos"
    PORT_SCAN = "port_scan"
    BRUTE_FORCE = "brute_force"
    SQL_INJECTION = "sql_injection"
    MALWARE = "malware"
    OTHER = "other"


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class DetectionMethod(str, Enum):
    RULE = "rule"
    IDS = "ids"
    ML = "ml"
    ANOMALY = "anomaly"


class AlertStatus(str, Enum):
    NEW = "new"
    INVESTIGATING = "investigating"
    DEPRIORITIZED_PENDING_REVIEW = "deprioritized_pending_review"
    CONFIRMED_TRUE_POSITIVE = "confirmed_true_positive"
    CONFIRMED_FALSE_POSITIVE = "confirmed_false_positive"
    CLOSED = "closed"


class IncidentStatus(str, Enum):
    OPEN = "open"
    INVESTIGATING = "investigating"
    CONTAINED = "contained"
    RESOLVED = "resolved"
    CLOSED = "closed"


class DecisionAction(str, Enum):
    INVESTIGATE = "investigate"
    DEPRIORITIZE_PENDING_REVIEW = "deprioritize_pending_review"
    WARN = "warn"
    ESCALATE = "escalate"
    RECOMMEND_BLOCK = "recommend_block"
    RECOMMEND_ISOLATION = "recommend_isolation"


class ResponseActionType(str, Enum):
    GENERATE_ALERT = "generate_alert"
    NOTIFY_ADMIN = "notify_admin"
    FIREWALL_RULE = "firewall_rule"
    BLOCK_IP = "block_ip"
    ISOLATE_DEVICE = "isolate_device"
    UPDATE_STATUS = "update_status"


class AuthorizationStatus(str, Enum):
    NOT_REQUIRED = "not_required"
    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"


class ExecutionStatus(str, Enum):
    SIMULATED = "simulated"
    DRY_RUN_READY = "dry_run_ready"
    PENDING = "pending"
    EXECUTED = "executed"
    FAILED = "failed"
    REFUSED = "refused"


class IntelMode(str, Enum):
    LIVE = "live"
    CACHED = "cached"
    MOCK = "mock"


class AgentStatus(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    SKIPPED = "skipped"


class FeedbackType(str, Enum):
    TRUE_POSITIVE = "true_positive"
    FALSE_POSITIVE = "false_positive"
    COMMENT = "comment"


class ConfidenceStatus(str, Enum):
    """Assessment confidence is not yet independently quantified (see design, trust section)."""

    NOT_QUANTIFIED = "not_quantified"


class FileDeletionStatus(str, Enum):
    PENDING = "pending"    # still to delete; retried on every retention run
    DELETED = "deleted"    # physically removed (or confirmed already absent)
    REFUSED = "refused"    # path outside the allowed folders; never touched


class RetentionRunStatus(str, Enum):
    SUCCEEDED = "succeeded"
    FAILED = "failed"


class ReportFormat(str, Enum):
    JSON = "json"
    MARKDOWN = "markdown"
    PDF = "pdf"


class RedactionLevel(str, Enum):
    REDACTED = "redacted"
    FULL = "full"
