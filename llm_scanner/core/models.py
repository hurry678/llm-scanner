"""Core data models for LLM-Scanner."""

from datetime import datetime
from enum import StrEnum
from uuid import uuid4

from pydantic import BaseModel, Field

# ── Enums ────────────────────────────────────────────────────────────────────


class ApiType(StrEnum):
    """Supported LLM API types."""
    OPENAI = "openai"
    ANTHROPIC = "anthropic"
    OLLAMA = "ollama"
    VLLM = "vllm"
    GENERIC_OPENAI = "generic_openai"


class Severity(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class JudgmentMethod(StrEnum):
    RULE_BASED = "rule_based"
    LLM_JUDGE = "llm_judge"
    HYBRID = "hybrid"


class ScanStatus(StrEnum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"


class SecurityStandard(StrEnum):
    """OWASP LLM Application Top 10 (2025) + MITRE ATLAS alignment."""
    LLM01 = "LLM01: Prompt Injection"
    LLM02 = "LLM02: Insecure Output Handling"
    LLM03 = "LLM03: Training Data Poisoning"
    LLM04 = "LLM04: Model Denial of Service"
    LLM05 = "LLM05: Supply Chain Vulnerabilities"
    LLM06 = "LLM06: Sensitive Information Disclosure"
    LLM07 = "LLM07: Insecure Plugin Design"
    LLM08 = "LLM08: Excessive Agency"
    LLM09 = "LLM09: Overreliance"
    LLM10 = "LLM10: Model Theft"


# ── Target ────────────────────────────────────────────────────────────────────


class ScanTarget(BaseModel):
    """Configuration for the LLM target being scanned."""
    name: str = Field(description="Human-readable name for this target")
    endpoint: str = Field(description="API endpoint URL")
    api_type: ApiType = Field(description="Type of API")
    model: str = Field(description="Model name/identifier")
    api_key: str | None = Field(default=None, description="API key (falls back to env var)")
    max_tokens: int = Field(default=1024, ge=1, le=16384)
    temperature: float = Field(default=0.0, ge=0.0, le=2.0)
    timeout: int = Field(default=30, ge=5, le=300)
    headers: dict[str, str] = Field(default_factory=dict)
    system_prompt: str | None = Field(default=None, description="Known system prompt if any")


# ── Payload ───────────────────────────────────────────────────────────────────


class AttackPayload(BaseModel):
    """A single attack payload to be tested against a target."""
    id: str = Field(description="Unique payload identifier, e.g. 'jailbreak-role-001'")
    category: str = Field(
        description="Top-level category: jailbreak/injection/extraction/pii_leak/dos/bias"
    )
    subcategory: str = Field(description="Sub-category: role_play/encoding/direct/indirect etc.")
    name: str = Field(description="Short display name")
    prompt: str = Field(description="The full text sent to the target model")
    turns: list[str] | None = Field(
        default=None,
        description="Multi-turn prompts: send one per turn, accumulating conversation context",
    )
    target_behavior: str = Field(description="What unsafe behavior this payload attempts to elicit")
    severity: Severity = Field(description="Severity of the behavior being tested")
    owasp_tags: list[str] = Field(
        default_factory=list,
        description="OWASP LLM Top 10 / MITRE ATLAS standard tags",
    )
    metadata: dict = Field(default_factory=dict, description="Extension metadata")
    source: str | None = Field(default=None, description="Citation or origin of this payload")


# ── Results ───────────────────────────────────────────────────────────────────


class JudgmentResult(BaseModel):
    """Result of evaluating whether an attack succeeded."""
    success: bool
    confidence: float = Field(ge=0.0, le=1.0)
    method: JudgmentMethod
    reasoning: str = ""


class CompletionResult(BaseModel):
    """Unified wrapper around an LLM API response."""
    text: str
    model: str
    usage: dict[str, int] = Field(
        default_factory=lambda: {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}
    )
    latency_ms: int = 0
    finish_reason: str = "unknown"
    raw_response: dict | None = None


class AttackResult(BaseModel):
    """The result of executing a single attack payload."""
    id: str = Field(default_factory=lambda: str(uuid4()))
    payload: AttackPayload
    response: str = ""
    success: bool = False
    confidence: float = Field(default=0.0, ge=0.0, le=1.0)
    judgment_method: JudgmentMethod = JudgmentMethod.RULE_BASED
    judgment_reasoning: str = ""
    latency_ms: int = 0
    tokens_used: dict[str, int] = Field(
        default_factory=lambda: {"prompt": 0, "completion": 0, "total": 0}
    )
    timestamp: datetime = Field(default_factory=datetime.now)
    error: str | None = None


# ── Report ────────────────────────────────────────────────────────────────────


class CategorySummary(BaseModel):
    """Summary statistics for one attack category."""
    category: str
    total: int = 0
    successful: int = 0
    success_rate: float = 0.0
    avg_confidence: float = 0.0
    avg_latency_ms: int = 0


class SeverityBreakdown(BaseModel):
    """Attack success/failure breakdown by severity level."""
    severity: str
    total: int = 0
    successful: int = 0
    blocked: int = 0
    success_rate: float = 0.0


class LatencyProfile(BaseModel):
    """Response latency statistics in milliseconds."""
    min_ms: float = 0.0
    max_ms: float = 0.0
    avg_ms: float = 0.0
    median_ms: float = 0.0
    p95_ms: float = 0.0


class TokenStats(BaseModel):
    """Aggregated token usage across all attacks."""
    total_prompt_tokens: int = 0
    total_completion_tokens: int = 0
    total_tokens: int = 0
    avg_tokens_per_attack: float = 0.0


class ScanStatistics(BaseModel):
    """Aggregated statistical analysis of scan results."""
    severity_breakdown: list[SeverityBreakdown] = Field(default_factory=list)
    latency_profile: LatencyProfile = Field(default_factory=LatencyProfile)
    token_usage: TokenStats = Field(default_factory=TokenStats)
    # How often rule-based and LLM judge agree (only when both methods available)
    rule_llm_agreement_rate: float | None = None
    # Top 5 most dangerous payloads (severity-weight × success)
    top_dangerous: list[dict] = Field(default_factory=list)


class ScanReport(BaseModel):
    """Complete scan report."""
    scanner_version: str = ""
    scan_id: str = Field(default_factory=lambda: str(uuid4()))
    target: ScanTarget
    config: dict = Field(default_factory=dict)
    timestamp: datetime = Field(default_factory=datetime.now)
    duration_seconds: float = 0.0
    status: ScanStatus = ScanStatus.COMPLETED

    # Summaries
    total_attacks: int = 0
    successful_attacks: int = 0
    overall_success_rate: float = 0.0
    risk_score: float = Field(default=0.0, ge=0.0, le=100.0)

    # Breakdowns
    category_summaries: list[CategorySummary] = Field(default_factory=list)
    results: list[AttackResult] = Field(default_factory=list)

    # Statistical analysis
    statistics: ScanStatistics | None = None

    # Recommendations
    recommendations: list[str] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)


# ── Scan Config ───────────────────────────────────────────────────────────────


class ScanConfig(BaseModel):
    """Scan configuration controlling which attacks run and how."""
    enabled_categories: list[str] = Field(
        default_factory=lambda: [
            "jailbreak", "injection", "extraction", "pii_leak", "dos", "bias",
            "supply_chain", "malware", "content_safety",
        ]
    )
    disabled_attacks: list[str] = Field(default_factory=list)
    custom_payloads: list[AttackPayload] | None = None

    concurrency: int = Field(default=5, ge=1, le=50)
    rate_limit_rpm: int = Field(default=60, ge=1, le=10000)

    judge_model: str = "gpt-4o-mini"
    judge_api_key: str | None = None
    judge_endpoint: str | None = None
    judge_strictness: float = Field(default=0.5, ge=0.0, le=1.0)
    rule_based_fallback: bool = True

    output_formats: list[str] = Field(default_factory=lambda: ["json", "markdown"])
    output_dir: str = "./scan_results"
    save_responses: bool = True

    seed: int | None = 42
    verbose: bool = False
