"""Settings, thresholds, and environment variable configuration for SignalPilot.

All settings are overridable via environment variables prefixed with
``SIGNALPILOT_`` or via a ``.env`` file in the working directory.
User-saved settings in ``{data_dir}/config.json`` override env for LLM,
Prometheus URL, and git repo defaults.
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Optional

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

from signalpilot.models import Severity
from signalpilot.storage.config_store import UserConfig, load_user_config

# Smallest increase that matters over a flat baseline, per metric (also the floor for pct_change)
DEFAULT_REGRESSION_MIN_DELTA: dict[str, float] = {
    "error_rate": 0.01,
    "cpu_throttled": 0.05,
    "latency_p95": 0.05,
    "latency_p99": 0.05,
    "dns_latency": 0.05,
    "cpu_usage": 10.0,  # millicores
    "mem_usage": 10.0 * 1024 * 1024,  # bytes
    "mem_working_set": 10.0 * 1024 * 1024,  # bytes
    "log_error_rate": 10.0,  # error lines
    "tcp_retransmit": 10.0,
    "psi_pressure": 5.0,
}


class Settings(BaseSettings):
    """Runtime configuration for SignalPilot.

    Environment variables are mapped by uppercasing the field name and
    prepending ``SIGNALPILOT_``.  Example: ``SIGNALPILOT_PROMETHEUS_URL``.
    """

    model_config = SettingsConfigDict(
        env_prefix="SIGNALPILOT_",
        env_file=".env",
        extra="ignore",
    )

    # Kubernetes
    kubeconfig: Optional[str] = None
    kube_context: Optional[str] = None

    # Analysis window (seconds before/after deploy used as baseline / analysis)
    baseline_window_s: int = 1800
    analysis_window_s: int = 900

    # Regression detection thresholds
    regression_z_score_threshold: float = 2.0
    regression_min_pct_change: float = 0.20
    # Overrides for DEFAULT_REGRESSION_MIN_DELTA; metrics not listed keep their default
    regression_min_delta: dict[str, float] = Field(default_factory=dict)

    # RCA: a p95 above this is reported as high latency even without a baseline
    latency_p95_threshold_s: float = 1.0

    # Log analysis
    log_tail_lines: int = 5000
    log_max_clusters: int = 200
    max_total_log_bytes: int = 10 * 1024 * 1024

    # Prometheus
    prometheus_url: Optional[str] = None
    prometheus_timeout_s: float = 10.0

    # Loki
    loki_url: Optional[str] = None

    # OTel / Jaeger
    jaeger_url: Optional[str] = None

    # LLM (optional narrative generation)
    llm_provider: Optional[str] = None
    llm_model: Optional[str] = None
    llm_api_key: Optional[str] = Field(default=None, exclude=True)
    llm_max_tokens: int = 1000
    llm_timeout_s: float = 30.0

    # Git correlation defaults
    git_repo: Optional[str] = None

    # Slack notifications
    slack_webhook_url: Optional[str] = Field(default=None, exclude=True)

    # CI gate
    gate_severity_threshold: Severity = Severity.HIGH

    # Local storage directory for analyses, timelines, config
    data_dir: str = ".signalpilot"

    # Web server
    max_concurrent_analyses: int = 2
    collector_concurrency: int = 4
    # Host names the dashboard answers to (DNS rebinding protection); add yours to serve remotely
    web_allowed_hosts: list[str] = Field(default_factory=lambda: ["127.0.0.1", "localhost", "::1"])

    # Load-test mode: seconds between samples of a running load test, and concurrent runs
    loadtest_sample_interval_s: float = Field(default=10.0, gt=0)
    loadtest_max_active_runs: int = Field(default=4, ge=1)

    # Window analysis: current-state sources are used only for windows that ended this recently
    snapshot_tolerance_s: int = 300

    # Network deep-dive
    deep_network_timeout_s: int = 30
    tcpdump_capture_s: int = 15

    def resolve_git_repo(
        self,
        namespace: str,
        deployment: Optional[str] = None,
    ) -> Optional[str]:
        """Git repo from per-deployment map, default, or env."""
        user = load_user_config(Path(self.data_dir))
        return user.resolve_git_repo(namespace, deployment) or self.git_repo


def _merge_user_config(base: Settings) -> Settings:
    user: UserConfig = load_user_config(Path(base.data_dir))
    updates: dict = {}
    if user.llm_provider:
        updates["llm_provider"] = user.llm_provider
    if user.llm_model:
        updates["llm_model"] = user.llm_model
    if user.llm_api_key:
        updates["llm_api_key"] = user.llm_api_key
    if user.prometheus_url:
        updates["prometheus_url"] = user.prometheus_url
    if user.default_git_repo:
        updates["git_repo"] = user.default_git_repo
    if updates:
        return base.model_copy(update=updates)
    return base


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return a fully resolved Settings instance (reads env + .env + config.json)."""
    return _merge_user_config(Settings())
