"""
FastAPI web dashboard for PerfSage SignalPilot.

Routes
------
GET  /                          → Beautiful dashboard (namespace/deployment pickers)
GET  /api/namespaces            → JSON list of cluster namespaces
GET  /api/deployments/{ns}      → JSON list of deployments in namespace
GET  /api/settings              → Current AI/LLM settings (key redacted)
POST /api/settings              → Update BYOK AI settings at runtime
GET  /analyze/stream            → SSE stream: progress events → final report URL
GET  /analyze/result/{id}       → Serve completed HTML report
GET  /analyze (legacy)          → Synchronous analysis (backwards compat)
GET  /api/analyses              → JSON list of saved analysis IDs
GET  /api/analyses/{id}         → Full Analysis JSON
POST /api/loadtest/runs         → Announce a load-test run (Run Context v1); sampling starts
POST /api/loadtest/runs/{id}/end → End the run; its window is analysed in the background
GET  /api/loadtest/runs/{id}    → Run state and analysis id
GET  /health                    → Health check

Every request must name an allowed Host (``web_allowed_hosts``, loopback by default) and,
when it carries an Origin header, come from this same origin.
"""
from __future__ import annotations

import asyncio
import html as html_lib
import json
import logging
import os
import re
import threading
from collections import OrderedDict
from collections.abc import AsyncIterator, Iterable
from contextlib import asynccontextmanager
from datetime import datetime
from typing import TYPE_CHECKING, Any, Optional
from urllib.parse import urlsplit

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, StreamingResponse
from pydantic import BaseModel
from starlette.concurrency import run_in_threadpool
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from signalpilot import __version__

if TYPE_CHECKING:
    from signalpilot.analysis.loadtest import LoadTestManager
    from signalpilot.analysis.options import AnalysisOptions
    from signalpilot.config import Settings
    from signalpilot.models import Analysis

logger = logging.getLogger(__name__)

_NAMESPACE_RE = re.compile(r"^[a-z0-9][a-z0-9\-]{0,62}$")


def _format_analysis_error(exc: BaseException) -> str:
    """Human-readable error for SSE/CLI (never expose bare exit codes)."""
    import typer

    if isinstance(exc, typer.Exit):
        return "Analysis aborted — check cluster connection, namespace, and RBAC."
    msg = str(exc).strip()
    if msg.isdigit():
        return "Analysis failed — check server logs and cluster connectivity."
    return msg or type(exc).__name__

# LRU cache of reports rendered by this process (the stored analysis JSON is the source of truth)
_report_cache: OrderedDict[str, str] = OrderedDict()
_REPORT_CACHE_MAX = 50
_analysis_semaphore: Optional[threading.Semaphore] = None


def _get_semaphore() -> threading.Semaphore:
    global _analysis_semaphore
    if _analysis_semaphore is None:
        from signalpilot.config import get_settings

        _analysis_semaphore = threading.Semaphore(get_settings().max_concurrent_analyses)
    return _analysis_semaphore


def _cache_report(analysis_id: str, html: str) -> None:
    _report_cache[analysis_id] = html
    _report_cache.move_to_end(analysis_id)
    while len(_report_cache) > _REPORT_CACHE_MAX:
        _report_cache.popitem(last=False)


def _load_report_html(analysis_id: str) -> Optional[str]:
    """Render a stored analysis with the current template; stored HTML is never served."""
    if analysis_id in _report_cache:
        _report_cache.move_to_end(analysis_id)
        return _report_cache[analysis_id]
    from signalpilot.report.html import generate_html_report
    from signalpilot.storage.analysis_store import AnalysisStore

    analysis = AnalysisStore().load_strict(analysis_id)
    if analysis is None:
        return None
    html = generate_html_report(analysis)
    _cache_report(analysis_id, html)
    return html


def _load_kube() -> None:
    """Load the cluster the collectors use (configured kubeconfig, in-cluster, then local)."""
    from signalpilot.collectors.kube_api import _load_kube_config
    from signalpilot.config import get_settings

    _load_kube_config(get_settings())


def _host_name(netloc: str) -> Optional[str]:
    """Lower-cased host of a ``Host`` header value (port and IPv6 brackets removed)."""
    if not netloc or any(c.isspace() or c in "/?#@\\" for c in netloc):
        return None
    try:
        split = urlsplit(f"//{netloc}")
        split.port  # noqa: B018 - raises ValueError on a malformed port
    except ValueError:
        return None
    return split.hostname or None


class LocalOnlyMiddleware:
    """Refuse requests for other host names and cross-origin requests.

    The Host check stops DNS rebinding (a web page whose name resolves to 127.0.0.1); the
    Origin check stops other sites from driving the API from a browser.
    """

    def __init__(self, app: ASGIApp, allowed_hosts: Iterable[str]) -> None:
        self.app = app
        self.allowed_hosts = frozenset(h.strip().strip("[]").lower() for h in allowed_hosts if h.strip())

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] not in ("http", "websocket"):
            await self.app(scope, receive, send)
            return
        headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope["headers"]}
        host = headers.get("host", "")
        if _host_name(host) not in self.allowed_hosts:
            allowed = ", ".join(sorted(self.allowed_hosts))
            await self._refuse(
                scope, receive, send, 400,
                f"Host {host!r} is not allowed (allowed: {allowed}); "
                "add it with --allow-host or SIGNALPILOT_WEB_ALLOWED_HOSTS",
            )
            return
        origin = headers.get("origin")
        if origin is not None and not self._same_origin(origin, host):
            await self._refuse(
                scope, receive, send, 403, f"Cross-origin request refused: Origin {origin!r} is not {host!r}"
            )
            return
        # Browsers send no Origin on cross-site GETs (<img>, links); Sec-Fetch-Site tells them apart.
        site = headers.get("sec-fetch-site", "").lower()
        if site in ("cross-site", "same-site") and not self._safe_navigation(scope, headers):
            await self._refuse(
                scope, receive, send, 403,
                f"Request started by another site refused (Sec-Fetch-Site: {site}); "
                "open the dashboard and start it from there",
            )
            return
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def send_with_frame_policy(message: Message) -> None:
            if message["type"] == "http.response.start":
                message = {**message, "headers": [*message.get("headers", []), *_FRAME_POLICY]}
            await send(message)

        await self.app(scope, receive, send_with_frame_policy)

    @staticmethod
    def _safe_navigation(scope: Scope, headers: dict[str, str]) -> bool:
        """A link from another site may open the dashboard or a report in a tab; nothing else."""
        path = scope.get("path", "")
        return (
            scope["type"] == "http"
            and scope.get("method") == "GET"
            and headers.get("sec-fetch-mode", "").lower() == "navigate"
            and headers.get("sec-fetch-dest", "").lower() == "document"
            and (path == "/" or (path.startswith("/analyze/result/") and path.count("/") == 3))
        )

    @staticmethod
    def _same_origin(origin: str, host: str) -> bool:
        try:
            split = urlsplit(origin)
        except ValueError:
            return False
        return split.scheme in ("http", "https") and split.netloc.lower() == host.lower()

    @staticmethod
    async def _refuse(scope: Scope, receive: Receive, send: Send, status: int, detail: str) -> None:
        logger.warning("Refused %s %s: %s", scope.get("method", ""), scope.get("path", ""), detail)
        if scope["type"] == "websocket":
            await send({"type": "websocket.close", "code": 1008})
            return
        await JSONResponse({"detail": detail}, status_code=status)(scope, receive, send)


# No other site may frame the dashboard (clickjacking of Analyze and Settings).
_FRAME_POLICY = [
    (b"x-frame-options", b"DENY"),
    (b"content-security-policy", b"frame-ancestors 'none'"),
]

_MAX_LOADTEST_BODY = 64 * 1024


async def _loadtest_body(request: Request, *, required: bool) -> object:
    """The JSON body of a load-test request, or None when it is empty and optional."""
    declared = request.headers.get("content-length", "")
    if declared.isdigit() and int(declared) > _MAX_LOADTEST_BODY:
        raise HTTPException(413, f"Request body is {declared} bytes; the limit is {_MAX_LOADTEST_BODY}")
    body = b""
    async for chunk in request.stream():
        body += chunk
        if len(body) > _MAX_LOADTEST_BODY:
            raise HTTPException(413, f"Request body is over the {_MAX_LOADTEST_BODY}-byte limit")
    if not body.strip():
        if required:
            raise HTTPException(422, "Request body must be a Run Context v1 JSON object")
        return None
    content_type = request.headers.get("content-type", "").split(";")[0].strip().lower()
    if content_type != "application/json":
        raise HTTPException(415, f"Content-Type must be application/json, got {content_type or 'none'!r}")
    try:
        return json.loads(body)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HTTPException(400, f"Request body is not valid JSON: {exc}") from exc


def sampled_kube_context(settings: "Settings") -> Optional[str]:
    """The kubeconfig context the collectors use; None in-cluster or when unknown.

    Same order as the collectors: a configured kubeconfig file, then in-cluster, then the
    default kubeconfig.
    """
    from kubernetes import config as kube_config
    from kubernetes.config import incluster_config

    if not settings.kubeconfig and (
        os.environ.get(incluster_config.SERVICE_HOST_ENV_NAME)
        and os.environ.get(incluster_config.SERVICE_PORT_ENV_NAME)
        and os.path.exists(incluster_config.SERVICE_TOKEN_FILENAME)
        and os.path.exists(incluster_config.SERVICE_CERT_FILENAME)
    ):
        return None
    if settings.kube_context:
        return settings.kube_context
    try:
        _contexts, active = kube_config.list_kube_config_contexts(config_file=settings.kubeconfig)
    except Exception:
        return None
    return active.get("name") if active else None


def _default_loadtest_manager() -> "LoadTestManager":
    from signalpilot.analysis.loadtest import ClusterSampler, LoadTestManager
    from signalpilot.config import get_settings

    settings = get_settings()

    def sampler_factory(namespace: str, deployment: Optional[str]) -> ClusterSampler:
        _load_kube()
        return ClusterSampler(namespace, deployment, get_settings())

    def analyse(options: "AnalysisOptions") -> "Analysis":
        from signalpilot.analysis.pipeline import AnalysisPipeline

        semaphore = _get_semaphore()
        with semaphore:
            _load_kube()
            analysis = AnalysisPipeline().run(options, None, True)
        _report_cache.pop(analysis.id, None)
        return analysis

    return LoadTestManager(
        sampler_factory=sampler_factory,
        analyse=analyse,
        interval_s=settings.loadtest_sample_interval_s,
        max_log_bytes=settings.max_total_log_bytes,
        max_active=settings.loadtest_max_active_runs,
        active_context=lambda: sampled_kube_context(settings),
    )


class SettingsUpdate(BaseModel):
    """JSON body for POST /api/settings."""

    llm_provider: Optional[str] = None
    llm_model: Optional[str] = None
    llm_api_key: Optional[str] = None
    prometheus_url: Optional[str] = None
    default_git_repo: Optional[str] = None
    auto_ai_narrative: Optional[bool] = None
    clear_prometheus_credentials: bool = False


def _render_dashboard() -> str:
    from signalpilot.brand import logo_data_uri

    html = _DASHBOARD_HTML
    uri = logo_data_uri()
    if uri:
        html = html.replace(
            '<div class="logo-icon">⚡</div>',
            f'<img class="logo-img" src="{uri}" alt="PerfSage" />',
        )
    return html


# ── Dashboard HTML ─────────────────────────────────────────────────────────────

_DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>PerfSage SignalPilot — Kubernetes RCA Copilot</title>
<meta name="signalpilot-ui" content="dashboard-v2">
<style>
:root{
  --navy:#0D1F3C;--sky:#38bdf8;--sky-dark:#0ea5e9;--indigo:#6366f1;
  --text:#f1f5f9;--muted:#94a3b8;--green:#22c55e;--red:#ef4444;--amber:#f59e0b;
  --border:rgba(255,255,255,.08);--card:rgba(255,255,255,.03);
}
*{box-sizing:border-box;margin:0;padding:0}
body{
  background:#080d1a;color:var(--text);
  font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",system-ui,sans-serif;
  min-height:100vh;
}
body::before{
  content:"";position:fixed;inset:0;pointer-events:none;
  background:
    radial-gradient(ellipse 60% 50% at 15% 15%,rgba(56,189,248,.07) 0%,transparent 70%),
    radial-gradient(ellipse 50% 60% at 85% 85%,rgba(99,102,241,.06) 0%,transparent 70%);
}

/* ── HEADER ── */
header{
  background:linear-gradient(135deg,#0D1F3C 0%,#162d54 100%);
  border-bottom:1px solid var(--border);
  padding:0 2rem;height:62px;
  display:flex;align-items:center;justify-content:space-between;
  position:sticky;top:0;z-index:100;backdrop-filter:blur(12px);
}
.logo{display:flex;align-items:center;gap:.75rem}
.logo-img{width:42px;height:42px;border-radius:50%;object-fit:contain;flex-shrink:0}
.logo-icon{
  width:34px;height:34px;border-radius:8px;
  background:linear-gradient(135deg,#38bdf8,#6366f1);
  display:flex;align-items:center;justify-content:center;font-size:17px;
}
.logo-text .brand{font-size:.6rem;color:var(--muted);letter-spacing:.12em;text-transform:uppercase}
.logo-text .name{font-size:1.05rem;font-weight:700}
.header-right{display:flex;gap:.6rem;align-items:center}
.ai-badge{
  display:flex;align-items:center;gap:.4rem;padding:.3rem .75rem;
  background:rgba(99,102,241,.12);border:1px solid rgba(99,102,241,.25);
  border-radius:20px;font-size:.73rem;color:#a5b4fc;cursor:pointer;
  transition:background .2s;
}
.ai-badge:hover{background:rgba(99,102,241,.22)}
.ai-dot{width:7px;height:7px;border-radius:50%;background:#4b5563;transition:background .3s}
.ai-dot.on{background:var(--green);animation:glow 2s infinite}
@keyframes glow{0%,100%{box-shadow:0 0 0 0 rgba(34,197,94,.4)}50%{box-shadow:0 0 0 4px rgba(34,197,94,0)}}

/* ── LAYOUT ── */
main{max-width:1160px;margin:0 auto;padding:2rem 1.5rem;display:grid;grid-template-columns:1fr 360px;gap:1.75rem;align-items:start}
@media(max-width:780px){main{grid-template-columns:1fr}}

/* ── HERO ── */
.hero{grid-column:1/-1;text-align:center;padding:1.5rem 0 .5rem}
.hero h1{
  font-size:clamp(1.7rem,4vw,2.7rem);font-weight:800;line-height:1.1;
  background:linear-gradient(135deg,#f1f5f9 20%,#38bdf8 80%);
  -webkit-background-clip:text;-webkit-text-fill-color:transparent;background-clip:text;
  margin-bottom:.7rem;
}
.hero p{color:var(--muted);font-size:.95rem;max-width:480px;margin:0 auto;line-height:1.65}
.pills{display:flex;flex-wrap:wrap;gap:.4rem;justify-content:center;margin-top:.85rem}
.pill{
  padding:.22rem .7rem;border-radius:20px;font-size:.7rem;
  background:rgba(56,189,248,.07);border:1px solid rgba(56,189,248,.18);color:var(--sky);
}

/* ── CARD ── */
.card{background:var(--card);border:1px solid var(--border);border-radius:14px;padding:1.5rem;backdrop-filter:blur(8px)}
.card+.card{margin-top:1.25rem}
.card-title{
  font-size:.67rem;font-weight:600;letter-spacing:.1em;text-transform:uppercase;
  color:var(--muted);margin-bottom:1.15rem;display:flex;align-items:center;gap:.5rem;
}
.card-title::before{content:"";width:3px;height:12px;background:var(--sky);border-radius:2px;flex-shrink:0}

/* ── FORM ── */
.fgroup{margin-bottom:1.1rem}
label{display:block;font-size:.78rem;font-weight:500;color:var(--muted);margin-bottom:.35rem}
select,input[type=text],input[type=password]{
  width:100%;padding:.62rem .9rem;
  background:rgba(0,0,0,.3);border:1px solid rgba(255,255,255,.1);
  border-radius:8px;color:var(--text);font-size:.88rem;outline:none;
  transition:border-color .2s,box-shadow .2s;appearance:none;-webkit-appearance:none;
}
select{
  background-image:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='10' height='10' viewBox='0 0 10 10'%3E%3Cpath fill='%2394a3b8' d='M5 7L0 2h10z'/%3E%3C/svg%3E");
  background-repeat:no-repeat;background-position:right .8rem center;padding-right:2.2rem;cursor:pointer;
}
select option{background:#1e293b}
select:focus,input:focus{border-color:var(--sky);box-shadow:0 0 0 3px rgba(56,189,248,.13)}
select:disabled,input:disabled{opacity:.45;cursor:not-allowed}
.btn{
  width:100%;padding:.72rem;background:linear-gradient(135deg,var(--sky-dark),var(--indigo));
  border:none;border-radius:8px;color:#fff;font-size:.9rem;font-weight:600;cursor:pointer;
  display:flex;align-items:center;justify-content:center;gap:.45rem;
  transition:opacity .15s,transform .1s;
}
.btn:hover:not(:disabled){opacity:.88}
.btn:active:not(:disabled){transform:scale(.99)}
.btn:disabled{opacity:.45;cursor:not-allowed}

/* ── PROGRESS ── */
#prog-wrap{display:none;margin-top:1.4rem}
.prog-header{display:flex;justify-content:space-between;align-items:center;margin-bottom:.45rem}
.prog-label{font-size:.82rem;font-weight:500}
.prog-pct{font-size:.78rem;color:var(--sky);font-weight:700}
.prog-track{height:4px;background:rgba(255,255,255,.07);border-radius:4px;overflow:hidden}
.prog-fill{height:100%;background:linear-gradient(90deg,var(--sky),var(--indigo));border-radius:4px;transition:width .55s ease;width:0}
.prog-meta{display:flex;justify-content:space-between;font-size:.72rem;color:var(--muted);margin-top:.35rem}
.prog-meta .elapsed{font-variant-numeric:tabular-nums}
.prog-done{display:none;margin-top:1rem;gap:.6rem}
.prog-done.open{display:flex;flex-wrap:wrap}
.prog-done .btn{flex:1;min-width:140px;text-decoration:none}
.prog-done .btn-ghost{flex:1;min-width:100px;padding:.62rem;background:rgba(255,255,255,.05);border:1px solid rgba(255,255,255,.1);border-radius:8px;color:var(--text);font-size:.83rem;cursor:pointer}
.steps{display:flex;flex-direction:column;gap:.35rem;margin-top:.9rem}
.step-row{display:flex;align-items:center;gap:.5rem;font-size:.78rem;color:var(--muted);transition:color .3s}
.step-row.active{color:var(--sky)}
.step-row.done{color:var(--green)}
.step-dot{width:7px;height:7px;border-radius:50%;background:currentColor;flex-shrink:0}
.step-dot.spin{background:transparent;border:2px solid currentColor;border-top-color:transparent;animation:rot .7s linear infinite}
@keyframes rot{to{transform:rotate(360deg)}}

/* ── ERROR ── */
.err-box{
  display:none;margin-top:1rem;padding:.8rem 1rem;
  background:rgba(239,68,68,.09);border:1px solid rgba(239,68,68,.25);
  border-radius:8px;color:#fca5a5;font-size:.82rem;line-height:1.5;
}

/* ── MODAL ── */
.modal-bg{
  display:none;position:fixed;inset:0;background:rgba(0,0,0,.72);
  backdrop-filter:blur(5px);z-index:200;align-items:center;justify-content:center;
}
.modal-bg.open{display:flex}
.modal{
  background:#0c1428;border:1px solid rgba(255,255,255,.1);border-radius:16px;
  padding:1.75rem;width:100%;max-width:430px;position:relative;
}
.modal-x{position:absolute;top:.9rem;right:.9rem;background:none;border:none;color:var(--muted);font-size:1.1rem;cursor:pointer;padding:.25rem}
.modal-x:hover{color:var(--text)}
.modal h2{font-size:1rem;font-weight:700;margin-bottom:.25rem;display:flex;align-items:center;gap:.5rem}
.modal .sub{font-size:.77rem;color:var(--muted);margin-bottom:1.4rem;line-height:1.55}
.ptabs{display:flex;gap:.4rem;margin-bottom:1.1rem}
.ptab{
  flex:1;padding:.45rem;background:transparent;border:1px solid rgba(255,255,255,.1);
  border-radius:7px;color:var(--muted);font-size:.78rem;cursor:pointer;text-align:center;transition:all .2s;
}
.ptab.on{background:rgba(99,102,241,.15);border-color:rgba(99,102,241,.35);color:#a5b4fc}
.kw{position:relative}
.kw input{padding-right:2.8rem}
.eye-btn{position:absolute;right:.7rem;top:50%;transform:translateY(-50%);background:none;border:none;color:var(--muted);cursor:pointer;font-size:.85rem}
.mfooter{display:flex;gap:.6rem;margin-top:1.4rem}
.btn-ghost{flex:1;padding:.62rem;background:rgba(255,255,255,.05);border:1px solid rgba(255,255,255,.1);border-radius:8px;color:var(--text);font-size:.83rem;cursor:pointer;transition:background .2s}
.btn-ghost:hover{background:rgba(255,255,255,.1)}
.btn-save{flex:1;padding:.62rem;background:linear-gradient(135deg,var(--indigo),#8b5cf6);border:none;border-radius:8px;color:#fff;font-size:.83rem;font-weight:600;cursor:pointer}
.save-ok{font-size:.75rem;color:var(--green);display:none;margin-top:.5rem;text-align:center}

/* ── SIDEBAR ── */
.recent-list{display:flex;flex-direction:column;gap:.55rem}
.recent-item{
  display:flex;align-items:center;justify-content:space-between;
  padding:.65rem .9rem;background:rgba(255,255,255,.025);
  border:1px solid rgba(255,255,255,.07);border-radius:9px;
  cursor:default;transition:background .15s;
}
.recent-item:hover{background:rgba(255,255,255,.055)}
.ri-ns{font-size:.82rem;font-weight:500}
.ri-meta{font-size:.68rem;color:var(--muted);margin-top:.1rem}
.badge{font-size:.67rem;padding:.18rem .5rem;border-radius:4px;font-weight:600;flex-shrink:0}
.b-crit{background:rgba(239,68,68,.14);color:#fca5a5}
.b-high{background:rgba(245,158,11,.14);color:#fde68a}
.b-ok{background:rgba(34,197,94,.1);color:#86efac}

/* ── SIGNALS GRID ── */
.sig-grid{display:grid;grid-template-columns:1fr 1fr;gap:.45rem}
.sig-chip{
  display:flex;align-items:center;gap:.4rem;padding:.38rem .6rem;
  background:rgba(255,255,255,.025);border:1px solid rgba(255,255,255,.065);
  border-radius:6px;font-size:.7rem;color:var(--muted);
}
.sig-dot{width:6px;height:6px;border-radius:50%;flex-shrink:0}

/* ── RULES ── */
.rule-row{display:flex;align-items:center;gap:.65rem;padding:.35rem 0;border-bottom:1px solid rgba(255,255,255,.05)}
.rule-row:last-child{border-bottom:none}
.rule-sev{width:8px;height:8px;border-radius:50%;flex-shrink:0}
.rule-name{font-size:.78rem;font-weight:500}
.rule-desc{font-size:.7rem;color:var(--muted);margin-top:.05rem}

/* ── SIZING ── */
.size-row{
  display:flex;align-items:center;justify-content:space-between;gap:.5rem;
  padding:.55rem .75rem;background:rgba(255,255,255,.025);
  border:1px solid rgba(255,255,255,.07);border-radius:8px;margin-bottom:.45rem;
}
.size-row:last-child{margin-bottom:0}
.size-dep{font-size:.8rem;font-weight:600}
.size-meta{font-size:.68rem;color:var(--muted);margin-top:.15rem}
.size-urg{font-size:.65rem;padding:.15rem .45rem;border-radius:4px;font-weight:700}
.size-urg.critical{background:rgba(239,68,68,.14);color:#fca5a5}
.size-urg.high{background:rgba(245,158,11,.14);color:#fde68a}
.size-urg.medium{background:rgba(59,130,246,.12);color:#93c5fd}
.cluster-pill{
  display:flex;align-items:center;gap:.35rem;padding:.3rem .65rem;
  border-radius:20px;font-size:.72rem;border:1px solid rgba(255,255,255,.12);
}
.cluster-pill.ok{color:#86efac;background:rgba(34,197,94,.08)}
.cluster-pill.degraded{color:#fde68a;background:rgba(245,158,11,.08)}
</style>
</head>
<body>

<header>
  <div class="logo">
    <div class="logo-icon">⚡</div>
    <div class="logo-text">
      <div class="brand">PerfSage</div>
      <div class="name">SignalPilot</div>
    </div>
  </div>
  <div class="header-right">
    <div class="cluster-pill ok" id="cluster-pill" title="Cluster connectivity">Cluster …</div>
    <div class="ai-badge" id="ai-badge" onclick="openAI()">
      <div class="ai-dot" id="ai-dot"></div>
      <span id="ai-lbl">Configure AI</span>
    </div>
  </div>
</header>

<main>
  <div class="hero">
    <h1>Kubernetes RCA Copilot</h1>
    <p>Instantly diagnose why your deployment broke — correlating every signal source into ranked, actionable findings.</p>
    <div class="pills">
      <span class="pill">⚡ OOMKilled</span>
      <span class="pill">🔄 CrashLoop</span>
      <span class="pill">🔍 CPU Throttle</span>
      <span class="pill">🌐 DNS Failures</span>
      <span class="pill">📊 Code Regression</span>
      <span class="pill">🧠 AI Narrative</span>
    </div>
  </div>

  <!-- LEFT: FORM + SIGNALS -->
  <div>
    <div class="card">
      <div class="card-title">Run Analysis</div>

      <div class="fgroup">
        <label for="ns">Namespace</label>
        <select id="ns" onchange="onNs()">
          <option value="">Loading namespaces…</option>
        </select>
      </div>

      <div class="fgroup">
        <label for="dep">Deployment</label>
        <select id="dep" disabled>
          <option value="">Select a namespace first</option>
        </select>
      </div>

      <div class="fgroup">
        <label for="git-repo">Git repo <span style="color:#475569;font-size:.72rem">(optional — code correlation)</span></label>
        <input type="text" id="git-repo" placeholder="https://github.com/org/app or local path">
      </div>

      <button class="btn" id="run-btn" onclick="run()" disabled>
        <span>⚡</span><span id="run-lbl">Analyze</span>
      </button>

      <div id="prog-wrap">
        <div class="prog-header">
          <span class="prog-label" id="step-lbl">Starting…</span>
          <span class="prog-pct" id="pct-lbl">0%</span>
        </div>
        <div class="prog-track"><div class="prog-fill" id="prog-bar"></div></div>
        <div class="prog-meta"><span id="batch-lbl"></span><span class="elapsed" id="elapsed-lbl"></span></div>
        <div class="steps" id="steps"></div>
        <div class="prog-done" id="prog-done">
          <a class="btn" id="view-report-btn" href="#">View report</a>
          <button class="btn-ghost" type="button" onclick="finishAnalysis()">Stay on dashboard</button>
        </div>
      </div>

      <div class="err-box" id="err"></div>
    </div>

    <div class="card">
      <div class="card-title">Signal Sources</div>
      <div class="sig-grid">
        <div class="sig-chip"><div class="sig-dot" style="background:var(--green)"></div>K8s API</div>
        <div class="sig-chip"><div class="sig-dot" style="background:var(--green)"></div>K8s Events</div>
        <div class="sig-chip"><div class="sig-dot" style="background:var(--green)"></div>Metrics Server</div>
        <div class="sig-chip"><div class="sig-dot" style="background:var(--green)"></div>Container Logs</div>
        <div class="sig-chip"><div class="sig-dot" style="background:var(--green)"></div>cAdvisor</div>
        <div class="sig-chip"><div class="sig-dot" style="background:var(--green)"></div>Network / DNS</div>
        <div class="sig-chip" id="prom-chip" style="opacity:.4"><div class="sig-dot" style="background:#64748b"></div>Prometheus</div>
        <div class="sig-chip" id="ai-chip" style="opacity:.4"><div class="sig-dot" id="ai-sdot" style="background:#6366f1"></div>AI Narrative</div>
      </div>
    </div>
  </div>

  <!-- RIGHT: RECENT + RULES -->
  <div>
    <div class="card">
      <div class="card-title">Recent Analyses</div>
      <div class="recent-list" id="recent">
        <div style="color:var(--muted);font-size:.8rem;text-align:center;padding:1rem 0">No analyses yet</div>
      </div>
    </div>

    <div class="card">
      <div class="card-title">Cluster Sizing</div>
      <p style="font-size:.78rem;color:var(--muted);margin-bottom:.85rem;line-height:1.5">
        Scan workload resource usage and get recommended CPU/memory requests &amp; limits.
      </p>
      <button class="btn" id="size-btn" onclick="runSizing()" disabled style="margin-bottom:.75rem">
        <span>📐</span><span id="size-lbl">Scan sizing</span>
      </button>
      <div id="size-results"></div>
    </div>

    <div class="card">
      <div class="card-title">RCA Rules</div>
      <div id="rules-list">
        <div class="rule-row"><div class="rule-sev" style="background:#ef4444"></div><div><div class="rule-name">OOMKilled</div><div class="rule-desc">Memory limit exceeded</div></div></div>
        <div class="rule-row"><div class="rule-sev" style="background:#f59e0b"></div><div><div class="rule-name">CPU Throttled</div><div class="rule-desc">CFS throttle ratio &gt; 30%</div></div></div>
        <div class="rule-row"><div class="rule-sev" style="background:#ef4444"></div><div><div class="rule-name">CrashLoopBackOff</div><div class="rule-desc">Repeated container crashes</div></div></div>
        <div class="rule-row"><div class="rule-sev" style="background:#ef4444"></div><div><div class="rule-name">ImagePullBackOff</div><div class="rule-desc">Bad image tag or registry</div></div></div>
        <div class="rule-row"><div class="rule-sev" style="background:#f59e0b"></div><div><div class="rule-name">Probe Failure</div><div class="rule-desc">Readiness / liveness failing</div></div></div>
        <div class="rule-row"><div class="rule-sev" style="background:#f59e0b"></div><div><div class="rule-name">Unschedulable</div><div class="rule-desc">Insufficient node resources</div></div></div>
        <div class="rule-row"><div class="rule-sev" style="background:#f59e0b"></div><div><div class="rule-name">Code Regression</div><div class="rule-desc">New errors after deploy</div></div></div>
        <div class="rule-row"><div class="rule-sev" style="background:#3b82f6"></div><div><div class="rule-name">Network / DNS</div><div class="rule-desc">TCP retransmits, DNS failures</div></div></div>
      </div>
    </div>
  </div>

  <footer style="grid-column:1/-1;text-align:center;padding:1rem 0 2rem;font-size:.72rem;color:var(--muted)">
    PerfSage SignalPilot · dashboard v2 ·
    <a href="/health" style="color:var(--sky);text-decoration:none">health</a>
  </footer>
</main>

<!-- AI MODAL -->
<div class="modal-bg" id="ai-modal" onclick="bgClose(event)">
  <div class="modal">
    <button class="modal-x" onclick="closeAI()">✕</button>
    <h2>🧠 AI Narrative</h2>
    <p class="sub">Bring Your Own Key — SignalPilot sends only the deterministic findings summary to the LLM. Raw logs and secrets are never forwarded.</p>

    <div class="fgroup">
      <label>Provider</label>
      <div class="ptabs">
        <button class="ptab on" id="ptab-openai" onclick="setP('openai')">OpenAI</button>
        <button class="ptab" id="ptab-anthropic" onclick="setP('anthropic')">Anthropic</button>
      </div>
    </div>

    <div class="fgroup">
      <label for="ai-model">Model</label>
      <select id="ai-model"></select>
    </div>

    <div class="fgroup">
      <label for="prom-url">Prometheus URL</label>
      <input type="text" id="prom-url" placeholder="http://prometheus:9090 (optional)">
      <label for="clear-prom-creds" style="display:flex;align-items:center;gap:.5rem;cursor:pointer">
        <input type="checkbox" id="clear-prom-creds" style="width:auto">
        Clear stored Prometheus credentials
      </label>
    </div>

    <div class="fgroup">
      <label for="cfg-git">Default Git repo</label>
      <input type="text" id="cfg-git" placeholder="https://github.com/org/app">
    </div>

    <div class="fgroup">
      <label for="ai-key">API Key</label>
      <div class="kw">
        <input type="password" id="ai-key" placeholder="sk-…" autocomplete="off">
        <button class="eye-btn" onclick="toggleEye()" title="Show / hide">👁</button>
      </div>
    </div>

    <div class="fgroup">
      <label for="auto-ai" style="display:flex;align-items:center;gap:.5rem;cursor:pointer">
        <input type="checkbox" id="auto-ai" style="width:auto">
        Auto-run AI narrative after each analysis (phase 2)
      </label>
    </div>

    <div class="mfooter">
      <button class="btn-ghost" onclick="closeAI()">Cancel</button>
      <button class="btn-save" onclick="saveAI()">Save &amp; Enable</button>
    </div>
    <div class="save-ok" id="save-ok">✓ AI narrative enabled</div>
  </div>
</div>

<script>
const MODELS = {
  openai:    ['gpt-4o-mini','gpt-4o','gpt-4-turbo','gpt-3.5-turbo'],
  anthropic: ['claude-3-haiku-20240307','claude-3-5-sonnet-20241022','claude-3-opus-20240229'],
};
const STEP_IDS = ['validate','discover','batch','analyze','merge','collect','logs','regress','rca','save','narrate','render','done'];
const STEP_NAMES = [
  'Validating namespace…',
  'Discovering deployments…',
  'Batch scan (all deployments)…',
  'Analyzing deployment…',
  'Merging results…',
  'Collecting Kubernetes signals…',
  'Analysing container logs…',
  'Detecting regressions…',
  'Running RCA engine…',
  'Saving report…',
  'Generating AI narrative…',
  'Rendering report…',
  'Complete',
];
let curProvider = 'openai';
let progTimer = null;
let progStart = 0;

/* ── BOOT ── */
(async () => {
  await Promise.all([loadNS(), checkAI(), loadRecent(), checkCluster()]);
})();

/* ── DOM ── server and cluster values only ever become text nodes, never markup. */
function node(tag, text, className, css) {
  const el = document.createElement(tag);
  if (className) el.className = className;
  if (css) el.style.cssText = css;
  if (text !== undefined) el.textContent = text;
  return el;
}
function option(value, label) {
  const el = node('option', label);
  el.value = value;
  return el;
}

/* ── NAMESPACES ── */
async function loadNS() {
  const sel = document.getElementById('ns');
  try {
    const r = await fetch('/api/namespaces');
    if (!r.ok) {
      const body = await r.json().catch(() => ({}));
      const msg = body.detail || r.statusText || 'Cluster unreachable';
      throw new Error(msg);
    }
    const ns = await r.json();
    sel.replaceChildren(option('', '— select namespace —'), ...ns.map(n => option(n, n)));
    if (ns.includes('signalpilot-test')) sel.value = 'signalpilot-test';
    await onNs();
  } catch (e) {
    sel.replaceChildren(option('', 'Cluster unavailable'));
    showErr(e.message || 'Failed to load namespaces — start your K8s cluster (Rancher Desktop / kubectl).');
  }
}

async function onNs() {
  const ns = document.getElementById('ns').value;
  const dep = document.getElementById('dep');
  const btn = document.getElementById('run-btn');
  hideErr();
  if (!ns) {
    dep.replaceChildren(option('', 'Select a namespace first'));
    dep.disabled = true; btn.disabled = true; return;
  }
  dep.disabled = true;
  dep.replaceChildren(option('', 'Loading…'));
  btn.disabled = true;
  try {
    const r = await fetch('/api/deployments/' + encodeURIComponent(ns));
    if (!r.ok) {
      const body = await r.json().catch(() => ({detail: 'Unknown error'}));
      throw new Error(body.detail || r.statusText);
    }
    const deps = await r.json();
    dep.replaceChildren(
      option('', 'Namespace-wide (single scan)'),
      option('__all__', 'All deployments (full scan)'),
      ...deps.map(d => option(d, d)));
    dep.disabled = false;
  } catch (e) {
    dep.replaceChildren(option('', 'Could not load deployments'));
    showErr(e.message);
  }
  btn.disabled = false;
  document.getElementById('size-btn').disabled = false;
}

/* ── ANALYSIS ── */
function run() {
  const ns = document.getElementById('ns').value;
  if (!ns) { showErr('Please select a namespace.'); return; }
  const dep = document.getElementById('dep').value;
  const gitRepo = document.getElementById('git-repo').value.trim();
  hideErr();
  showProg();

  const q = new URLSearchParams({ namespace: ns });
  if (dep === '__all__') q.set('deployment', '__all__');
  else if (dep) q.set('deployment', dep);
  if (gitRepo) q.set('git_repo', gitRepo);

  const es = new EventSource('/analyze/stream?' + q);
  let streamDone = false;
  es.onmessage = ({ data }) => {
    let ev;
    try { ev = JSON.parse(data); } catch { return; }
    if (ev.type === 'progress') {
      setProg(ev.pct, ev.step, ev.step_id, ev.current, ev.total, ev.deployment);
    } else if (ev.type === 'complete') {
      streamDone = true;
      es.close();
      setProg(100, 'Complete!', 'render');
      loadRecent();
      showComplete(ev.url);
    } else if (ev.type === 'error') {
      streamDone = true;
      es.close();
      hideProg();
      showErr(ev.message || 'Analysis failed.');
    }
  };
  es.onerror = () => {
    if (streamDone) return;
    es.close();
    hideProg();
    showErr('Connection lost before analysis completed. Check server logs.');
  };
}

/* ── PROGRESS ── */
function showProg() {
  document.getElementById('prog-wrap').style.display = 'block';
  document.getElementById('prog-done').classList.remove('open');
  document.getElementById('run-btn').disabled = true;
  document.getElementById('run-lbl').textContent = 'Analysing…';
  progStart = Date.now();
  if (progTimer) clearInterval(progTimer);
  progTimer = setInterval(updateElapsed, 1000);
  setProg(3, 'Starting…', 'validate');
}
function hideProg() {
  document.getElementById('prog-wrap').style.display = 'none';
  document.getElementById('run-btn').disabled = false;
  document.getElementById('run-lbl').textContent = 'Analyze';
  if (progTimer) { clearInterval(progTimer); progTimer = null; }
}
function finishAnalysis() {
  hideProg();
}
function showComplete(url) {
  document.getElementById('view-report-btn').href = url;
  document.getElementById('prog-done').classList.add('open');
  if (progTimer) { clearInterval(progTimer); progTimer = null; }
  document.getElementById('run-btn').disabled = false;
  document.getElementById('run-lbl').textContent = 'Analyze';
}
function updateElapsed() {
  const s = Math.floor((Date.now() - progStart) / 1000);
  const m = Math.floor(s / 60);
  const r = s % 60;
  document.getElementById('elapsed-lbl').textContent = (m ? m + ':' + String(r).padStart(2,'0') : r + 's') + ' elapsed';
}
function setProg(pct, step, stepId, current, total, deployment) {
  document.getElementById('prog-bar').style.width = pct + '%';
  document.getElementById('step-lbl').textContent = step;
  document.getElementById('pct-lbl').textContent = pct + '%';
  const batchLbl = document.getElementById('batch-lbl');
  if (total && total > 0 && current !== undefined) {
    batchLbl.textContent = deployment
      ? `Deployment ${current}/${total}: ${deployment}`
      : `Progress ${current}/${total}`;
  } else {
    batchLbl.textContent = '';
  }
  const idx = stepId ? STEP_IDS.indexOf(stepId) : STEP_NAMES.findIndex(s => s === step);
  const curIdx = idx >= 0 ? idx : 0;
  document.getElementById('steps').replaceChildren(...STEP_NAMES.map((s, i) => {
    const cls = i < curIdx ? 'done' : i === curIdx ? 'active' : '';
    const row = node('div', undefined, `step-row ${cls}`);
    row.append(node('div', undefined, i === curIdx ? 'step-dot spin' : 'step-dot'), s);
    return row;
  }));
}

/* ── ERRORS ── */
function showErr(msg) {
  const el = document.getElementById('err');
  const text = (msg === undefined || msg === null || msg === '') ? 'Unknown error' : String(msg);
  el.textContent = '⚠ ' + text;
  el.style.display = 'block';
}
function hideErr() { document.getElementById('err').style.display = 'none'; }

/* ── AI MODAL ── */
function openAI()  { document.getElementById('ai-modal').classList.add('open'); populateModels(); }
function closeAI() { document.getElementById('ai-modal').classList.remove('open'); }
function bgClose(e){ if (e.target === document.getElementById('ai-modal')) closeAI(); }
function setP(p) {
  curProvider = p;
  ['openai','anthropic'].forEach(x => document.getElementById('ptab-'+x).classList.toggle('on', x===p));
  populateModels();
}
function populateModels() {
  const sel = document.getElementById('ai-model');
  sel.replaceChildren(...MODELS[curProvider].map(m => option(m, m)));
}
function toggleEye() {
  const inp = document.getElementById('ai-key');
  inp.type = inp.type === 'password' ? 'text' : 'password';
}
async function saveAI() {
  const key = document.getElementById('ai-key').value.trim();
  const model = document.getElementById('ai-model').value;
  const prom = document.getElementById('prom-url').value.trim();
  const git = document.getElementById('cfg-git').value.trim();
  const autoAi = document.getElementById('auto-ai').checked;
  const payload = {
    llm_provider: curProvider,
    llm_model: model,
    auto_ai_narrative: autoAi,
  };
  if (key) payload.llm_api_key = key;
  if (prom) payload.prometheus_url = prom;
  if (document.getElementById('clear-prom-creds').checked) payload.clear_prometheus_credentials = true;
  if (git) payload.default_git_repo = git;
  try {
    const r = await fetch('/api/settings', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    if (!r.ok) throw new Error(await r.text());
    document.getElementById('clear-prom-creds').checked = false;
    document.getElementById('save-ok').style.display = 'block';
    setAIOn(true);
    setTimeout(closeAI, 1300);
  } catch (e) { alert('Failed: ' + e.message); }
}
async function checkAI() {
  try {
    const r = await fetch('/api/settings');
    const s = await r.json();
    if (s.default_git_repo) document.getElementById('git-repo').placeholder = s.default_git_repo;
    if (s.prometheus_url) {
      document.getElementById('prom-url').value = s.prometheus_url;
      document.getElementById('prom-chip').style.opacity = '1';
    }
    if (s.default_git_repo) document.getElementById('cfg-git').value = s.default_git_repo;
    if (s.auto_ai_narrative) document.getElementById('auto-ai').checked = true;
    if (s.llm_api_key_set && s.llm_provider) {
      curProvider = s.llm_provider;
      setAIOn(true);
      if (s.llm_api_key_set && s.llm_deps_installed === false) {
        showErr('AI key saved but LLM packages missing. Run: ' + (s.llm_install_hint || "pip install 'signalpilot[llm]'"));
      }
    }
  } catch {}
}
async function checkCluster() {
  const pill = document.getElementById('cluster-pill');
  try {
    const r = await fetch('/health');
    const h = await r.json();
    if (h.kube_reachable) {
      pill.textContent = 'Cluster connected';
      pill.className = 'cluster-pill ok';
    } else {
      pill.textContent = 'Cluster degraded';
      pill.className = 'cluster-pill degraded';
    }
  } catch {
    pill.textContent = 'Cluster unreachable';
    pill.className = 'cluster-pill degraded';
  }
}
async function runSizing() {
  const ns = document.getElementById('ns').value;
  if (!ns) { showErr('Select a namespace first.'); return; }
  const btn = document.getElementById('size-btn');
  const lbl = document.getElementById('size-lbl');
  const el = document.getElementById('size-results');
  btn.disabled = true;
  lbl.textContent = 'Scanning…';
  const note = (text, css) => node('div', text, '', css);
  const muted = 'color:var(--muted);font-size:.78rem';
  el.replaceChildren(note('Scanning workloads…', muted));
  try {
    const r = await fetch('/api/sizing/' + encodeURIComponent(ns));
    if (!r.ok) throw new Error((await r.json().catch(() => ({}))).detail || r.statusText);
    const data = await r.json();
    const warnings = (data.warnings || []).map(
      w => note('⚠ ' + w, 'color:#fde68a;font-size:.75rem;margin-bottom:.35rem'));
    if (!data.recommendations || !data.recommendations.length) {
      el.replaceChildren(...warnings, note(data.metrics_available === false
        ? 'Metrics-server unavailable — cannot compute usage-based recommendations.'
        : 'No sizing changes recommended.', muted + ';padding:.5rem 0'));
      return;
    }
    el.replaceChildren(...warnings, ...data.recommendations.slice(0, 12).map(rec => {
      const urg = rec.urgency || 'info';
      const memPct = rec.mem_saturation_pct != null ? Math.round(rec.mem_saturation_pct) + '% mem' : '';
      const cpuPct = rec.cpu_saturation_pct != null ? Math.round(rec.cpu_saturation_pct) + '% cpu' : '';
      const sat = [memPct, cpuPct].filter(Boolean).join(' · ');
      const info = node('div');
      info.append(
        node('div', `${rec.deployment}/${rec.container}`, 'size-dep'),
        node('div', rec.rationale + (sat ? ' · ' + sat : ''), 'size-meta'));
      const row = node('div', undefined, 'size-row');
      row.append(info, node('span', urg.toUpperCase(), `size-urg ${urg}`));
      return row;
    }));
  } catch (e) {
    el.replaceChildren(note(e.message, 'color:#fca5a5;font-size:.78rem'));
  } finally {
    btn.disabled = false;
    lbl.textContent = 'Scan sizing';
  }
}
function setAIOn(on) {
  document.getElementById('ai-dot').classList.toggle('on', on);
  document.getElementById('ai-lbl').textContent = on
    ? (curProvider.charAt(0).toUpperCase() + curProvider.slice(1)) + ' AI ✓'
    : 'Configure AI';
  const chip = document.getElementById('ai-chip');
  chip.style.opacity = on ? '1' : '.4';
  if (on) document.getElementById('ai-sdot').style.cssText = 'background:var(--green)';
}

/* ── RECENT ── */
async function loadRecent() {
  const el = document.getElementById('recent');
  try {
    const r = await fetch('/api/analyses');
    const rows = await r.json();
    if (!rows.length) {
      el.replaceChildren(node('div', 'No analyses yet — run one above', '',
        'color:var(--muted);font-size:.8rem;text-align:center;padding:1rem 0'));
      return;
    }
    el.replaceChildren(...rows.slice(0, 8).map(row => {
      const sev = row.top_severity || 'ok';
      const badge = sev === 'critical' ? 'b-crit' : sev === 'high' ? 'b-high' : 'b-ok';
      const label = row.deployment ? `${row.namespace}/${row.deployment}` : row.namespace;
      const ai = row.ai_polished ? ' · AI ✓' : '';
      const link = node('a', undefined, 'recent-item', 'text-decoration:none;color:inherit');
      link.href = '/analyze/result/' + encodeURIComponent(row.id);
      const info = node('div');
      info.append(
        node('div', label, 'ri-ns'),
        node('div', `${row.finding_count} finding(s) · ${row.id}${ai}`, 'ri-meta'));
      link.append(info, node('span', 'VIEW', `badge ${badge}`));
      return link;
    }));
  } catch {
    el.replaceChildren(node('div', 'Could not load history', '',
      'color:var(--muted);font-size:.8rem;padding:1rem 0'));
  }
}
</script>
</body>
</html>"""


# ── App factory ────────────────────────────────────────────────────────────────


def create_app(
    allowed_hosts: Optional[Iterable[str]] = None,
    loadtest: Optional["LoadTestManager"] = None,
) -> FastAPI:
    """Construct and return the FastAPI application.

    *allowed_hosts* defaults to ``web_allowed_hosts``; *loadtest* to a manager that samples
    the cluster from kubeconfig.
    """
    from signalpilot.analysis.loadtest import LoadTestError

    if allowed_hosts is None:
        from signalpilot.config import get_settings

        allowed_hosts = get_settings().web_allowed_hosts
    manager = loadtest if loadtest is not None else _default_loadtest_manager()

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        yield
        manager.shutdown()

    web_app = FastAPI(title="SignalPilot Dashboard", version=__version__, lifespan=lifespan)
    web_app.add_middleware(LocalOnlyMiddleware, allowed_hosts=list(allowed_hosts))

    @web_app.exception_handler(LoadTestError)
    async def loadtest_error(_: Request, exc: LoadTestError) -> JSONResponse:
        return JSONResponse({"detail": exc.message}, status_code=exc.status_code)

    # ── Health ──────────────────────────────────────────────────────────────

    @web_app.get("/health")
    def health() -> dict:
        kube_ok = False
        try:
            _load_kube()
            from kubernetes import client

            client.CoreV1Api().get_api_resources()
            kube_ok = True
        except Exception:
            pass
        return {
            "status": "ok" if kube_ok else "degraded",
            "kube_reachable": kube_ok,
            "ts": datetime.utcnow().isoformat(),
        }

    # ── Dashboard ───────────────────────────────────────────────────────────

    @web_app.get("/", response_class=HTMLResponse)
    def dashboard() -> HTMLResponse:
        return HTMLResponse(
            content=_render_dashboard(),
            headers={
                "Cache-Control": "no-store, no-cache, must-revalidate",
                "Pragma": "no-cache",
            },
        )

    # ── Cluster introspection ───────────────────────────────────────────────

    @web_app.get("/api/namespaces")
    def list_namespaces() -> list[str]:
        try:
            from kubernetes import client

            _load_kube()
            items = client.CoreV1Api().list_namespace().items
            return sorted(ns.metadata.name for ns in items)
        except Exception as exc:
            raise HTTPException(status_code=500, detail=f"Failed to list namespaces: {exc}")

    @web_app.get("/api/deployments/{namespace}")
    def list_deployments(namespace: str) -> list[str]:
        if not _NAMESPACE_RE.match(namespace):
            raise HTTPException(status_code=400, detail=f"Invalid namespace name: '{namespace}'")
        try:
            from kubernetes import client
            from kubernetes.client.exceptions import ApiException

            _load_kube()
            try:
                # Verify namespace exists first
                client.CoreV1Api().read_namespace(namespace)
            except ApiException as exc:
                if exc.status == 404:
                    raise HTTPException(status_code=404, detail=f"Namespace '{namespace}' does not exist")
                raise HTTPException(status_code=502, detail=f"K8s API error: {exc.reason}")
            items = client.AppsV1Api().list_namespaced_deployment(namespace).items
            return sorted(d.metadata.name for d in items)
        except HTTPException:
            raise
        except Exception as exc:
            raise HTTPException(status_code=500, detail=str(exc))

    # ── BYOK AI settings ────────────────────────────────────────────────────

    @web_app.get("/api/settings")
    def get_settings_api() -> dict:
        from pathlib import Path

        from signalpilot.collectors.prometheus import split_userinfo
        from signalpilot.config import get_settings
        from signalpilot.narrate.deps import llm_deps_available
        from signalpilot.storage.config_store import load_user_config

        s = get_settings()
        user = load_user_config(Path(s.data_dir))
        provider = s.llm_provider or ""
        return {
            "llm_provider": provider,
            "llm_model": s.llm_model or "",
            "llm_api_key_set": bool(s.llm_api_key),
            "llm_deps_installed": bool(provider and llm_deps_available(provider)),
            "llm_install_hint": "pip install 'signalpilot[llm]'",
            "prometheus_url": split_userinfo(s.prometheus_url or "")[0],
            "default_git_repo": user.default_git_repo or s.git_repo or "",
            "auto_ai_narrative": user.auto_ai_narrative,
        }

    @web_app.post("/api/settings")
    def update_settings_api(payload: SettingsUpdate) -> dict:
        from pathlib import Path

        from signalpilot.collectors.prometheus import (
            REDACTED_URL,
            split_userinfo,
            validate_prometheus_url,
        )
        from signalpilot.config import get_settings
        from signalpilot.storage.config_store import load_user_config, save_user_config

        settings = get_settings()
        cfg = load_user_config(Path(settings.data_dir))
        updates = payload.model_dump(exclude_none=True, exclude={"clear_prometheus_credentials"})
        current = cfg.prometheus_url or settings.prometheus_url
        shown = split_userinfo(current)[0] if current else None
        submitted = updates.get("prometheus_url")
        if submitted and submitted != shown and submitted != REDACTED_URL:
            # Newly typed: keep it as entered, credentials included.
            try:
                validate_prometheus_url(submitted)
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
        elif payload.clear_prometheus_credentials and shown:
            updates["prometheus_url"] = None if shown == REDACTED_URL else shown
        else:
            # The form posts back the redacted URL; keep the stored one with its credentials.
            updates.pop("prometheus_url", None)
        if updates:
            cfg = cfg.model_copy(update=updates)
            save_user_config(Path(settings.data_dir), cfg)
        get_settings.cache_clear()
        return {"status": "ok"}

    # ── Streaming analysis ──────────────────────────────────────────────────

    @web_app.get("/analyze/stream")
    def analyze_stream(
        namespace: str,
        deployment: Optional[str] = None,
        git_repo: Optional[str] = None,
        all_deployments: bool = False,
    ) -> StreamingResponse:
        if not _NAMESPACE_RE.match(namespace):

            async def _invalid():
                yield (
                    f"data: {json.dumps({'type': 'error', 'message': f'Invalid namespace name: {namespace}'})}\n\n"
                )

            return StreamingResponse(_invalid(), media_type="text/event-stream")

        async def event_gen():
            loop = asyncio.get_event_loop()
            queue: asyncio.Queue[dict] = asyncio.Queue()
            sem = _get_semaphore()

            def emit(ev: dict) -> None:
                loop.call_soon_threadsafe(queue.put_nowait, ev)

            def worker() -> None:
                if not sem.acquire(blocking=False):
                    emit(
                        {
                            "type": "error",
                            "message": "Too many analyses running. Please retry shortly.",
                        }
                    )
                    return
                try:
                    from kubernetes import client as kc
                    from kubernetes.client.exceptions import ApiException

                    from signalpilot.analysis.options import AnalysisOptions

                    _load_kube()

                    emit({"type": "progress", "pct": 10, "step": "Validating namespace…", "step_id": "validate"})
                    try:
                        kc.CoreV1Api().read_namespace(namespace)
                    except ApiException as exc:
                        if exc.status == 404:
                            emit(
                                {
                                    "type": "error",
                                    "message": f"Namespace '{namespace}' does not exist in the cluster.",
                                }
                            )
                        else:
                            emit({"type": "error", "message": f"K8s API error: {exc.reason}"})
                        return

                    batch_mode = all_deployments or deployment == "__all__"
                    if batch_mode:
                        from signalpilot.analysis.batch import list_deployments, run_all_deployments

                        try:
                            dep_names = list_deployments(namespace)
                        except Exception as exc:
                            emit({"type": "error", "message": f"Failed to list deployments: {exc}"})
                            return
                        if not dep_names:
                            emit(
                                {
                                    "type": "error",
                                    "message": f"No deployments found in namespace '{namespace}'.",
                                }
                            )
                            return
                        emit(
                            {
                                "type": "progress",
                                "pct": 12,
                                "step": f"Starting batch scan of {len(dep_names)} deployment(s)…",
                                "step_id": "batch",
                                "current": 0,
                                "total": len(dep_names),
                            }
                        )

                        result: dict = {}
                        options = AnalysisOptions(
                            namespace=namespace,
                            git_repo=git_repo,
                        )

                        def on_batch(ev: dict) -> None:
                            emit(
                                {
                                    "type": "progress",
                                    "pct": ev.get("pct", 50),
                                    "step": ev.get("label", "Analyzing…"),
                                    "step_id": ev.get("step_id", "batch"),
                                    "current": ev.get("current", 0),
                                    "total": ev.get("total", len(dep_names)),
                                    "deployment": ev.get("deployment"),
                                }
                            )

                        def _run_batch() -> None:
                            try:
                                result["analysis"] = run_all_deployments(options, on_batch)
                            except Exception as exc:  # noqa: BLE001
                                result["error"] = exc

                        t = threading.Thread(target=_run_batch, daemon=True)
                        t.start()
                        t.join(timeout=600)
                        if t.is_alive():
                            emit(
                                {
                                    "type": "error",
                                    "message": "Batch analysis timed out after 10 minutes.",
                                }
                            )
                            return
                        if "error" in result:
                            emit({"type": "error", "message": _format_analysis_error(result["error"])})
                            return
                        analysis = result["analysis"]

                        from pathlib import Path

                        from signalpilot.config import get_settings
                        from signalpilot.storage.config_store import load_user_config

                        user_cfg = load_user_config(Path(get_settings().data_dir))
                        if user_cfg.auto_ai_narrative and get_settings().llm_api_key:
                            emit(
                                {
                                    "type": "progress",
                                    "pct": 94,
                                    "step": "Applying AI narrative…",
                                    "step_id": "narrate",
                                }
                            )
                            try:
                                from signalpilot.narrate.apply import apply_ai_narrative

                                analysis = apply_ai_narrative(analysis.id)
                            except Exception as exc:
                                logger.warning("AI narrative phase failed (batch): %s", exc)

                        emit({"type": "progress", "pct": 98, "step": "Rendering report…", "step_id": "render"})
                        _report_cache.pop(analysis.id, None)
                        emit(
                            {
                                "type": "complete",
                                "analysis_id": analysis.id,
                                "url": f"/analyze/result/{analysis.id}",
                            }
                        )
                        return

                    if deployment:
                        emit(
                            {
                                "type": "progress",
                                "pct": 18,
                                "step": f"Verifying deployment '{deployment}'…",
                            }
                        )
                        try:
                            deps = kc.AppsV1Api().list_namespaced_deployment(namespace).items
                            names = [d.metadata.name for d in deps]
                            if deployment not in names:
                                avail = ", ".join(names) if names else "none"
                                emit(
                                    {
                                        "type": "error",
                                        "message": (
                                            f"Deployment '{deployment}' not found in '{namespace}'. "
                                            f"Available: {avail}"
                                        ),
                                    }
                                )
                                return
                        except ApiException as exc:
                            emit(
                                {
                                    "type": "error",
                                    "message": f"K8s API error checking deployment: {exc.reason}",
                                }
                            )
                            return

                    emit({"type": "progress", "pct": 25, "step": "Collecting Kubernetes signals…", "step_id": "collect", "phase": "observe"})

                    from signalpilot.analysis.pipeline import AnalysisPipeline, ProgressEvent
                    from signalpilot.web.analysis_runner import AnalysisRunner

                    options = AnalysisOptions(
                        namespace=namespace,
                        deployment=deployment,
                        git_repo=git_repo,
                    )

                    def run_analysis(**kwargs):
                        progress_events: list[dict] = []

                        def on_progress(ev: ProgressEvent) -> None:
                            payload = {
                                "type": "progress",
                                "pct": ev.pct,
                                "step": ev.label,
                                "step_id": ev.step_id,
                                "phase": ev.phase,
                                "collector": ev.collector,
                                "current": ev.current,
                                "total": ev.total,
                            }
                            progress_events.append(payload)
                            emit(payload)

                        return AnalysisPipeline().run(options, None, True, on_progress=on_progress)

                    try:
                        analysis = AnalysisRunner(sem).run(
                            run_analysis, timeout_s=600.0, acquire_sem=False
                        )
                    except TimeoutError as exc:
                        emit({"type": "error", "message": str(exc)})
                        return
                    except Exception as exc:  # noqa: BLE001
                        emit({"type": "error", "message": _format_analysis_error(exc)})
                        return

                    from pathlib import Path

                    from signalpilot.config import get_settings
                    from signalpilot.storage.config_store import load_user_config

                    user_cfg = load_user_config(Path(get_settings().data_dir))
                    if user_cfg.auto_ai_narrative and get_settings().llm_api_key:
                        emit(
                            {
                                "type": "progress",
                                "pct": 92,
                                "step": "Applying AI narrative (phase 2)…",
                                "phase": "explain",
                            }
                        )
                        try:
                            from signalpilot.narrate.apply import apply_ai_narrative

                            analysis = apply_ai_narrative(analysis.id)
                        except Exception as exc:
                            logger.warning("AI narrative phase failed: %s", exc)

                    emit({"type": "progress", "pct": 95, "step": "Rendering report…", "step_id": "render", "phase": "deliver"})
                    _report_cache.pop(analysis.id, None)
                    emit(
                        {
                            "type": "complete",
                            "analysis_id": analysis.id,
                            "url": f"/analyze/result/{analysis.id}",
                        }
                    )
                    return

                except Exception as exc:  # noqa: BLE001
                    emit({"type": "error", "message": str(exc)})
                finally:
                    sem.release()

            threading.Thread(target=worker, daemon=True).start()

            while True:
                try:
                    ev = await asyncio.wait_for(queue.get(), timeout=300.0)
                    yield f"data: {json.dumps(ev)}\n\n"
                    if ev["type"] in ("complete", "error"):
                        break
                except asyncio.TimeoutError:
                    yield f"data: {json.dumps({'type': 'heartbeat'})}\n\n"

        return StreamingResponse(
            event_gen(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
        )

    @web_app.get("/api/sizing/{namespace}")
    def sizing_scan(namespace: str) -> JSONResponse:
        if not _NAMESPACE_RE.match(namespace):
            raise HTTPException(status_code=400, detail=f"Invalid namespace name: '{namespace}'")
        try:
            from signalpilot.analysis.sizing import scan_namespace_sizing

            report = scan_namespace_sizing(namespace)
            return JSONResponse(
                content={
                    "namespace": report.namespace,
                    "ts": report.ts.isoformat(),
                    "metrics_available": report.metrics_available,
                    "warnings": report.warnings,
                    "critical_count": report.critical_count,
                    "high_count": report.high_count,
                    "recommendations": [
                        {
                            "deployment": r.deployment,
                            "container": r.container,
                            "urgency": r.urgency.value,
                            "cpu_request": r.cpu_request,
                            "cpu_limit": r.cpu_limit,
                            "mem_request": r.mem_request,
                            "mem_limit": r.mem_limit,
                            "recommended_cpu_request": r.recommended_cpu_request,
                            "recommended_cpu_limit": r.recommended_cpu_limit,
                            "recommended_mem_request": r.recommended_mem_request,
                            "recommended_mem_limit": r.recommended_mem_limit,
                            "cpu_saturation_pct": r.cpu_saturation_pct,
                            "mem_saturation_pct": r.mem_saturation_pct,
                            "rationale": r.rationale,
                            "kubectl_patch": r.kubectl_patch,
                        }
                        for r in report.recommendations
                    ],
                }
            )
        except Exception as exc:
            raise HTTPException(status_code=500, detail=str(exc)) from exc

    @web_app.get("/analyze/result/{analysis_id}", response_class=HTMLResponse)
    def analysis_result(analysis_id: str) -> HTMLResponse:
        from signalpilot.storage.analysis_store import StoredAnalysisError

        try:
            content = _load_report_html(analysis_id)
        except StoredAnalysisError as exc:
            raise HTTPException(status_code=500, detail=str(exc)) from exc
        if content is None:
            raise HTTPException(status_code=404, detail="Report not found or expired")
        return HTMLResponse(content=content)

    # ── Legacy synchronous endpoint (backwards compat) ──────────────────────

    @web_app.get("/analyze", response_class=HTMLResponse)
    def analyze_legacy(namespace: str, deployment: Optional[str] = None) -> HTMLResponse:
        if not _NAMESPACE_RE.match(namespace):
            return HTMLResponse(
                content=(
                    "<html><body style='background:#0f172a;color:#f87171;"
                    "font-family:monospace;padding:2rem'>"
                    f"<h2>Invalid Input</h2>"
                    f"<pre>Invalid namespace name: {html_lib.escape(namespace)}</pre>"
                    "</body></html>"
                ),
                status_code=400,
            )
        try:
            from kubernetes import client as kc
            from kubernetes.client.exceptions import ApiException

            _load_kube()
            try:
                kc.CoreV1Api().read_namespace(namespace)
            except ApiException as exc:
                if exc.status == 404:
                    return HTMLResponse(
                        content=(
                            "<html><body style='background:#0f172a;color:#f87171;"
                            "font-family:monospace;padding:2rem'>"
                            f"<h2>Namespace Not Found</h2>"
                            f"<pre>Namespace '{html_lib.escape(namespace)}' does not exist.</pre>"
                            "</body></html>"
                        ),
                        status_code=404,
                    )

            from signalpilot.analysis.options import AnalysisOptions
            from signalpilot.cli import _run_analysis
            from signalpilot.report.html import generate_html_report

            options = AnalysisOptions(namespace=namespace, deployment=deployment)
            analysis = _run_analysis(options, None, True)
            return HTMLResponse(content=generate_html_report(analysis))
        except HTTPException:
            raise
        except Exception as exc:
            return HTMLResponse(
                content=(
                    "<html><body style='background:#0f172a;color:#f87171;"
                    "font-family:monospace;padding:2rem'>"
                    f"<h2>Analysis Error</h2><pre>{html_lib.escape(str(exc))}</pre>"
                    "</body></html>"
                ),
                status_code=500,
            )

    # ── Analysis history ────────────────────────────────────────────────────

    @web_app.get("/api/analyses")
    def list_saved_analyses() -> list[dict]:
        try:
            from signalpilot.storage.analysis_store import AnalysisStore

            records = AnalysisStore().list_records()
            return [
                {
                    "id": r.id,
                    "namespace": r.namespace,
                    "deployment": r.deployment,
                    "finding_count": r.finding_count,
                    "top_severity": r.top_severity,
                    "degraded": r.degraded,
                    "ai_polished": r.ai_polished,
                    "ts": r.ts.isoformat(),
                }
                for r in records
            ]
        except Exception:
            return []

    @web_app.post("/api/analyses/{analysis_id}/narrate")
    def narrate_analysis(analysis_id: str) -> dict:
        """Phase 2: apply LLM narrative to a saved analysis."""
        from signalpilot.narrate.apply import apply_ai_narrative

        try:
            analysis = apply_ai_narrative(analysis_id)
        except ValueError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except Exception as exc:
            raise HTTPException(status_code=500, detail=str(exc)) from exc
        _report_cache.pop(analysis_id, None)
        return {"status": "ok", "analysis_id": analysis.id, "ai_polished": analysis.ai_polished}

    @web_app.get("/api/analyses/{analysis_id}")
    def get_saved_analysis(analysis_id: str) -> JSONResponse:
        from signalpilot.storage.analysis_store import AnalysisStore

        store = AnalysisStore()
        analysis = store.load(analysis_id)
        if analysis is None:
            raise HTTPException(status_code=404, detail=f"Analysis '{analysis_id}' not found")
        return JSONResponse(content=analysis.model_dump(mode="json"))

    # ── Load-test mode (perfsage-spec protocols, section 3) ─────────────────

    @web_app.post("/api/loadtest/runs")
    async def loadtest_start(request: Request) -> JSONResponse:
        context = await _loadtest_body(request, required=True)
        run, _created = await run_in_threadpool(manager.start, context)
        # 201 also when the run was already announced: starting is idempotent (protocols §3).
        return JSONResponse({"run_id": run.run_id}, status_code=201)

    @web_app.post("/api/loadtest/runs/{run_id}/end")
    async def loadtest_end(run_id: str, request: Request) -> JSONResponse:
        body = await _loadtest_body(request, required=False)
        run = manager.end(run_id, body)
        return JSONResponse({"run_id": run.run_id, "analysis_id": run.analysis_id}, status_code=202)

    @web_app.get("/api/loadtest/runs/{run_id}")
    def loadtest_status(run_id: str) -> dict[str, Any]:
        return manager.get(run_id).status()

    return web_app
