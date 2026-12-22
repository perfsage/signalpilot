"""
PerfSage SignalPilot CLI.

Commands:
  analyze  — Run full RCA analysis on a namespace/deployment
  watch    — Watch for deploys and auto-analyze (continuous)
  gate     — CI/CD gate: exit non-zero if findings above threshold
  serve    — Launch web dashboard and load-test mode API (alias: ui)
  replay   — Analyse a recording (analyze --record) offline
  mcp      — Read-only MCP server on stdio for agents
  verify   — Compare current state against a saved baseline
  config   — Show or persist user settings (git repo, LLM, Prometheus)
"""
from __future__ import annotations

import logging
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from signalpilot.analysis.options import AnalysisOptions
from signalpilot.analysis.window import (
    TimeWindow,
    WindowError,
    default_baseline,
    parse_window,
    validate_baseline,
)
from signalpilot.config import get_settings
from signalpilot.models import Analysis, Severity
from signalpilot.report.json_envelope import dumps_envelope, to_envelope

app = typer.Typer(
    name="signalpilot",
    help="PerfSage SignalPilot — Kubernetes RCA copilot",
    no_args_is_help=True,
)
config_app = typer.Typer(help="Persist settings to .signalpilot/config.json")
app.add_typer(config_app, name="config")
console = Console()
err_console = Console(stderr=True)
logger = logging.getLogger(__name__)


def _run_analysis(
    options: AnalysisOptions,
    output: Optional[Path] = None,
    quiet: bool = False,
    on_progress=None,
) -> Analysis:
    """Core analysis pipeline. Returns Analysis object."""
    from signalpilot.analysis.pipeline import AnalysisPipeline

    return AnalysisPipeline().run(options, output, quiet, on_progress=on_progress)


_WINDOW_HELP = (
    "Analyse START..END instead of the latest deploy "
    "(RFC 3339 with offset, epoch s/ms, now, now-30m)"
)
_BASELINE_HELP = "Baseline START..END (default: the same length just before --window)"
_RUN_ID_HELP = "Load-test run id recorded on the analysis (needs --window)"
_FORMAT_HELP = "Output format: text (default) or json (versioned envelope on stdout)"


def _shown_url(url: Optional[str]) -> str:
    """*url* without any credentials, for display."""
    from signalpilot.collectors.prometheus import split_userinfo

    return split_userinfo(url)[0] if url else ""


def _json_mode(output_format: str) -> bool:
    if output_format not in ("text", "json"):
        raise typer.BadParameter(f"'{output_format}' is not one of: text, json", param_hint="--format")
    return output_format == "json"


def _window_options(
    window: Optional[str], baseline_window: Optional[str], run_id: Optional[str]
) -> tuple[Optional[TimeWindow], Optional[TimeWindow]]:
    if window is None:
        if baseline_window is not None or run_id is not None:
            raise typer.BadParameter(
                "--baseline-window and --run-id need --window", param_hint="--window"
            )
        return None, None
    now = datetime.now(timezone.utc)
    try:
        parsed = parse_window(window, now)
        fallback = default_baseline(parsed) if baseline_window is None else None
    except WindowError as exc:
        raise typer.BadParameter(
            f"invalid value '{window}': {exc}", param_hint="--window"
        ) from exc
    if baseline_window is None:
        return parsed, fallback
    try:
        baseline = parse_window(baseline_window, now)
        validate_baseline(baseline, parsed)
    except WindowError as exc:
        raise typer.BadParameter(
            f"invalid value '{baseline_window}': {exc}", param_hint="--baseline-window"
        ) from exc
    return parsed, baseline


def _run_or_exit(
    options: AnalysisOptions,
    output: Optional[Path],
    *,
    pipeline_quiet: bool,
    show_errors: bool,
    json_mode: bool,
) -> Analysis:
    try:
        return _run_analysis(options, output, pipeline_quiet or json_mode)
    except (ValueError, RuntimeError) as exc:
        if json_mode:
            err_console.print(str(exc), markup=False)
        elif show_errors:
            console.print(f"[red]{escape(str(exc))}[/red]")
        raise typer.Exit(1) from exc


def _run_batch_or_exit(
    options: AnalysisOptions, output: Optional[Path], *, quiet: bool, json_mode: bool
) -> Analysis:
    from signalpilot.analysis.batch import run_all_deployments

    try:
        analysis = run_all_deployments(options)
    except ValueError as exc:
        if json_mode:
            err_console.print(str(exc), markup=False)
        elif not quiet:
            console.print(f"[red]{escape(str(exc))}[/red]")
        raise typer.Exit(1) from exc
    if output:
        from signalpilot.report.html import generate_html_report

        generate_html_report(analysis, output_path=output)
        if not quiet and not json_mode:
            console.print(f"[green]Report written to {escape(str(output))}[/green]")
    return analysis


def _echo_envelope(analysis: Analysis) -> None:
    try:
        body = dumps_envelope(to_envelope(analysis))
    except ValueError as exc:
        err_console.print(str(exc), markup=False, soft_wrap=True)
        raise typer.Exit(1) from exc
    typer.echo(body)


def _deliver(
    analysis: Analysis,
    *,
    json_out: Optional[Path],
    quiet: bool,
    json_mode: bool,
    slack: bool,
    gate: bool,
    saved: bool = True,
) -> None:
    settings = get_settings()
    if json_out:
        json_out.write_text(analysis.model_dump_json(indent=2))
    if json_mode:
        _echo_envelope(analysis)
    elif not quiet:
        _print_analysis(analysis, saved=saved)
    if slack and settings.slack_webhook_url:
        from signalpilot.integrations.slack import send_slack_alert

        send_slack_alert(analysis, settings.slack_webhook_url)
    if gate:
        from signalpilot.integrations.gate import gate_check

        out = err_console if json_mode else console
        threshold = settings.gate_severity_threshold
        if analysis.degraded:
            out.print("[red]Gate FAILED: analysis ran in degraded mode[/red]")
            raise typer.Exit(1)
        if not gate_check(analysis, threshold):
            out.print(f"[red]Gate FAILED: findings at or above {threshold.value}[/red]")
            raise typer.Exit(1)


@app.command()
def analyze(
    namespace: str = typer.Argument(..., help="Kubernetes namespace to analyze"),
    deployment: Optional[str] = typer.Option(
        None, "--deployment", "-d", help="Specific deployment name"
    ),
    all_deployments: bool = typer.Option(
        False,
        "--all-deployments",
        "-a",
        help="Analyze every deployment in the namespace (merged report)",
    ),
    git_repo: Optional[str] = typer.Option(
        None, "--git-repo", "-g", help="App git repo URL or local path for code correlation"
    ),
    output: Optional[Path] = typer.Option(
        None, "--output", "-o", help="Write HTML report to this path"
    ),
    json_out: Optional[Path] = typer.Option(
        None, "--json-out", help="Write JSON analysis dump to this path"
    ),
    deep_network: bool = typer.Option(
        False, "--deep-network", help="Enable packet-level network analysis"
    ),
    quiet: bool = typer.Option(False, "--quiet", "-q", help="Minimal output"),
    gate: bool = typer.Option(False, "--gate", help="Exit non-zero if findings above threshold"),
    slack: bool = typer.Option(False, "--slack", help="Send Slack alert if webhook configured"),
    ai: bool = typer.Option(
        False, "--ai", help="Run LLM narrative polish after deterministic analysis (phase 2)"
    ),
    window: Optional[str] = typer.Option(None, "--window", help=_WINDOW_HELP),
    baseline_window: Optional[str] = typer.Option(None, "--baseline-window", help=_BASELINE_HELP),
    run_id: Optional[str] = typer.Option(None, "--run-id", help=_RUN_ID_HELP),
    output_format: str = typer.Option("text", "--format", help=_FORMAT_HELP),
    record: Optional[Path] = typer.Option(
        None, "--record",
        help="Also save the collected evidence to this .json or .json.gz file for signalpilot replay",
    ),
) -> None:
    """Run full RCA analysis on a namespace."""
    json_mode = _json_mode(output_format)
    analysis_window, baseline = _window_options(window, baseline_window, run_id)
    if record is not None:
        from signalpilot.analysis.recording import RecordingError, check_recording_path

        if all_deployments:
            raise typer.BadParameter(
                "recording is per deployment; it cannot be combined with --all-deployments",
                param_hint="--record",
            )
        try:
            check_recording_path(record)
        except RecordingError as exc:
            raise typer.BadParameter(str(exc), param_hint="--record") from exc
    if all_deployments:
        if analysis_window is not None:
            raise typer.BadParameter(
                "window analysis of all deployments is not supported in 1.1", param_hint="--window"
            )
        options = AnalysisOptions(
            namespace=namespace, git_repo=git_repo, deep_network=deep_network, run_ai=ai
        )
        analysis = _run_batch_or_exit(options, output, quiet=quiet, json_mode=json_mode)
    else:
        options = AnalysisOptions(
            namespace=namespace,
            deployment=deployment,
            git_repo=git_repo,
            deep_network=deep_network,
            run_ai=ai,
            window=analysis_window,
            baseline=baseline,
            run_id=run_id,
            record_to=record,
        )
        analysis = _run_or_exit(
            options, output, pipeline_quiet=quiet, show_errors=not quiet, json_mode=json_mode
        )
    _deliver(analysis, json_out=json_out, quiet=quiet, json_mode=json_mode, slack=slack, gate=gate)


@app.command()
def replay(
    recording_path: Path = typer.Argument(..., help="Recording written by analyze --record"),
    output: Optional[Path] = typer.Option(
        None, "--output", "-o", help="Write HTML report to this path"
    ),
    json_out: Optional[Path] = typer.Option(
        None, "--json-out", help="Write JSON analysis dump to this path"
    ),
    quiet: bool = typer.Option(False, "--quiet", "-q", help="Minimal output"),
    output_format: str = typer.Option("text", "--format", help=_FORMAT_HELP),
) -> None:
    """Analyse a recording again, offline: no cluster is needed and nothing is saved."""
    from signalpilot.analysis.pipeline import AnalysisPipeline
    from signalpilot.analysis.recording import RecordingError, read_recording

    json_mode = _json_mode(output_format)
    try:
        recording = read_recording(recording_path)
    except RecordingError as exc:
        if json_mode:
            err_console.print(str(exc), markup=False)
        else:
            console.print(f"[red]{escape(str(exc))}[/red]")
        raise typer.Exit(1) from exc
    analysis = AnalysisPipeline().replay(recording, output, quiet=quiet or json_mode)
    _deliver(
        analysis, json_out=json_out, quiet=quiet, json_mode=json_mode, slack=False, gate=False, saved=False
    )


@app.command("mcp")
def mcp_command(
    replay_dir: Optional[Path] = typer.Option(
        None, "--replay",
        help="Answer from the recordings (*.json, *.json.gz) in this directory instead of the cluster",
    ),
) -> None:
    """Run the read-only MCP server on stdio, for Claude, Cursor and other agents."""
    try:
        from signalpilot.mcp.server import build_server
    except ImportError as exc:
        if (exc.name or "").split(".")[0] != "mcp":
            raise
        err_console.print(
            "signalpilot mcp needs the MCP SDK: pip install 'perfsage-signalpilot[mcp]'", markup=False
        )
        raise typer.Exit(2) from exc
    from signalpilot.mcp.sources import LiveSource, ReplaySource, Source, ToolInputError
    from signalpilot.mcp.tools import Investigator

    source: Source
    try:
        source = ReplaySource(replay_dir) if replay_dir is not None else LiveSource()
    except ToolInputError as exc:
        err_console.print(str(exc), markup=False)
        raise typer.Exit(2) from exc
    build_server(Investigator(source)).run("stdio")


@app.command()
def gate(
    namespace: str = typer.Argument(..., help="Namespace to check"),
    deployment: Optional[str] = typer.Option(None, "--deployment", "-d"),
    threshold: str = typer.Option(
        "high",
        "--threshold",
        "-t",
        help="Severity threshold: critical/high/medium/low",
    ),
    junit_xml: Optional[Path] = typer.Option(
        None, "--junit-xml", help="Write JUnit XML to this path"
    ),
    markdown: Optional[Path] = typer.Option(
        None, "--markdown", help="Write Markdown summary to this path"
    ),
    window: Optional[str] = typer.Option(None, "--window", help=_WINDOW_HELP),
    baseline_window: Optional[str] = typer.Option(None, "--baseline-window", help=_BASELINE_HELP),
    run_id: Optional[str] = typer.Option(None, "--run-id", help=_RUN_ID_HELP),
    output_format: str = typer.Option("text", "--format", help=_FORMAT_HELP),
) -> None:
    """CI/CD gate: exit 1 if findings at or above threshold severity."""
    json_mode = _json_mode(output_format)
    out = err_console if json_mode else console
    try:
        sev_threshold = Severity(threshold)
    except ValueError:
        out.print(
            f"[red]Invalid threshold '{escape(threshold)}'. Use: critical/high/medium/low/info[/red]"
        )
        raise typer.Exit(2)

    analysis_window, baseline = _window_options(window, baseline_window, run_id)
    options = AnalysisOptions(
        namespace=namespace,
        deployment=deployment,
        window=analysis_window,
        baseline=baseline,
        run_id=run_id,
    )
    analysis = _run_or_exit(options, None, pipeline_quiet=True, show_errors=True, json_mode=json_mode)

    from signalpilot.integrations.gate import (
        gate_check,
        generate_junit_xml,
        generate_markdown_summary,
    )

    if junit_xml:
        generate_junit_xml(analysis, junit_xml)
    md_summary = generate_markdown_summary(analysis)
    if markdown:
        markdown.write_text(md_summary)

    passed = gate_check(analysis, sev_threshold) and not analysis.degraded
    if json_mode:
        _echo_envelope(analysis)
    out.print(md_summary, markup=False)
    _print_coverage(analysis, out)

    if not passed:
        reason = "degraded collection" if analysis.degraded else f"{threshold.upper()}+ findings"
        out.print(f"[red bold]❌ Gate FAILED[/red bold]: {reason}")
        raise typer.Exit(1)
    out.print("[green bold]✅ Gate PASSED[/green bold]")


@app.command()
def serve(
    host: str = typer.Option("127.0.0.1", "--host"),
    port: int = typer.Option(8080, "--port"),
    allow_host: list[str] = typer.Option(
        [], "--allow-host",
        help="Extra host name the server answers to (repeatable); loopback names are always allowed",
    ),
) -> None:
    """Launch the web dashboard and the load-test mode API."""
    import uvicorn

    from signalpilot.web.app import create_app

    allowed = [*get_settings().web_allowed_hosts, *allow_host]
    wildcard = host in ("0.0.0.0", "::", "")
    if not wildcard:
        allowed.append(host)
    web_app = create_app(allowed_hosts=allowed)
    if wildcard:
        console.print(
            f"[yellow]Listening on every interface, but only these host names are served: "
            f"{escape(', '.join(dict.fromkeys(allowed)))}. Add others with --allow-host.[/yellow]"
        )
    console.print(f"[blue]Dashboard v2 at http://{host}:{port}[/blue]")
    console.print("[dim]Hard-refresh (Cmd+Shift+R) if you see an old basic UI[/dim]")
    console.print("[dim]Press Ctrl+C to stop the server[/dim]")
    uvicorn.run(web_app, host=host, port=port)


app.command(name="ui", help="Launch the web dashboard and the load-test mode API (alias of serve).")(serve)


@app.command()
def watch(
    namespace: str = typer.Argument(...),
    deployment: Optional[str] = typer.Option(None, "--deployment", "-d"),
    interval: int = typer.Option(60, "--interval", help="Poll interval in seconds"),
    output_dir: Optional[Path] = typer.Option(None, "--output-dir"),
    max_failures: int = typer.Option(
        0, "--max-failures", help="Exit after N consecutive failures (0 = never)"
    ),
) -> None:
    """Watch for changes and auto-analyze on new deploys."""
    from signalpilot.collectors.deploy import get_current_revision

    console.print(f"[blue]Watching {escape(namespace)} every {interval}s...[/blue]")
    last_revision: Optional[str] = None
    consecutive_failures = 0
    options = AnalysisOptions(namespace=namespace, deployment=deployment)

    while True:
        sleep_s = interval
        try:
            current_rev = None
            if deployment:
                current_rev = get_current_revision(namespace, deployment)
                if current_rev == last_revision and last_revision is not None:
                    consecutive_failures = 0
                    time.sleep(sleep_s)
                    continue

            analysis = _run_analysis(options, None, True)
            rev = analysis.deploy_change.to_revision if analysis.deploy_change else current_rev
            if rev != last_revision:
                last_revision = rev
                console.print(f"\n[bold]New deploy detected[/bold] (revision {escape(str(rev))})")
                _print_analysis(analysis)
                if output_dir:
                    output_dir.mkdir(parents=True, exist_ok=True)
                    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
                    out = output_dir / f"report_{ts}.html"
                    from signalpilot.report.html import generate_html_report

                    generate_html_report(analysis, output_path=out)
            consecutive_failures = 0
        except typer.Exit:
            consecutive_failures += 1
        except Exception as e:
            consecutive_failures += 1
            console.print(f"[yellow]Watch error ({consecutive_failures}): {escape(str(e))}[/yellow]")

        if max_failures and consecutive_failures >= max_failures:
            console.print(f"[red]Exiting after {max_failures} consecutive failures[/red]")
            raise typer.Exit(1)

        if consecutive_failures > 0:
            sleep_s = min(interval * (2 ** min(consecutive_failures - 1, 4)), 600)
        time.sleep(sleep_s)


@app.command()
def verify(
    namespace: str = typer.Argument(...),
    deployment: Optional[str] = typer.Option(None, "--deployment", "-d"),
    baseline_id: Optional[str] = typer.Option(
        None, "--baseline-id", help="Baseline analysis ID to compare against"
    ),
) -> None:
    """Verify current state against a saved baseline."""
    from signalpilot.storage.analysis_store import AnalysisStore
    from signalpilot.verification.store import VerificationStore

    store = AnalysisStore()
    compare_store = VerificationStore()

    options = AnalysisOptions(namespace=namespace, deployment=deployment)
    analysis = _run_analysis(options, None, False)

    if baseline_id:
        baseline = store.load(baseline_id)
        if baseline:
            comparison = compare_store.compare(baseline, analysis)
            console.print(Panel(comparison, title="Verification Result"))
        else:
            console.print(
                f"[yellow]Baseline '{escape(baseline_id)}' not found. "
                f"Saving current as baseline.[/yellow]"
            )
    else:
        console.print(f"[green]Baseline saved: {analysis.id}[/green]")

    _print_analysis(analysis)


@config_app.command("show")
def config_show() -> None:
    """Show persisted and effective settings (secrets redacted)."""
    from signalpilot.storage.config_store import load_user_config

    settings = get_settings()
    user = load_user_config(Path(settings.data_dir))
    console.print(f"[bold]Data dir:[/bold] {escape(settings.data_dir)}")
    console.print(f"[bold]Database:[/bold] {escape(str(Path(settings.data_dir) / 'signalpilot.db'))}")
    console.print(f"[bold]Prometheus:[/bold] {escape(_shown_url(settings.prometheus_url) or '(auto-detect in cluster)')}")
    console.print(f"[bold]Git repo default:[/bold] {escape(user.default_git_repo or settings.git_repo or '(none)')}")
    console.print(f"[bold]LLM provider:[/bold] {escape(settings.llm_provider or '(template only)')}")
    console.print(f"[bold]LLM key set:[/bold] {'yes' if settings.llm_api_key else 'no'}")
    if user.git_repos:
        console.print("[bold]Git repo map:[/bold]")
        for k, v in user.git_repos.items():
            console.print(f"  {escape(k)} → {escape(v)}")


@config_app.command("set")
def config_set(
    key: str = typer.Argument(..., help="Setting: prometheus-url, git-repo, llm-provider, llm-model, llm-api-key"),
    value: str = typer.Argument(..., help="Value to persist"),
) -> None:
    """Persist a setting to .signalpilot/config.json."""
    from signalpilot.config import get_settings
    from signalpilot.storage.config_store import load_user_config, save_user_config

    settings = get_settings()
    data_dir = Path(settings.data_dir)
    cfg = load_user_config(data_dir)

    mapping = {
        "prometheus-url": "prometheus_url",
        "git-repo": "default_git_repo",
        "llm-provider": "llm_provider",
        "llm-model": "llm_model",
        "llm-api-key": "llm_api_key",
    }
    field = mapping.get(key)
    if not field:
        console.print(f"[red]Unknown key '{escape(key)}'. Valid: {', '.join(mapping)}[/red]")
        raise typer.Exit(1)

    if field == "prometheus_url":
        from signalpilot.collectors.prometheus import validate_prometheus_url

        try:
            validate_prometheus_url(value)
        except ValueError as exc:
            err_console.print(str(exc), markup=False, soft_wrap=True)
            raise typer.Exit(2) from exc

    cfg = cfg.model_copy(update={field: value})
    save_user_config(data_dir, cfg)
    get_settings.cache_clear()
    console.print(f"[green]Saved {key} to {escape(str(data_dir / 'config.json'))}[/green]")


def _print_coverage(analysis: Analysis, out: Console) -> None:
    """List the sources that could only partly, or not at all, describe what was asked."""
    for coverage in analysis.source_coverage:
        if coverage.status in ("partial", "failed"):
            name = coverage.source.replace("_", " ").capitalize()
            out.print(
                f"{name} {coverage.status}: {coverage.detail}",
                style="yellow", markup=False, highlight=False, soft_wrap=True,
            )


def _print_analysis(analysis: Analysis, saved: bool = True) -> None:
    """Pretty-print analysis to console."""
    if analysis.degraded:
        console.print(
            Panel(
                "[yellow]⚠ Degraded analysis — some signal sources failed.[/yellow]",
                title="Collection Health",
            )
        )

    _print_coverage(analysis, console)

    if not analysis.findings:
        console.print(
            Panel("[green]✅ No significant issues detected.[/green]", title="SignalPilot Result")
        )
        return

    table = Table(
        title=escape(f"SignalPilot Findings — {analysis.namespace}"),
        show_header=True,
        header_style="bold cyan",
    )
    table.add_column("Sev", style="bold", min_width=8)
    table.add_column("Title", min_width=40)
    table.add_column("Target", min_width=20)
    table.add_column("Conf", justify="right")
    table.add_column("Top Fix", min_width=40)

    _SEV_COLOR = {
        Severity.CRITICAL: "red",
        Severity.HIGH: "orange1",
        Severity.MEDIUM: "yellow",
        Severity.LOW: "green",
        Severity.INFO: "blue",
    }

    for finding in analysis.findings:
        color = _SEV_COLOR.get(finding.severity, "white")
        fix_text = escape(finding.fixes[0].description[:40]) if finding.fixes else ""
        table.add_row(
            Text(finding.severity.value.upper(), style=color),
            escape(finding.title[:55]),
            escape(f"{finding.target.kind}/{finding.target.name}"),
            f"{finding.confidence:.0%}",
            fix_text,
        )

    console.print(table)

    if analysis.narrative:
        console.print(Panel(escape(analysis.narrative[:500]), title="Summary"))

    where = "saved in .signalpilot/signalpilot.db" if saved else "replayed, not saved"
    console.print(f"[dim]Analysis id: {analysis.id} ({where})[/dim]")


@app.command("history")
def history(
    limit: int = typer.Option(10, "--limit", "-n", help="Number of recent analyses to show"),
    namespace: Optional[str] = typer.Option(None, "--namespace", "-ns"),
) -> None:
    """List recent persisted analyses from the local SQLite database."""
    from signalpilot.storage.analysis_store import AnalysisStore

    store = AnalysisStore()
    records = store.list_records(namespace=namespace, limit=limit)
    if not records:
        console.print("[dim]No saved analyses yet. Run: signalpilot analyze <namespace>[/dim]")
        return

    table = Table(title="Recent Analyses", show_header=True, header_style="bold cyan")
    table.add_column("ID", min_width=12)
    table.add_column("When", min_width=18)
    table.add_column("Target", min_width=24)
    table.add_column("Findings", justify="right")
    table.add_column("AI", justify="center")

    for rec in records:
        target = f"{rec.namespace}/{rec.deployment}" if rec.deployment else rec.namespace
        table.add_row(
            rec.id,
            rec.ts.strftime("%Y-%m-%d %H:%M"),
            escape(target),
            str(rec.finding_count),
            "✓" if rec.ai_polished else "—",
        )
    console.print(table)


@app.command("narrate")
def narrate(
    analysis_id: str = typer.Argument(..., help="Analysis ID from history or analyze output"),
) -> None:
    """Phase 2: apply LLM narrative polish to a saved analysis."""
    from signalpilot.narrate.apply import apply_ai_narrative

    try:
        analysis = apply_ai_narrative(analysis_id)
    except ValueError as exc:
        console.print(f"[red]{escape(str(exc))}[/red]")
        raise typer.Exit(1) from exc
    except RuntimeError as exc:
        console.print(f"[yellow]{escape(str(exc))}[/yellow]")
        raise typer.Exit(1) from exc

    console.print(f"[green]AI narrative applied to {escape(analysis_id)}[/green]")
    if analysis.narrative:
        console.print(Panel(escape(analysis.narrative[:800]), title="AI Narrative"))


@app.command("size")
def size_cmd(
    namespace: str = typer.Argument(..., help="Namespace to scan for resource sizing"),
    output: Optional[Path] = typer.Option(
        None, "--output", "-o", help="Write Markdown report to this path"
    ),
) -> None:
    """Scan namespace workloads and recommend CPU/memory requests & limits."""
    from signalpilot.analysis.sizing import scan_namespace_sizing

    try:
        report = scan_namespace_sizing(namespace)
    except Exception as exc:
        console.print(f"[red]Sizing scan failed: {escape(str(exc))}[/red]")
        raise typer.Exit(1) from exc

    if report.warnings:
        for w in report.warnings:
            console.print(f"[yellow]⚠ {escape(w)}[/yellow]")

    if not report.recommendations:
        if not report.metrics_available:
            console.print(
                f"[yellow]Metrics-server unavailable — cannot scan usage for '{escape(namespace)}'[/yellow]"
            )
        else:
            console.print(f"[green]No sizing recommendations for '{escape(namespace)}'[/green]")
        return

    table = Table(title=f"Cluster Sizing — {escape(namespace)}", show_header=True, header_style="bold cyan")
    table.add_column("Deployment", min_width=16)
    table.add_column("Container", min_width=12)
    table.add_column("Urgency", min_width=8)
    table.add_column("Memory", min_width=14)
    table.add_column("CPU", min_width=10)
    table.add_column("Rationale", min_width=28)

    for rec in report.recommendations:
        mem = f"{rec.mem_request or '—'} → {rec.recommended_mem_request}"
        cpu = f"{rec.cpu_request or '—'} → {rec.recommended_cpu_request}"
        table.add_row(
            escape(rec.deployment),
            escape(rec.container),
            rec.urgency.value.upper(),
            mem,
            cpu,
            escape(rec.rationale[:60]),
        )
    console.print(table)
    console.print(
        f"\n[dim]{report.critical_count} critical · {report.high_count} high · "
        f"{len(report.recommendations)} total[/dim]"
    )

    if output:
        lines = [f"# Cluster Sizing — {namespace}\n"]
        for rec in report.recommendations:
            lines.append(f"## {rec.deployment}/{rec.container} ({rec.urgency.value})\n")
            lines.append(f"- {rec.rationale}\n")
            lines.append(f"- Recommended: cpu req/limit {rec.recommended_cpu_request}/{rec.recommended_cpu_limit}, "
                          f"mem req/limit {rec.recommended_mem_request}/{rec.recommended_mem_limit}\n")
            lines.append(f"```bash\n{rec.kubectl_patch}\n```\n")
        output.write_text("\n".join(lines), encoding="utf-8")
        console.print(f"[green]Report written to {escape(str(output))}[/green]")
