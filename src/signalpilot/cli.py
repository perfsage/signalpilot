"""
PerfSage SignalPilot CLI.

Commands:
  analyze  — Run full RCA analysis on a namespace/deployment
  watch    — Watch for deploys and auto-analyze (continuous)
  gate     — CI/CD gate: exit non-zero if findings above threshold
  serve    — Launch web dashboard
  verify   — Compare current state against a saved baseline
  config   — Show or persist user settings (git repo, LLM, Prometheus)
"""
from __future__ import annotations

import logging
import time
from datetime import datetime
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from signalpilot.analysis.options import AnalysisOptions
from signalpilot.config import get_settings
from signalpilot.models import Analysis, Severity

app = typer.Typer(
    name="signalpilot",
    help="PerfSage SignalPilot — Kubernetes RCA copilot",
    no_args_is_help=True,
)
config_app = typer.Typer(help="Persist settings to .signalpilot/config.json")
app.add_typer(config_app, name="config")
console = Console()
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
) -> None:
    """Run full RCA analysis on a namespace."""
    settings = get_settings()
    if all_deployments:
        from signalpilot.analysis.batch import run_all_deployments

        options = AnalysisOptions(
            namespace=namespace,
            git_repo=git_repo,
            deep_network=deep_network,
            run_ai=ai,
        )
        try:
            analysis = run_all_deployments(options)
        except ValueError as exc:
            if not quiet:
                console.print(f"[red]{exc}[/red]")
            raise typer.Exit(1) from exc
        if output:
            from signalpilot.report.html import generate_html_report

            generate_html_report(analysis, output_path=output)
            if not quiet:
                console.print(f"[green]Report written to {output}[/green]")
        if json_out:
            json_out.write_text(analysis.model_dump_json(indent=2))
        if not quiet:
            _print_analysis(analysis)
        if slack and settings.slack_webhook_url:
            from signalpilot.integrations.slack import send_slack_alert

            send_slack_alert(analysis, settings.slack_webhook_url)
        if gate:
            from signalpilot.integrations.gate import gate_check

            threshold = settings.gate_severity_threshold
            if analysis.degraded:
                console.print("[red]Gate FAILED: analysis ran in degraded mode[/red]")
                raise typer.Exit(1)
            if not gate_check(analysis, threshold):
                console.print(
                    f"[red]Gate FAILED: findings at or above {threshold.value}[/red]"
                )
                raise typer.Exit(1)
        return

    options = AnalysisOptions(
        namespace=namespace,
        deployment=deployment,
        git_repo=git_repo,
        deep_network=deep_network,
        run_ai=ai,
    )

    try:
        analysis = _run_analysis(options, output, quiet)
    except (ValueError, RuntimeError) as exc:
        if not quiet:
            console.print(f"[red]{exc}[/red]")
        raise typer.Exit(1) from exc
    except Exception as exc:
        from signalpilot.collectors.registry import InsufficientDataError

        if isinstance(exc, InsufficientDataError):
            if not quiet:
                console.print(f"[red]{exc}[/red]")
            raise typer.Exit(1) from exc
        raise

    if json_out:
        json_out.write_text(analysis.model_dump_json(indent=2))

    if not quiet:
        _print_analysis(analysis)

    if slack and settings.slack_webhook_url:
        from signalpilot.integrations.slack import send_slack_alert

        send_slack_alert(analysis, settings.slack_webhook_url)

    if gate:
        from signalpilot.integrations.gate import gate_check

        threshold = settings.gate_severity_threshold
        if analysis.degraded:
            console.print("[red]Gate FAILED: analysis ran in degraded mode[/red]")
            raise typer.Exit(1)
        if not gate_check(analysis, threshold):
            console.print(
                f"[red]Gate FAILED: findings at or above {threshold.value}[/red]"
            )
            raise typer.Exit(1)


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
) -> None:
    """CI/CD gate: exit 1 if findings at or above threshold severity."""
    try:
        sev_threshold = Severity(threshold)
    except ValueError:
        console.print(
            f"[red]Invalid threshold '{threshold}'. Use: critical/high/medium/low/info[/red]"
        )
        raise typer.Exit(2)

    options = AnalysisOptions(namespace=namespace, deployment=deployment)
    analysis = _run_analysis(options, None, True)

    from signalpilot.integrations.gate import (
        gate_check,
        generate_junit_xml,
        generate_markdown_summary,
    )

    if junit_xml:
        generate_junit_xml(analysis, junit_xml)
    if markdown:
        markdown.write_text(generate_markdown_summary(analysis))

    passed = gate_check(analysis, sev_threshold) and not analysis.degraded

    md_summary = generate_markdown_summary(analysis)
    console.print(md_summary)

    if not passed:
        reason = "degraded collection" if analysis.degraded else f"{threshold.upper()}+ findings"
        console.print(f"[red bold]❌ Gate FAILED[/red bold]: {reason}")
        raise typer.Exit(1)
    else:
        console.print("[green bold]✅ Gate PASSED[/green bold]")


@app.command()
def serve(
    host: str = typer.Option("127.0.0.1", "--host"),
    port: int = typer.Option(8080, "--port"),
) -> None:
    """Launch the web dashboard."""
    import uvicorn

    from signalpilot.web.app import create_app

    web_app = create_app()
    console.print(f"[blue]Dashboard v2 at http://{host}:{port}[/blue]")
    console.print("[dim]Hard-refresh (Cmd+Shift+R) if you see an old basic UI[/dim]")
    console.print("[dim]Press Ctrl+C to stop the server[/dim]")
    uvicorn.run(web_app, host=host, port=port)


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

    console.print(f"[blue]Watching {namespace} every {interval}s...[/blue]")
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
                console.print(f"\n[bold]New deploy detected[/bold] (revision {rev})")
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
            console.print(f"[yellow]Watch error ({consecutive_failures}): {e}[/yellow]")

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
                f"[yellow]Baseline '{baseline_id}' not found. "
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
    console.print(f"[bold]Data dir:[/bold] {settings.data_dir}")
    console.print(f"[bold]Database:[/bold] {Path(settings.data_dir) / 'signalpilot.db'}")
    console.print(f"[bold]Prometheus:[/bold] {settings.prometheus_url or '(auto-detect in cluster)'}")
    console.print(f"[bold]Git repo default:[/bold] {user.default_git_repo or settings.git_repo or '(none)'}")
    console.print(f"[bold]LLM provider:[/bold] {settings.llm_provider or '(template only)'}")
    console.print(f"[bold]LLM key set:[/bold] {'yes' if settings.llm_api_key else 'no'}")
    if user.git_repos:
        console.print("[bold]Git repo map:[/bold]")
        for k, v in user.git_repos.items():
            console.print(f"  {k} → {v}")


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
        console.print(f"[red]Unknown key '{key}'. Valid: {', '.join(mapping)}[/red]")
        raise typer.Exit(1)

    cfg = cfg.model_copy(update={field: value})
    save_user_config(data_dir, cfg)
    get_settings.cache_clear()
    console.print(f"[green]Saved {key} to {data_dir / 'config.json'}[/green]")


def _print_analysis(analysis: Analysis) -> None:
    """Pretty-print analysis to console."""
    if analysis.degraded:
        console.print(
            Panel(
                "[yellow]⚠ Degraded analysis — some signal sources failed.[/yellow]",
                title="Collection Health",
            )
        )

    if not analysis.findings:
        console.print(
            Panel("[green]✅ No significant issues detected.[/green]", title="SignalPilot Result")
        )
        return

    table = Table(
        title=f"SignalPilot Findings — {analysis.namespace}",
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
        fix_text = finding.fixes[0].description[:40] if finding.fixes else ""
        table.add_row(
            Text(finding.severity.value.upper(), style=color),
            finding.title[:55],
            f"{finding.target.kind}/{finding.target.name}",
            f"{finding.confidence:.0%}",
            fix_text,
        )

    console.print(table)

    if analysis.narrative:
        console.print(Panel(analysis.narrative[:500], title="Summary"))

    console.print(f"[dim]Analysis id: {analysis.id} (saved in .signalpilot/signalpilot.db)[/dim]")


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
            target,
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
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(1) from exc
    except RuntimeError as exc:
        console.print(f"[yellow]{exc}[/yellow]")
        raise typer.Exit(1) from exc

    console.print(f"[green]AI narrative applied to {analysis_id}[/green]")
    if analysis.narrative:
        console.print(Panel(analysis.narrative[:800], title="AI Narrative"))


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
        console.print(f"[red]Sizing scan failed: {exc}[/red]")
        raise typer.Exit(1) from exc

    if report.warnings:
        for w in report.warnings:
            console.print(f"[yellow]⚠ {w}[/yellow]")

    if not report.recommendations:
        if not report.metrics_available:
            console.print(
                f"[yellow]Metrics-server unavailable — cannot scan usage for '{namespace}'[/yellow]"
            )
        else:
            console.print(f"[green]No sizing recommendations for '{namespace}'[/green]")
        return

    table = Table(title=f"Cluster Sizing — {namespace}", show_header=True, header_style="bold cyan")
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
            rec.deployment,
            rec.container,
            rec.urgency.value.upper(),
            mem,
            cpu,
            rec.rationale[:60],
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
        console.print(f"[green]Report written to {output}[/green]")
