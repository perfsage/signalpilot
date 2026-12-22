from datetime import datetime, timezone

import pytest

from signalpilot.analysis.logs import cluster_logs
from signalpilot.models import (
    CommitInfo,
    DeployChange,
    GitChange,
    ImageDiff,
    LogCluster,
    RegressionWindow,
    ResourceDiff,
    Severity,
    Signal,
    SignalKind,
    SignalSource,
    Target,
)
from signalpilot.rca.rules import (
    RcaContext,
    _format_mem,
    _parse_cpu,
    _parse_mem,
    rule_code_regression,
    rule_configmap_error,
    rule_container_unavailable,
    rule_cpu_throttled,
    rule_crash_loop,
    rule_image_pull_error,
    rule_init_container_fail,
    rule_latency_spike,
    rule_network_latency,
    rule_oom_killed,
    rule_pending_unschedulable,
    rule_probe_failure,
    rule_service_endpoints,
    rule_uncompared_errors,
)
from signalpilot.rca.scoring import deduplicate

T0 = datetime(2024, 6, 1, 12, 0, tzinfo=timezone.utc)


def make_sig(kind, severity=Severity.HIGH, name="api-pod-abc", value=None, msg="test"):
    return Signal(
        type="signal", ts=T0, source=SignalSource.KUBE_API,
        kind=kind, severity=severity,
        target=Target(kind="Pod", namespace="ns", name=name, container="app"),
        value=value, message=msg,
    )


def make_ctx(**kwargs) -> RcaContext:
    return RcaContext(
        signals=kwargs.get("signals", []),
        log_clusters=kwargs.get("log_clusters", []),
        regressions=kwargs.get("regressions", []),
        deploy_change=kwargs.get("deploy_change"),
        namespace="ns",
        deployment=kwargs.get("deployment"),
    )


class TestRuleOomKilled:
    def test_fires_on_oom_signal(self):
        ctx = make_ctx(signals=[make_sig(SignalKind.OOM_KILLED)])
        findings = rule_oom_killed(ctx)
        assert len(findings) == 1
        assert findings[0].rule_id == "oom_killed"
        assert findings[0].severity == Severity.CRITICAL

    def test_no_oom_no_finding(self):
        ctx = make_ctx(signals=[make_sig(SignalKind.RESTART)])
        assert rule_oom_killed(ctx) == []

    def test_fix_has_kubectl_snippet(self):
        ctx = make_ctx(signals=[make_sig(SignalKind.OOM_KILLED)])
        finding = rule_oom_killed(ctx)[0]
        assert any("kubectl" in (f.kubectl_snippet or "") for f in finding.fixes)

    def test_mem_signal_corroborated(self):
        ctx = make_ctx(signals=[
            make_sig(SignalKind.OOM_KILLED),
            make_sig(SignalKind.MEM_WORKING_SET, value=500 * 1024 * 1024),
        ])
        finding = rule_oom_killed(ctx)[0]
        assert len(finding.evidence) >= 2

    def test_proposed_limit_doubled_when_resource_diff(self):
        rd = ResourceDiff(
            container="app",
            from_cpu_request=None, to_cpu_request=None,
            from_cpu_limit=None, to_cpu_limit=None,
            from_mem_request=None, to_mem_request=None,
            from_mem_limit="128Mi", to_mem_limit="128Mi",
        )
        dc = DeployChange(
            deployment="api", namespace="ns",
            from_revision="1", to_revision="2",
            deploy_time=T0, resource_diffs=[rd],
        )
        ctx = make_ctx(signals=[make_sig(SignalKind.OOM_KILLED)], deploy_change=dc)
        finding = rule_oom_killed(ctx)[0]
        fix = finding.fixes[0]
        assert fix.proposed_value == "256Mi"
        assert fix.current_value == "128Mi"


class TestRuleCpuThrottled:
    def test_fires_on_high_throttle(self):
        ctx = make_ctx(signals=[make_sig(SignalKind.CPU_THROTTLED, value=0.6)])
        findings = rule_cpu_throttled(ctx)
        assert len(findings) == 1
        assert findings[0].rule_id == "cpu_throttled"

    def test_no_throttle_no_finding(self):
        ctx = make_ctx(signals=[make_sig(SignalKind.CPU_THROTTLED, value=0.1)])
        findings = rule_cpu_throttled(ctx)
        assert len(findings) == 0

    def test_latency_regression_boosts_confidence(self):
        reg = RegressionWindow(
            metric="latency_p95", before_mean=50.0, after_mean=200.0,
            pct_change=3.0, z_score=5.0, is_regression=True,
        )
        ctx_no_reg = make_ctx(signals=[make_sig(SignalKind.CPU_THROTTLED, value=0.5)])
        ctx_with_reg = make_ctx(
            signals=[make_sig(SignalKind.CPU_THROTTLED, value=0.5)],
            regressions=[reg],
        )
        f_no = rule_cpu_throttled(ctx_no_reg)
        f_with = rule_cpu_throttled(ctx_with_reg)
        if f_no and f_with:
            assert f_with[0].confidence >= f_no[0].confidence

    def test_falls_back_to_high_severity_cpu_usage(self):
        ctx = make_ctx(signals=[make_sig(SignalKind.CPU_USAGE, severity=Severity.CRITICAL, value=0.99)])
        findings = rule_cpu_throttled(ctx)
        assert len(findings) == 1

    def test_no_finding_for_low_cpu_usage(self):
        ctx = make_ctx(signals=[make_sig(SignalKind.CPU_USAGE, severity=Severity.LOW, value=0.1)])
        findings = rule_cpu_throttled(ctx)
        assert len(findings) == 0


class TestRuleCrashLoop:
    def test_fires_on_crashloop(self):
        ctx = make_ctx(signals=[make_sig(SignalKind.CRASH_LOOP)])
        findings = rule_crash_loop(ctx)
        assert len(findings) == 1
        assert findings[0].severity == Severity.CRITICAL

    def test_includes_rollback_fix_when_config_changed(self):
        dc = DeployChange(
            deployment="api", namespace="ns",
            from_revision="1", to_revision="2",
            deploy_time=T0,
            env_diff={"DB_URL": ("old", "new")},
        )
        ctx = make_ctx(signals=[make_sig(SignalKind.CRASH_LOOP)], deploy_change=dc)
        finding = rule_crash_loop(ctx)[0]
        assert any(f.kind == "rollback" for f in finding.fixes)

    def test_no_crash_no_finding(self):
        ctx = make_ctx(signals=[make_sig(SignalKind.RESTART)])
        assert rule_crash_loop(ctx) == []

    def test_log_cluster_boosts_confidence(self):
        ctx_plain = make_ctx(signals=[make_sig(SignalKind.CRASH_LOOP)])
        cluster = LogCluster(
            fingerprint="fp1", template="connection refused to <*>",
            count_before=0, count_after=3, is_new=True, category="conn",
        )
        ctx_with_cluster = make_ctx(
            signals=[make_sig(SignalKind.CRASH_LOOP)],
            log_clusters=[cluster],
        )
        f_plain = rule_crash_loop(ctx_plain)[0]
        f_cluster = rule_crash_loop(ctx_with_cluster)[0]
        assert f_cluster.confidence >= f_plain.confidence


class TestRuleImagePullError:
    def test_fires_with_high_confidence(self):
        ctx = make_ctx(signals=[make_sig(SignalKind.IMAGE_PULL_ERROR)])
        findings = rule_image_pull_error(ctx)
        assert len(findings) == 1
        assert findings[0].confidence >= 0.95

    def test_includes_rollback_fix(self):
        dc = DeployChange(
            deployment="api", namespace="ns",
            from_revision="1", to_revision="2", deploy_time=T0,
        )
        ctx = make_ctx(signals=[make_sig(SignalKind.IMAGE_PULL_ERROR)], deploy_change=dc)
        finding = rule_image_pull_error(ctx)[0]
        assert any(f.kind == "rollback" for f in finding.fixes)

    def test_no_signal_no_finding(self):
        ctx = make_ctx()
        assert rule_image_pull_error(ctx) == []

    def test_bad_image_included_in_explanation(self):
        dc = DeployChange(
            deployment="api", namespace="ns",
            from_revision="1", to_revision="2",
            deploy_time=T0,
            image_diffs=[ImageDiff(
                from_image="app:v1", to_image="app:v999-bad",
                tag_changed=True, digest_changed=True,
            )],
        )
        ctx = make_ctx(signals=[make_sig(SignalKind.IMAGE_PULL_ERROR)], deploy_change=dc)
        finding = rule_image_pull_error(ctx)[0]
        assert "app:v999-bad" in finding.explanation


class TestRuleProbeFailure:
    def test_fires_on_probe_failure(self):
        ctx = make_ctx(signals=[make_sig(SignalKind.PROBE_FAILURE)])
        findings = rule_probe_failure(ctx)
        assert len(findings) == 1
        assert findings[0].rule_id == "probe_failure"
        assert findings[0].severity == Severity.HIGH

    def test_no_probe_no_finding(self):
        ctx = make_ctx()
        assert rule_probe_failure(ctx) == []

    def test_has_patch_fix(self):
        ctx = make_ctx(signals=[make_sig(SignalKind.PROBE_FAILURE)])
        finding = rule_probe_failure(ctx)[0]
        assert any(f.kind == "patch" for f in finding.fixes)


class TestRulePendingUnschedulable:
    def test_fires_on_pending_pod(self):
        ctx = make_ctx(signals=[make_sig(SignalKind.PENDING_POD)])
        findings = rule_pending_unschedulable(ctx)
        assert len(findings) == 1
        assert findings[0].rule_id == "pending_unschedulable"

    def test_higher_confidence_with_failed_scheduling_event(self):
        ctx_no_event = make_ctx(signals=[make_sig(SignalKind.PENDING_POD)])
        ctx_with_event = make_ctx(signals=[
            make_sig(SignalKind.PENDING_POD),
            make_sig(SignalKind.EVENT, msg="FailedScheduling: Insufficient memory"),
        ])
        f_no = rule_pending_unschedulable(ctx_no_event)[0]
        f_event = rule_pending_unschedulable(ctx_with_event)[0]
        assert f_event.confidence > f_no.confidence

    def test_no_pending_no_finding(self):
        ctx = make_ctx()
        assert rule_pending_unschedulable(ctx) == []


class TestRuleCodeRegression:
    def test_fires_on_new_log_cluster(self):
        cluster = LogCluster(
            fingerprint="fp1", template="NullPointerException at <*>",
            count_before=0, count_after=5, is_new=True,
        )
        ctx = make_ctx(log_clusters=[cluster])
        findings = rule_code_regression(ctx)
        assert len(findings) == 1
        assert findings[0].rule_id == "code_regression"

    def test_no_new_cluster_no_finding(self):
        cluster = LogCluster(
            fingerprint="fp1", template="Connection refused to <*>",
            count_before=3, count_after=4, is_new=False,
        )
        ctx = make_ctx(log_clusters=[cluster])
        assert rule_code_regression(ctx) == []

    def test_error_regression_boosts_confidence(self):
        cluster = LogCluster(
            fingerprint="fp1", template="Error at <*>",
            count_before=0, count_after=5, is_new=True,
        )
        reg = RegressionWindow(
            metric="log_error_rate", before_mean=0.01, after_mean=0.5,
            pct_change=50.0, z_score=8.0, is_regression=True,
        )
        ctx_plain = make_ctx(log_clusters=[cluster])
        ctx_reg = make_ctx(log_clusters=[cluster], regressions=[reg])
        f_plain = rule_code_regression(ctx_plain)[0]
        f_reg = rule_code_regression(ctx_reg)[0]
        assert f_reg.confidence > f_plain.confidence

    def test_suspect_commit_in_explanation(self):
        cluster = LogCluster(
            fingerprint="fp1", template="Error <*>",
            count_before=0, count_after=2, is_new=True,
        )
        commit = CommitInfo(sha="abcdef1234567890", author="dev", message="add feature X")
        gc = GitChange(repo="myrepo", from_sha="aaa", to_sha="bbb", suspect_commits=[commit])
        dc = DeployChange(
            deployment="api", namespace="ns",
            from_revision="1", to_revision="2",
            deploy_time=T0, git=gc,
        )
        ctx = make_ctx(log_clusters=[cluster], deploy_change=dc)
        finding = rule_code_regression(ctx)[0]
        assert "abcdef12" in finding.explanation


class TestRuleNetworkLatency:
    def test_fires_on_tcp_retransmit(self):
        ctx = make_ctx(signals=[make_sig(SignalKind.TCP_RETRANSMIT, value=50.0)])
        findings = rule_network_latency(ctx)
        assert len(findings) == 1
        assert findings[0].rule_id == "network_latency"

    def test_fires_on_dns_latency(self):
        ctx = make_ctx(signals=[make_sig(SignalKind.DNS_LATENCY, value=500.0)])
        findings = rule_network_latency(ctx)
        assert len(findings) == 1
        assert "DNS" in findings[0].title

    def test_no_network_signals_no_finding(self):
        ctx = make_ctx()
        assert rule_network_latency(ctx) == []

    def test_dns_only_title(self):
        ctx = make_ctx(signals=[make_sig(SignalKind.DNS_LATENCY)])
        finding = rule_network_latency(ctx)[0]
        assert "DNS" in finding.title


class TestHelpers:
    def test_parse_mem_mebibytes(self):
        assert _parse_mem("128Mi") == 128 * 1024 ** 2

    def test_parse_mem_gibibytes(self):
        assert _parse_mem("2Gi") == 2 * 1024 ** 3

    def test_parse_mem_kibibytes(self):
        assert _parse_mem("512Ki") == 512 * 1024

    def test_format_mem_roundtrip(self):
        val = 256 * 1024 ** 2
        assert _parse_mem(_format_mem(val)) == val

    def test_format_mem_gi(self):
        assert _format_mem(2 * 1024 ** 3) == "2Gi"

    def test_format_mem_mi(self):
        assert _format_mem(128 * 1024 ** 2) == "128Mi"

    def test_parse_cpu_millicore(self):
        assert _parse_cpu("500m") == 500.0

    def test_parse_cpu_full_core(self):
        assert _parse_cpu("2") == 2000.0

    def test_parse_cpu_fractional(self):
        assert _parse_cpu("1.5") == 1500.0


class TestRuleConfigmapError:
    def _event_sig(self, msg: str):
        return Signal(
            type="signal", ts=T0, source=SignalSource.EVENTS,
            kind=SignalKind.EVENT, severity=Severity.CRITICAL,
            target=Target(kind="Pod", namespace="ns", name="pod-abc"),
            message=msg,
        )

    def test_fires_on_create_container_config_error(self):
        ctx = make_ctx(signals=[self._event_sig("CreateContainerConfigError: configmap not found")])
        findings = rule_configmap_error(ctx)
        assert len(findings) == 1
        assert findings[0].rule_id == "configmap_error"
        assert findings[0].severity == Severity.CRITICAL

    def test_fires_on_configmap_keyword(self):
        ctx = make_ctx(signals=[self._event_sig("MountVolume failed: configmap 'sp-nonexistent' not found")])
        findings = rule_configmap_error(ctx)
        assert len(findings) == 1

    def test_no_config_error_no_finding(self):
        ctx = make_ctx(signals=[self._event_sig("Pulled image successfully")])
        assert rule_configmap_error(ctx) == []

    def test_has_kubectl_fix(self):
        ctx = make_ctx(signals=[self._event_sig("CreateContainerConfigError")])
        finding = rule_configmap_error(ctx)[0]
        assert any("kubectl" in (f.kubectl_snippet or "") for f in finding.fixes)

    def test_confidence_is_high(self):
        ctx = make_ctx(signals=[self._event_sig("CreateContainerConfigError")])
        finding = rule_configmap_error(ctx)[0]
        assert finding.confidence >= 0.90


class TestRuleInitContainerFail:
    def _event_sig(self, msg: str):
        return Signal(
            type="signal", ts=T0, source=SignalSource.EVENTS,
            kind=SignalKind.EVENT, severity=Severity.HIGH,
            target=Target(kind="Pod", namespace="ns", name="pod-abc"),
            message=msg,
        )

    def _crash_sig(self, msg: str):
        return Signal(
            type="signal", ts=T0, source=SignalSource.KUBE_API,
            kind=SignalKind.CRASH_LOOP, severity=Severity.CRITICAL,
            target=Target(kind="Pod", namespace="ns", name="pod-abc", container="init-checker"),
            message=msg,
        )

    def test_fires_on_backoff_event(self):
        ctx = make_ctx(signals=[self._event_sig("BackOff restarting init container")])
        findings = rule_init_container_fail(ctx)
        assert len(findings) == 1
        assert findings[0].rule_id == "init_container_fail"

    def test_fires_on_crash_sig_with_init(self):
        ctx = make_ctx(signals=[self._crash_sig("init container init-checker crashed")])
        findings = rule_init_container_fail(ctx)
        assert len(findings) == 1

    def test_no_init_signal_no_finding(self):
        ctx = make_ctx(signals=[self._event_sig("Pulled image successfully")])
        assert rule_init_container_fail(ctx) == []

    def test_has_two_fixes(self):
        ctx = make_ctx(signals=[self._event_sig("BackOff restarting init container init-checker")])
        finding = rule_init_container_fail(ctx)[0]
        assert len(finding.fixes) >= 2

    def test_log_clusters_added_to_evidence(self):
        cluster = LogCluster(
            fingerprint="abc", template="ERROR init failed",
            count_before=0, count_after=5, is_new=True,
        )
        ctx = make_ctx(
            signals=[self._event_sig("BackOff restarting init container")],
            log_clusters=[cluster],
        )
        finding = rule_init_container_fail(ctx)[0]
        assert cluster in finding.evidence


class TestFindingsNameTheAffectedPod:
    """Regressions found on a live cluster with many broken workloads in one namespace."""

    def test_unschedulable_names_the_pod_the_scheduler_rejected(self):
        event = Signal(
            type="signal", ts=T0, source=SignalSource.EVENTS,
            kind=SignalKind.EVENT, severity=Severity.HIGH,
            target=Target(kind="Pod", namespace="ns", name="big-7d9f8b6c5-bbbbb"),
            message="FailedScheduling: 0/1 nodes are available: 1 Insufficient cpu.",
        )
        ctx = make_ctx(signals=[
            make_sig(SignalKind.PENDING_POD, name="other-7d9f8b6c5-aaaaa"),
            make_sig(SignalKind.PENDING_POD, name="big-7d9f8b6c5-bbbbb"),
            event,
        ])
        finding = rule_pending_unschedulable(ctx)[0]
        assert finding.target.name == "big-7d9f8b6c5-bbbbb"
        assert {e.target.name for e in finding.evidence} == {"big-7d9f8b6c5-bbbbb"}
        assert any("set resources deployment/big -n ns " in (f.kubectl_snippet or "") for f in finding.fixes)

    def test_probe_evidence_comes_from_the_failing_pod_only(self):
        ctx = make_ctx(signals=[
            make_sig(SignalKind.PROBE_FAILURE, name="web-7d9f8b6c5-aaaaa"),
            make_sig(SignalKind.PROBE_FAILURE, name="api-7d9f8b6c5-bbbbb"),
            make_sig(SignalKind.LOG_ERROR_RATE, name="db-7d9f8b6c5-ccccc", value=1.0),
        ])
        finding = rule_probe_failure(ctx)[0]
        assert {e.target.name for e in finding.evidence} == {"web-7d9f8b6c5-aaaaa"}

    def test_cpu_throttling_names_the_most_throttled_pod(self):
        ctx = make_ctx(signals=[
            make_sig(SignalKind.CPU_THROTTLED, name="mild-7d9f8b6c5-aaaaa", value=0.54),
            make_sig(SignalKind.CPU_THROTTLED, name="hot-7d9f8b6c5-bbbbb", value=0.99),
        ])
        finding = rule_cpu_throttled(ctx)[0]
        assert finding.target.name == "hot-7d9f8b6c5-bbbbb"
        assert {e.target.name for e in finding.evidence} == {"hot-7d9f8b6c5-bbbbb"}
        assert "deployment hot -n ns " in finding.fixes[0].kubectl_snippet

    def test_oom_command_targets_the_whole_workload_name_and_namespace(self):
        ctx = make_ctx(signals=[make_sig(SignalKind.OOM_KILLED, name="sp-test-oom-75cb794fd5-9twrm")])
        snippet = rule_oom_killed(ctx)[0].fixes[0].kubectl_snippet
        assert snippet.startswith("kubectl set resources deployment sp-test-oom -n ns -c app ")

    def test_crash_loop_commands_carry_the_namespace(self):
        ctx = make_ctx(signals=[make_sig(SignalKind.CRASH_LOOP, name="api-7d9f8b6c5-aaaaa")])
        snippet = rule_crash_loop(ctx)[0].fixes[0].kubectl_snippet
        assert snippet == "kubectl logs -n ns api-7d9f8b6c5-aaaaa -c app --previous"

    def test_a_backoff_event_without_an_init_container_is_not_an_init_failure(self):
        event = Signal(
            type="signal", ts=T0, source=SignalSource.EVENTS,
            kind=SignalKind.EVENT, severity=Severity.HIGH,
            target=Target(kind="Pod", namespace="ns", name="api-pod-abc"),
            message="BackOff: Back-off restarting failed container app in pod api-pod-abc",
        )
        assert rule_init_container_fail(make_ctx(signals=[event])) == []

    def test_init_failure_commands_name_the_failing_pod_and_container(self):
        signal = Signal(
            type="signal", ts=T0, source=SignalSource.KUBE_API,
            kind=SignalKind.CRASH_LOOP, severity=Severity.CRITICAL,
            target=Target(kind="Pod", namespace="ns", name="pod-abc", container="wait-for-db"),
            message="Init container wait-for-db failed (exit_code=1, reason=Error) [init:fail]",
        )
        snippets = [f.kubectl_snippet for f in rule_init_container_fail(make_ctx(signals=[signal]))[0].fixes]
        assert snippets == [
            "kubectl logs -n ns pod-abc -c wait-for-db --previous",
            "kubectl describe pod -n ns pod-abc",
        ]

    def test_latency_finding_names_the_workload_that_is_slow(self):
        slow = Signal(
            type="signal", ts=T0, source=SignalSource.PROMETHEUS,
            kind=SignalKind.LATENCY_P95, severity=Severity.HIGH,
            target=Target(kind="Deployment", namespace="ns", name="checkout"),
            value=30.0, message="Latency p95: 30000ms",
        )
        assert rule_latency_spike(make_ctx(signals=[slow]))[0].target.name == "checkout"


class TestRuleUncomparedErrors:
    """Errors seen with no usable baseline are reported without calling them a regression."""

    def _cluster(self, count: int, before: int = 0, is_new: bool = False, template: str = "ERROR order is None"):
        return LogCluster(
            fingerprint="1", template=template, count_before=before, count_after=count, is_new=is_new,
        )

    def test_reports_errors_that_could_not_be_compared(self):
        finding = rule_uncompared_errors(make_ctx(log_clusters=[self._cluster(287)], deployment="api"))[0]
        assert finding.rule_id == "uncompared_errors"
        assert finding.severity == Severity.MEDIUM
        assert finding.target.name == "api"
        assert "287 error line(s)" in finding.explanation
        assert "100% of log lines" in finding.explanation
        assert [f.kind for f in finding.fixes] == ["info"]

    def test_is_high_and_names_the_rollout_when_one_was_found(self):
        change = DeployChange(
            deployment="api", namespace="ns", from_revision="3", to_revision="4", deploy_time=T0,
        )
        ctx = make_ctx(log_clusters=[self._cluster(287)], deploy_change=change, deployment="api")
        finding = rule_uncompared_errors(ctx)[0]
        assert finding.severity == Severity.HIGH
        assert "revision 3 to 4" in finding.explanation
        assert all(f.kind != "rollback" for f in finding.fixes)

    def test_silent_for_a_few_stray_errors(self):
        assert rule_uncompared_errors(make_ctx(log_clusters=[self._cluster(9)])) == []

    def test_silent_for_errors_that_were_already_in_the_baseline(self):
        assert rule_uncompared_errors(make_ctx(log_clusters=[self._cluster(287, before=200)])) == []

    def test_silent_when_the_errors_are_already_reported_as_new(self):
        assert rule_uncompared_errors(make_ctx(log_clusters=[self._cluster(287, is_new=True)])) == []

    def test_silent_for_lines_that_are_not_errors(self):
        cluster = self._cluster(287, template="INFO request served")
        assert rule_uncompared_errors(make_ctx(log_clusters=[cluster])) == []


def _service_sig(name: str = "api-svc") -> Signal:
    return Signal(
        type="signal", ts=T0, source=SignalSource.KUBE_API,
        kind=SignalKind.PROBE_FAILURE, severity=Severity.HIGH,
        target=Target(kind="Service", namespace="ns", name=name),
        value=2.0, message=f"Endpoint {name}: 2 not-ready address(es)",
    )


class TestRuleContainerUnavailable:
    def test_pods_stuck_for_the_same_reason_share_one_finding(self):
        message = "Container app cannot start: CreateContainerConfigError: image will run as root (pod: {})"
        ctx = make_ctx(signals=[
            make_sig(SignalKind.CONTAINER_UNAVAILABLE, name=pod, msg=message.format(pod))
            for pod in ("a-pod", "b-pod")
        ])
        findings = rule_container_unavailable(ctx)
        assert [f.target.name for f in findings] == ["a-pod"]
        assert "CreateContainerConfigError" in findings[0].explanation
        assert "2 pods: a-pod, b-pod" in findings[0].explanation
        assert findings[0].severity == Severity.HIGH
        assert findings[0].fixes[0].kubectl_snippet == "kubectl describe pod -n ns a-pod"

    def test_different_reasons_get_their_own_findings(self):
        ctx = make_ctx(signals=[
            make_sig(SignalKind.CONTAINER_UNAVAILABLE, name="a-pod", msg="Pod a-pod failed: Evicted"),
            make_sig(SignalKind.CONTAINER_UNAVAILABLE, name="b-pod", msg="Pod b-pod failed: Evicted"),
            make_sig(SignalKind.CONTAINER_UNAVAILABLE, name="c-pod", msg="Container app failed: Error (exit code 1)"),
        ])
        assert [f.target.name for f in rule_container_unavailable(ctx)] == ["a-pod", "c-pod"]

    def test_the_pod_already_explained_by_a_missing_configmap_is_not_repeated(self):
        event = Signal(
            type="signal", ts=T0, source=SignalSource.EVENTS,
            kind=SignalKind.EVENT, severity=Severity.HIGH,
            target=Target(kind="Pod", namespace="ns", name="a-pod"),
            message='FailedMount: configmap "settings" not found',
        )
        ctx = make_ctx(signals=[make_sig(SignalKind.CONTAINER_UNAVAILABLE, name="a-pod"), event])
        assert rule_container_unavailable(ctx) == []


class TestServiceSignals:
    def test_a_service_is_never_reported_as_a_pod_with_a_failing_probe(self):
        assert rule_probe_failure(make_ctx(signals=[_service_sig()])) == []

    def test_not_ready_endpoints_are_reported_when_nothing_else_explains_them(self):
        finding = rule_service_endpoints(make_ctx(signals=[_service_sig()]))[0]
        assert finding.target.kind == "Service"
        assert finding.fixes[0].kubectl_snippet == "kubectl get endpoints -n ns api-svc"

    def test_not_ready_endpoints_are_not_repeated_beside_a_container_problem(self):
        ctx = make_ctx(signals=[_service_sig(), make_sig(SignalKind.CRASH_LOOP)])
        assert rule_service_endpoints(ctx) == []


@pytest.mark.parametrize("pod", ["kafka-broker-2", "node-exporter-x7k2p", "single-pod"])
def test_commands_never_guess_a_deployment_for_pods_of_other_workloads(pod):
    ctx = make_ctx(signals=[make_sig(SignalKind.OOM_KILLED, name=pod)])
    assert " deployment DEPLOYMENT -n ns " in rule_oom_killed(ctx)[0].fixes[0].kubectl_snippet


@pytest.mark.parametrize(
    ("rule", "kind"),
    [(rule_image_pull_error, SignalKind.IMAGE_PULL_ERROR), (rule_init_container_fail, SignalKind.CRASH_LOOP)],
)
def test_evidence_never_comes_from_another_pod(rule, kind):
    ctx = make_ctx(signals=[
        make_sig(kind, name="mine", msg="x [init:fail]"),
        make_sig(SignalKind.PENDING_POD, name="other"),
        make_sig(SignalKind.PROBE_FAILURE, name="other"),
    ])
    assert {e.target.name for e in rule(ctx)[0].evidence} == {"mine"}


def _event(pod: str, message: str) -> Signal:
    return Signal(
        type="signal", ts=T0, source=SignalSource.EVENTS,
        kind=SignalKind.EVENT, severity=Severity.HIGH,
        target=Target(kind="Pod", namespace="ns", name=pod),
        message=message,
    )


def test_a_failed_mount_of_something_else_is_not_called_a_missing_configmap():
    event = _event("a-pod", 'FailedMount: MountVolume.SetUp failed for volume "v" : hostPath type check failed')
    assert rule_configmap_error(make_ctx(signals=[event])) == []


def test_missing_configmap_keeps_to_the_evidence_of_its_own_pod():
    event = _event("a-pod", 'FailedMount: configmap "settings" not found')
    finding = rule_configmap_error(make_ctx(signals=[
        event,
        make_sig(SignalKind.CRASH_LOOP, name="other-pod"),
        make_sig(SignalKind.PENDING_POD, name="third-pod"),
    ]))[0]
    assert finding.evidence == [event]
    assert finding.fixes[0].kubectl_snippet == "kubectl describe pod -n ns a-pod"


def test_every_pod_that_cannot_pull_its_image_is_named():
    finding = rule_image_pull_error(make_ctx(signals=[
        make_sig(SignalKind.IMAGE_PULL_ERROR, name=pod) for pod in ("a-pod", "b-pod", "c-pod")
    ]))[0]
    assert "3 pods: a-pod, b-pod, c-pod" in finding.explanation


def test_a_stuck_container_is_explained_by_the_latest_event_of_its_pod():
    event = _event("a-pod", "FailedMount: hostPath type check failed")
    finding = rule_container_unavailable(make_ctx(signals=[
        make_sig(SignalKind.CONTAINER_UNAVAILABLE, name="a-pod", msg="Container app cannot start: ContainerCreating"),
        event,
        _event("other-pod", "BackOff: something else"),
        _event("a-pod", "Pulled: image already present").model_copy(update={"severity": Severity.INFO}),
    ]))[0]
    assert "FailedMount: hostPath type check failed" in finding.explanation
    assert finding.evidence[-1] == event


@pytest.mark.parametrize("message", [
    "Created: Created container configmap-reload",
    'Failed: Failed to pull image "acme/secret-manager": rpc error: code = NotFound desc = not found',
])
def test_a_name_containing_configmap_or_secret_is_not_a_missing_one(message):
    assert rule_configmap_error(make_ctx(signals=[_event("a-pod", message)])) == []


@pytest.mark.parametrize("message", [
    'Failed: Error: configmap "settings" not found',
    'FailedMount: MountVolume.SetUp failed for volume "v" : secret "tls" not found',
    "Failed: Error: couldn't find key url in ConfigMap ns/settings",
])
def test_kubelet_missing_config_messages_are_recognised(message):
    assert rule_configmap_error(make_ctx(signals=[_event("a-pod", message)]))


def test_a_normal_event_is_never_a_missing_configmap():
    event = _event("a-pod", 'configmap "settings" not found').model_copy(update={"severity": Severity.INFO})
    assert rule_configmap_error(make_ctx(signals=[event])) == []


def _errors(count: int, template: str) -> LogCluster:
    return LogCluster(fingerprint=template, template=template, count_before=0, count_after=count, is_new=False)


ROLLOUT = DeployChange(deployment="api", namespace="ns", from_revision="3", to_revision="4", deploy_time=T0)


def test_lines_that_only_mention_an_error_field_are_not_errors():
    clusters = [_errors(40, 'level=info msg="sync done" error=nil'), _errors(30, "DEBUG error handler registered")]
    assert rule_uncompared_errors(make_ctx(log_clusters=clusters, deploy_change=ROLLOUT)) == []


def test_a_small_share_of_errors_after_a_rollout_does_not_fail_the_gate():
    clusters = [_errors(10, "ERROR timeout calling db"), _errors(3990, "INFO request served")]
    finding = rule_uncompared_errors(make_ctx(log_clusters=clusters, deploy_change=ROLLOUT))[0]
    assert finding.severity == Severity.MEDIUM


def test_pods_failing_for_two_reasons_keep_both_findings():
    findings = rule_container_unavailable(make_ctx(signals=[
        make_sig(SignalKind.CONTAINER_UNAVAILABLE, name=pod, msg=f"Container {c} cannot start: {reason}")
        .model_copy(update={"target": Target(kind="Pod", namespace="ns", name=pod, container=c)})
        for pod, c, reason in (
            ("a-pod", "x", "RunContainerError"),
            ("a-pod", "y", "CreateContainerError"),
            ("b-pod", "y", "CreateContainerError"),
        )
    ]))
    kept = deduplicate(findings)
    assert len(kept) == 2
    assert any("b-pod" in f.explanation for f in kept)


@pytest.mark.parametrize("frames", [
    ["at <*>", "java.lang.IllegalStateException: no order", "Caused by: java.io.IOException", "... <*> more"],
    ["Traceback (most recent call last):", 'File <*> line <*> in handle'],
])
def test_stack_traces_do_not_hide_that_every_request_fails(frames):
    clusters = [_errors(100, "ERROR request failed")] + [_errors(1000, frame) for frame in frames]
    finding = rule_uncompared_errors(make_ctx(log_clusters=clusters, deploy_change=ROLLOUT))[0]
    assert finding.severity == Severity.HIGH
    assert "100% of log lines" in finding.explanation


def test_python_tracebacks_do_not_hide_that_every_request_fails():
    frames = "".join(
        f'  File "/app/layer{n}.py", line {n}, in handle{n}\n    return next_{n}(order)\n           ^^^^^^^^^^^^^\n'
        for n in range(25)
    )
    request = (
        "ERROR: Exception in ASGI application\nTraceback (most recent call last):\n"
        f"{frames}ValueError: order is None\n"
    )
    # No baseline to compare with, as after a rollout: nothing can be called new.
    logs = request * 40
    clusters = cluster_logs("", logs, incomplete_after_logs=logs)
    finding = rule_uncompared_errors(make_ctx(log_clusters=clusters, deploy_change=ROLLOUT))[0]
    assert finding.severity == Severity.HIGH
    assert "continuation_after" not in clusters[0].model_dump()


def _new_errors() -> LogCluster:
    return LogCluster(fingerprint="e", template="ERROR db down", count_before=0, count_after=5, is_new=True)


@pytest.mark.parametrize(
    ("rule", "ctx_kwargs"),
    [
        (rule_code_regression, {"log_clusters": [_new_errors()]}),
        (rule_uncompared_errors, {"log_clusters": [_errors(287, "ERROR db down")]}),
        (rule_latency_spike, {"log_clusters": [
            LogCluster(fingerprint="s", template="slow query", count_before=0, count_after=5, is_new=True),
        ]}),
    ],
)
def test_a_namespace_wide_finding_never_names_a_deployment_after_the_namespace(rule, ctx_kwargs):
    finding = rule(make_ctx(**ctx_kwargs))[0]
    assert finding.target == Target(kind="Namespace", namespace="ns", name="ns")
    assert "DEPLOYMENT" not in finding.fixes[0].kubectl_snippet


def test_new_errors_without_a_deployment_point_at_the_pod_that_logged_them():
    ctx = make_ctx(
        log_clusters=[_new_errors()],
        signals=[
            make_sig(SignalKind.LOG_ERROR_RATE, name="quiet-pod", value=0.0),
            make_sig(SignalKind.LOG_ERROR_RATE, name="api-7d9f-x2", value=4.0),
        ],
    )
    snippet = rule_code_regression(ctx)[0].fixes[0].kubectl_snippet
    assert snippet.startswith("kubectl logs -n ns api-7d9f-x2 --all-containers ")


def test_a_rollback_command_names_the_namespace():
    ctx = make_ctx(log_clusters=[_new_errors()], deploy_change=ROLLOUT, deployment="api")
    assert rule_code_regression(ctx)[0].fixes[0].kubectl_snippet == "kubectl rollout undo deployment/api -n ns"
