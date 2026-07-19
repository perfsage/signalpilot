from datetime import datetime, timezone
from pathlib import Path

from signalpilot.models import Analysis
from signalpilot.storage.analysis_store import AnalysisStore

T0 = datetime(2024, 6, 1, tzinfo=timezone.utc)


def make_analysis(id_: str = "abc123", namespace: str = "prod") -> Analysis:
    return Analysis(
        id=id_,
        ts=T0,
        namespace=namespace,
        deployment="my-app",
        findings=[],
        sources_used=["kube_api"],
        deploy_change=None,
    )


class TestAnalysisStore:
    def test_save_load_html_and_list(self, tmp_path: Path) -> None:
        store = AnalysisStore(tmp_path)
        analysis = make_analysis()
        store.save(analysis, "<html>report</html>")

        loaded = store.load("abc123")
        assert loaded is not None
        assert loaded.namespace == "prod"
        assert store.load_html("abc123") == "<html>report</html>"

        records = store.list_records()
        assert len(records) == 1
        assert records[0].id == "abc123"
        assert records[0].namespace == "prod"

    def test_list_filters_by_namespace(self, tmp_path: Path) -> None:
        store = AnalysisStore(tmp_path)
        store.save(make_analysis("a1", "ns1"), "<html>a</html>")
        store.save(make_analysis("a2", "ns2"), "<html>b</html>")

        assert len(store.list_records(namespace="ns1")) == 1
        assert store.list_records(namespace="ns1")[0].id == "a1"

    def test_load_missing_returns_none(self, tmp_path: Path) -> None:
        store = AnalysisStore(tmp_path)
        assert store.load("missing") is None
        assert store.load_html("missing") is None

    def test_recent_for_deployment(self, tmp_path: Path) -> None:
        store = AnalysisStore(tmp_path)
        store.save(make_analysis("old1"), "<html></html>")
        store.save(make_analysis("new1"), "<html></html>")

        recent = store.recent_for_deployment("prod", "my-app", limit=1)
        assert len(recent) == 1
