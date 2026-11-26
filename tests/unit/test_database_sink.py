"""The sink that joins the streaming engine to the knowledge layer."""

from __future__ import annotations

from detection_engine.sinks.database import DatabaseSink


def test_sink_persists_the_alert(knowledge_store, sample_alert) -> None:
    DatabaseSink(knowledge_store, echo=False)(sample_alert)

    stored = knowledge_store.alerts.get(sample_alert.alert_id)
    assert stored is not None
    assert stored.rule_id == sample_alert.rule_id


def test_sink_echoes_a_one_line_summary(knowledge_store, sample_alert, capsys) -> None:
    DatabaseSink(knowledge_store, echo=True)(sample_alert)

    out = capsys.readouterr().out
    assert "[alert]" in out
    assert "HIGH" in out
    assert "k8s_privileged_pod_creation" in out


def test_a_storage_failure_does_not_stop_the_pipeline(knowledge_store, sample_alert, capsys) -> None:
    """A detection engine that dies because its output store is briefly
    unavailable turns a storage problem into a blind spot -- the worse of
    the two failures."""
    knowledge_store.db.close()

    DatabaseSink(knowledge_store, echo=False)(sample_alert)  # must not raise

    assert "failed to persist" in capsys.readouterr().out


def test_sink_matches_the_pipeline_sink_interface() -> None:
    """`run_pipeline` accepts any Callable[[Alert], ...]; this is what let
    persistence be added without touching the pipeline."""
    import inspect

    from detection_engine.sinks.console import console_sink

    sink_params = list(inspect.signature(DatabaseSink.__call__).parameters)
    console_params = list(inspect.signature(console_sink).parameters)
    assert sink_params == ["self", *console_params]


def test_build_sink_defaults_to_persisting(monkeypatch, tmp_path) -> None:
    """An alert that only reaches stdout cannot be triaged, phased or
    learned from, so persistence is the default."""
    from detection_engine.__main__ import _build_sink

    monkeypatch.setenv("KB_PATH", str(tmp_path / "kb.db"))
    sink = _build_sink()
    assert isinstance(sink, DatabaseSink)


def test_build_sink_can_opt_back_out_to_stdout(monkeypatch) -> None:
    from detection_engine.__main__ import _build_sink
    from detection_engine.sinks.console import console_sink

    monkeypatch.setenv("KB_PATH", "")
    assert _build_sink() is console_sink
