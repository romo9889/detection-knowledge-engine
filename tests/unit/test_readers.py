import asyncio
from pathlib import Path

from detection_engine.ingestion.readers import follow_ndjson, iter_ndjson
from detection_engine.models.common import LogSource

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures"


def test_iter_ndjson_skips_corrupted_lines_and_reports_them() -> None:
    errors: list[tuple[int, Exception]] = []
    events = list(
        iter_ndjson(
            FIXTURES / "corrupted_events.ndjson",
            LogSource.AWS_CLOUDTRAIL,
            on_error=lambda path, line_no, line, exc: errors.append((line_no, exc)),
        )
    )
    assert len(events) == 2, "2 valid lines out of 4 should parse"
    assert [line_no for line_no, _ in errors] == [2, 3]
    assert isinstance(errors[0][1], Exception)  # line 2: JSONDecodeError
    from pydantic import ValidationError

    assert isinstance(errors[1][1], ValidationError)  # line 3: missing eventID


def test_iter_ndjson_skips_blank_lines(tmp_path: Path) -> None:
    path = tmp_path / "log.ndjson"
    path.write_text("\n\n")
    events = list(iter_ndjson(path, LogSource.AWS_CLOUDTRAIL))
    assert events == []


def test_follow_ndjson_yields_existing_lines_then_tails_new_ones(tmp_path: Path) -> None:
    path = tmp_path / "follow.ndjson"
    path.write_text(
        '{"eventVersion":"1.08","eventID":"e1","eventTime":"2026-09-17T10:00:00Z",'
        '"eventSource":"sts.amazonaws.com","eventName":"AssumeRole","eventType":"AwsApiCall",'
        '"userIdentity":{"type":"AssumedRole","arn":"arn:aws:sts::1:assumed-role/D/j"}}\n'
    )

    async def scenario() -> list[str]:
        gen = follow_ndjson(path, LogSource.AWS_CLOUDTRAIL, poll_interval=0.05)
        first = await gen.__anext__()

        async def append_second() -> None:
            await asyncio.sleep(0.15)
            with path.open("a") as handle:
                handle.write(
                    '{"eventVersion":"1.08","eventID":"e2","eventTime":"2026-09-17T10:00:05Z",'
                    '"eventSource":"sts.amazonaws.com","eventName":"AssumeRole","eventType":"AwsApiCall",'
                    '"userIdentity":{"type":"AssumedRole","arn":"arn:aws:sts::1:assumed-role/D/j"}}\n'
                )

        appender = asyncio.create_task(append_second())
        second = await asyncio.wait_for(gen.__anext__(), timeout=2.0)
        await appender
        await gen.aclose()
        return [first.event_id, second.event_id]

    assert asyncio.run(scenario()) == ["e1", "e2"]


def test_follow_ndjson_skips_corrupted_line_and_keeps_tailing(tmp_path: Path) -> None:
    path = tmp_path / "follow.ndjson"
    path.write_text("")

    async def scenario() -> list[tuple[int, str]]:
        errors: list[tuple[int, str]] = []
        gen = follow_ndjson(
            path,
            LogSource.AWS_CLOUDTRAIL,
            poll_interval=0.05,
            on_error=lambda p, line_no, line, exc: errors.append((line_no, type(exc).__name__)),
        )

        async def append_lines() -> None:
            await asyncio.sleep(0.1)
            with path.open("a") as handle:
                handle.write("not valid json\n")
                handle.write(
                    '{"eventVersion":"1.08","eventID":"e1","eventTime":"2026-09-17T10:00:00Z",'
                    '"eventSource":"sts.amazonaws.com","eventName":"AssumeRole","eventType":"AwsApiCall",'
                    '"userIdentity":{"type":"AssumedRole","arn":"arn:aws:sts::1:assumed-role/D/j"}}\n'
                )

        appender = asyncio.create_task(append_lines())
        event = await asyncio.wait_for(gen.__anext__(), timeout=2.0)
        assert event.event_id == "e1"
        await appender
        await gen.aclose()
        return errors

    errors = asyncio.run(scenario())
    assert errors == [(1, "JSONDecodeError")]
