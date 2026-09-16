from datetime import UTC, datetime, timedelta

from detection_engine.state.window import SlidingWindowStore

T0 = datetime(2026, 9, 17, 10, 0, 0, tzinfo=UTC)


def test_values_accumulate_within_window() -> None:
    store = SlidingWindowStore(window_seconds=300, max_lateness_seconds=30)
    store.add("k", T0, "a")
    store.add("k", T0 + timedelta(seconds=60), "b")
    result = store.add("k", T0 + timedelta(seconds=120), "c")
    assert result.values == ["a", "b", "c"]


def test_entries_older_than_window_are_evicted() -> None:
    store = SlidingWindowStore(window_seconds=100, max_lateness_seconds=30)
    store.add("k", T0, "a")
    store.add("k", T0 + timedelta(seconds=50), "b")
    # This event's timestamp becomes the new watermark; the cutoff is
    # watermark - window_seconds = T0+250-100 = T0+150, which is after
    # both "a" (T0) and "b" (T0+50) -- both must be evicted.
    result = store.add("k", T0 + timedelta(seconds=250), "c")
    assert result.values == ["c"]


def test_different_group_keys_are_independent() -> None:
    store = SlidingWindowStore(window_seconds=300, max_lateness_seconds=30)
    store.add("actor-1", T0, "RoleA")
    result = store.add("actor-2", T0, "RoleB")
    assert result.values == ["RoleB"]


def test_out_of_order_event_within_tolerance_is_accepted() -> None:
    store = SlidingWindowStore(window_seconds=300, max_lateness_seconds=30)
    store.add("k", T0, "a")
    store.add("k", T0 + timedelta(seconds=60), "b")
    # 15s behind the current watermark (T0+60s) -- within the 30s tolerance.
    result = store.add("k", T0 + timedelta(seconds=45), "c")
    assert set(result.values) == {"a", "b", "c"}
    assert result.late_event_count == 0


def test_event_beyond_max_lateness_is_rejected_and_counted() -> None:
    store = SlidingWindowStore(window_seconds=300, max_lateness_seconds=30)
    store.add("k", T0, "a")
    store.add("k", T0 + timedelta(seconds=60), "b")
    # 50s behind the current watermark (T0+60s) -- beyond the 30s tolerance.
    result = store.add("k", T0 + timedelta(seconds=10), "late")
    assert "late" not in result.values
    assert result.late_event_count == 1

    # A second late event for the same key increments the counter further.
    result2 = store.add("k", T0 + timedelta(seconds=5), "later")
    assert result2.late_event_count == 2


def test_late_event_counter_is_per_group_key() -> None:
    store = SlidingWindowStore(window_seconds=300, max_lateness_seconds=10)
    store.add("actor-1", T0 + timedelta(seconds=100), "x")
    store.add("actor-1", T0, "too-late")  # rejected for actor-1
    result = store.add("actor-2", T0, "fresh")  # actor-2 has no prior watermark
    assert result.late_event_count == 0
