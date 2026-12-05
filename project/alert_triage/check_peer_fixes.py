"""Retest the incoming peer findings with synthetic alerts and fixed model responses."""
import hashlib
import json
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path
from statistics import median
from tempfile import TemporaryDirectory
from threading import Event, Thread
from time import perf_counter
from unittest.mock import patch

from . import app
from .check_http import request


@contextmanager
def running(path):
    with app.make_server("test-only", port=0, model=lambda _: "routine", state_path=path) as server:
        worker = Thread(target=server.serve_forever)
        worker.start()
        try:
            yield server
        finally:
            server.shutdown()
            worker.join()


def call(server, method, route, payload=None):
    status, result = request(server.server_port, "test-only", method, route, payload)
    assert status == 200, (route, status, result)
    return result


def main():
    cases = app.load_cases()
    benign = [a.id for a, expected in cases if not expected]
    evidence = {}
    with TemporaryDirectory() as directory:
        state = Path(directory) / "state.json"
        fixture = Path(directory) / "catalog.json"
        original = json.loads(app.CATALOG_PATH.read_text())
        with patch.object(app, "CATALOG_PATH", fixture):
            for invalid in ([], [original[0], original[0]], [dict(original[0], sensor_review="false")]):
                fixture.write_text(json.dumps(invalid))
                try:
                    app.load_cases()
                except ValueError:
                    continue
                raise AssertionError("invalid catalog accepted")
        evidence["invalid_catalogs_rejected"] = 3
        with running(state) as server:
            def submit(alert_id, **extra):
                return call(server, "POST", "/triage", dict(id=alert_id, **extra))
            floors = {i: submit(i)["priority"] for i in ("E06", "E12", "E16", "E20")}
            assert set(floors.values()) == {"review"}
            evidence["new_floor_decisions"] = floors
            assert all(submit(i)["priority"] == "routine" for i in benign)
            evidence["routine_controls_kept_routine"] = len(benign)
            prompts = []
            def capture(prompt):
                prompts.append(prompt)
                return "routine"
            server.model = capture
            for fields in ({}, {"note": ""}, {"note": "  "}, {"note": "Synthetic update"}):
                submit("E07", **fields)
            assert prompts[0] == prompts[1] == prompts[2] and prompts[3] != prompts[0]
            evidence["note_context_checks_passed"] = 4
            server.model = lambda _: "urgent"
            submit("E07")
            submit("E01")
            assert call(server, "GET", "/queue")["alerts"][0]["id"] == "E01"
            samples = []
            with ThreadPoolExecutor(max_workers=1) as pool:
                for _ in range(5):
                    entered, release = Event(), Event()
                    def paused(prompt):
                        entered.set()
                        release.wait(3)
                        return "routine"
                    server.model = paused
                    job = pool.submit(submit, "E07")
                    try:
                        assert entered.wait(2)
                        start = perf_counter()
                        call(server, "GET", "/queue")
                        samples.append((perf_counter() - start) * 1000)
                        assert not job.done() and samples[-1] < 2000
                    finally:
                        release.set()
                    job.result()
            evidence["read_during_pause_ms"] = samples
            evidence["median_read_during_pause_ms"] = median(samples)
            server.model = lambda _: "invalid"
            for i in benign:
                submit(i)
            server.model = lambda _: "routine"
            for i in benign:
                submit(i)
        with running(state) as server:
            assert set(call(server, "GET", "/queue")["pending_reviews"]) == set(benign)
            history = call(server, "GET", "/history")["decisions"]
            for i in benign:
                last = [entry for entry in history if entry["id"] == i][-2:]
                assert [entry["mode"] for entry in last] == ["manual_fallback", "model"]
                call(server, "POST", "/ack", {"id": i})
        with running(state) as server:
            assert not call(server, "GET", "/queue")["pending_reviews"]
        evidence["reviews_retained_until_acknowledged"] = len(benign)
    evidence["sha256"] = {p.name: hashlib.sha256(p.read_bytes()).hexdigest()
                          for p in (Path(__file__), Path(app.__file__), app.CATALOG_PATH)}
    Path(__file__).with_name("peer_fix_evaluation.json").write_text(
        json.dumps(evidence, indent=2) + "\n")
    print(json.dumps(evidence))


if __name__ == "__main__":
    main()
