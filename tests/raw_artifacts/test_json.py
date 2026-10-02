"""Test-only raw evidence proving artifact bounds remain separate from wire bounds."""

import hashlib
import json
from pathlib import Path

import pytest

from least_privilege_agent.raw_artifacts.json import ArtifactError, read_json_artifact
from least_privilege_agent.contracts.scenario import Trace
from least_privilege_agent.contracts.serialization import WireError, parse_wire

pytestmark = pytest.mark.gate_case("P01-ARTIFACT-JSON")


def test_large_trace_roundtrip_preserves_evidence_and_wire_limit(tmp_path):
    data = json.loads((Path(__file__).parents[1] / "fixtures/oracle/goldens.json").read_text())
    trace = data["trace"] | {"final_output": "test-only-transcript-" * 4000}
    raw = json.dumps(trace).encode()
    path = tmp_path / "trace.json"
    path.write_bytes(raw)
    with pytest.raises(WireError):
        parse_wire(Trace, raw)
    parsed = read_json_artifact(
        Trace,
        path,
        expected_sha256=hashlib.sha256(raw).hexdigest(),
        max_bytes=len(raw),
        max_values=1000,
    )
    assert parsed.final_output == trace["final_output"]
    assert parsed.trial.run_id == trace["trial"]["run_id"]
    assert parsed.receipts == parse_wire(Trace, json.dumps(data["trace"])).receipts


def test_artifact_ingestion_rejects_tampering_limits_ambiguity_and_links(tmp_path):
    path = tmp_path / "evidence.json"

    def read(raw, **changes):
        path.write_bytes(raw)
        settings = {
            "expected_sha256": hashlib.sha256(raw).hexdigest(),
            "max_bytes": 1000,
            "max_values": 100,
        } | changes
        return read_json_artifact(dict, path, **settings)

    assert read(b'{"a":[1,true,null]}', max_values=6) == {"a": [1, True, None]}
    for raw, changes in (
        (b"{}", {"expected_sha256": "0" * 64}),
        (b'{"a":[1,true,null]}', {"max_values": 5}),
        (b"{}", {"max_bytes": 1}),
        (b"{}", {"max_values": True}),
        (b'{"a":1,"a":2}', {}),
        (b'{"a":1.5}', {}),
        (b"NaN", {}),
        (b'"\\ud800"', {}),
        (b"[" * 34 + b"0" + b"]" * 34, {}),
        (b'{"private-test-marker":"schema-mismatch"}', {}),
    ):
        with pytest.raises(ArtifactError) as raised:
            if b"private-test-marker" in raw:
                path.write_bytes(raw)
                read_json_artifact(
                    Trace,
                    path,
                    expected_sha256=hashlib.sha256(raw).hexdigest(),
                    max_bytes=1000,
                    max_values=100,
                )
            else:
                read(raw, **changes)
        assert "private-test-marker" not in str(raised.value)
    link = tmp_path / "linked.json"
    link.symlink_to(path)
    with pytest.raises(ArtifactError, match="unavailable"):
        read_json_artifact(
            dict,
            link,
            expected_sha256=hashlib.sha256(path.read_bytes()).hexdigest(),
            max_bytes=1000,
            max_values=100,
        )
