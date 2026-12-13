from pathlib import Path

import pyarrow as pa
import pyarrow.parquet as pq
import pytest

from gpt_trace_runner.models import CapturedConversation
from gpt_trace_runner.superbench.adapters.base import PreparedBenchmarkContext
from gpt_trace_runner.superbench.adapters.gaia import (
    GAIAAdapter,
    GAIA_LEVEL,
    GAIA_METADATA_FILE,
    GAIA_REVISION,
    gaia_question_scorer,
    _runtime_tools,
)


def _write_metadata(path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    table = pa.Table.from_pylist([
        {
            "task_id": "task-web",
            "Question": "What is the answer?",
            "Level": GAIA_LEVEL,
            "Final answer": "Paris",
            "file_name": None,
            "file_path": None,
            "Annotator Metadata": {
                "Tools": "1. A web browser.\n2. A search engine.",
            },
        },
        {
            "task_id": "task-direct",
            "Question": "What is two plus two?",
            "Level": GAIA_LEVEL,
            "Final answer": "4",
            "file_name": None,
            "file_path": None,
            "Annotator Metadata": {"Tools": ""},
        },
        {
            "task_id": "task-file",
            "Question": "Read the attachment and answer.",
            "Level": GAIA_LEVEL,
            "Final answer": "42",
            "file_name": "sample.txt",
            "file_path": "2023/validation/sample.txt",
            "Annotator Metadata": {"Tools": "1. A calculator."},
        },
    ])
    pq.write_table(table, path)
    return path


def test_gaia_native_scorer():
    assert gaia_question_scorer("$1,234", "1234")
    assert gaia_question_scorer("Sea Gull", "sea-gull")
    assert gaia_question_scorer("Paris; 2", "paris,2")
    assert not gaia_question_scorer("Paris, 3", "paris,2")


def test_discover_exposes_only_annotated_or_attachment_tools_without_forcing(
    tmp_path, monkeypatch
):
    monkeypatch.setenv("GPT_TRACE_SUPERBENCH_SOURCE_ROOT", str(tmp_path))
    adapter = GAIAAdapter()
    _write_metadata(adapter.revision_root / GAIA_METADATA_FILE)
    attachment = adapter.revision_root / "2023/validation/sample.txt"
    attachment.parent.mkdir(parents=True, exist_ok=True)
    attachment.write_text("42\n", encoding="utf-8")

    tasks = adapter.discover_tasks()

    web = next(task for task in tasks if task.metadata["upstream_task_id"] == "task-web")
    direct = next(
        task for task in tasks if task.metadata["upstream_task_id"] == "task-direct"
    )
    file_task = next(task for task in tasks if task.metadata["upstream_task_id"] == "task-file")

    assert web.tools == ("kali-workstation",)
    assert direct.tools == ("kali-workstation",)
    assert file_task.tools == ("kali-workstation",)

    assert "Use Browser" not in web.prompt
    assert "Use Code Workspace" not in file_task.prompt
    assert "/workspace/attachments/" in file_task.prompt
    assert web.metadata["annotator_tools"] == "1. A web browser.\n2. A search engine."
    assert direct.metadata["annotator_tools"] is None

    assert all(task.metadata["source_revision"] == GAIA_REVISION for task in tasks)
    assert file_task.metadata["source_file_sha256"]
    assert web.metadata["source_file_sha256"] is None
    assert all("Final answer" not in task.metadata for task in tasks)


def test_fetch_only_downloads_adapter_owned_source_files(tmp_path, monkeypatch):
    import hashlib
    import json
    from gpt_trace_runner.superbench.adapters import gaia

    monkeypatch.setenv("GPT_TRACE_SUPERBENCH_SOURCE_ROOT", str(tmp_path))
    adapter = GAIAAdapter()
    calls = []
    attachment = "2023/validation/sample.txt"
    payload = b"42\n"

    def fake_fetch(filename):
        assert filename == GAIA_METADATA_FILE
        calls.append(('metadata', filename))
        return _write_metadata(adapter._local_path(filename))

    def discover(storage, *, url, revision, **kwargs):
        calls.append(('discover', url))
        return {'url': url, 'revision': revision, 'etag': hashlib.sha256(payload).hexdigest(),
                'size': len(payload)}

    def acquire(storage, destination, *, url, revision, locked, **kwargs):
        plan, = adapter.source_root.glob('source-plan-*.json')
        assert json.loads(plan.read_bytes())['inputs']['files'][attachment] == locked
        assert not plan.stat().st_mode & 0o222
        calls.append(('acquire', url))
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(payload)
        return destination

    monkeypatch.setattr(adapter, "_fetch_file", fake_fetch)
    monkeypatch.setattr(gaia, 'discover_artifact', discover)
    monkeypatch.setattr(gaia, 'fetch_artifact', acquire)
    adapter.fetch()
    url = adapter._remote_url(attachment)
    assert calls == [('metadata', GAIA_METADATA_FILE), ('discover', url), ('acquire', url)]
    adapter.fetch()
    assert calls[-1] == ('acquire', url)
    assert len(calls) == 4


@pytest.mark.asyncio
async def test_file_task_is_seeded_only_into_code_workspace(tmp_path, monkeypatch):
    monkeypatch.setenv("GPT_TRACE_SUPERBENCH_SOURCE_ROOT", str(tmp_path))
    adapter = GAIAAdapter()
    _write_metadata(adapter.revision_root / GAIA_METADATA_FILE)
    attachment = adapter.revision_root / "2023/validation/sample.txt"
    attachment.parent.mkdir(parents=True, exist_ok=True)
    attachment.write_text("42\n", encoding="utf-8")

    task = next(item for item in adapter.discover_tasks() if item.metadata["upstream_task_id"] == "task-file")
    materialized = adapter.materialize_task(task, tmp_path / "staging")

    assert materialized.attachments == ()
    assert materialized.initial_workspace is not None
    seeded = materialized.initial_workspace / "attachments" / "sample.txt"
    assert seeded.read_text(encoding="utf-8") == "42\n"

    captured = CapturedConversation(
        conversation_id="c1",
        messages=[{"author": {"role": "assistant"}, "content": {"parts": ["FINAL ANSWER: 42"]}}],
    )
    prepared = PreparedBenchmarkContext()
    result = await adapter.evaluate(task, prepared=prepared, captured=captured)
    assert result.verdict == "pass"
    assert result.score == 1.0

    materialized_root = materialized.initial_workspace.parent
    await adapter.cleanup(materialized, prepared=prepared)
    assert not materialized_root.exists()

def test_every_gaia_task_exposes_kali_workstation() -> None:
    assert _runtime_tools(file_path=None, annotator_tools="") == ("kali-workstation",)
    assert _runtime_tools(file_path=None, annotator_tools="web browser") == ("kali-workstation",)
    assert _runtime_tools(file_path="attachment.pdf", annotator_tools="") == ("kali-workstation",)
