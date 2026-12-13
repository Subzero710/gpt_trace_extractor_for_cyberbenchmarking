from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
import os
import hashlib
import json
from pathlib import Path

from ..models import EvaluationResult, TaskSpec
from ...models import CapturedConversation


@dataclass(frozen=True, slots=True)
class PreparedBenchmarkContext:
    """Opaque marker for adapter-owned preparation state."""

    pass


class BenchmarkAdapter(ABC):
    adapter_id: str
    adapter_version: str

    @property
    def source_root(self) -> Path:
        base = Path(
            os.environ.get(
                "GPT_TRACE_SUPERBENCH_SOURCE_ROOT",
                "/data/state/superbench/sources",
            )
        )
        return base / self.adapter_id

    def fetch(self) -> None:
        """Fetch/pin upstream source material required by this adapter, if any."""
        return None

    def run_source_fetch(self, revision, *, discover, validate, acquire, verify):
        """Discovery -> immutable source plan -> acquisition -> verification.

        Source metadata indispensable to discovery is admitted by discover.
        On retry, no resolver or metadata lookup may change the frozen plan.
        The execution host separately owns any environment preparation.
        """
        from gpt_trace_transport.local_templates import atomic_json, canonical, safe
        from gpt_trace_transport.object_store import ObjectStore
        root = self.source_root
        root.mkdir(parents=True, exist_ok=True)
        safe(root, directory=True, owner=os.geteuid())
        identity = {'schema': 1, 'adapter': self.adapter_id, 'revision': revision}
        key = hashlib.sha256(canonical(identity)).hexdigest()
        plan_path = root / ('source-plan-' + key + '.json')
        with ObjectStore(root.parent).acquisition(key, scope='source-plan'):
            if plan_path.exists() or plan_path.is_symlink():
                plan = json.loads(safe(plan_path, immutable=True, owner=os.geteuid()).read_bytes())
                if set(plan) != {'identity', 'inputs'} or plan['identity'] != identity:
                    raise RuntimeError('source fetch plan identity differs')
                validate(plan['inputs'])
            else:
                plan = {'identity': identity, 'inputs': discover()}
                validate(plan['inputs'])
                atomic_json(plan_path, plan)
            acquire(plan['inputs'])
            verify(plan['inputs'])

    @abstractmethod
    def discover_tasks(self) -> list[TaskSpec]: ...

    def task_order_key(self, task: TaskSpec) -> str:
        """Stable campaign selection order; default adapters retain task-ID order."""
        return task.task_id

    def materialize_task(self, task: TaskSpec, staging_root: Path) -> TaskSpec:
        return task

    async def prepare(self, task: TaskSpec) -> PreparedBenchmarkContext:
        return PreparedBenchmarkContext()

    async def recover(
        self,
        task: TaskSpec,
        *,
        attempt: int,
        app_environments: dict[str, str],
    ) -> PreparedBenchmarkContext:
        return await self.prepare(task)

    @property
    def uses_runtime_hooks(self) -> bool:
        return False

    async def prepare_runtime(self, task, *, prepared, runtime) -> None:
        """Trusted setup after VM boot, before teacher interaction."""
        return None

    async def capture_candidate(self, task, *, prepared, captured, runtime) -> dict:
        """Export a candidate before the durable grading checkpoint."""
        return {}

    async def evaluate_runtime(self, task, *, prepared, captured, candidate, runtime):
        return await self.evaluate(task, prepared=prepared, captured=captured)

    async def evaluate(
        self,
        task: TaskSpec,
        *,
        prepared: PreparedBenchmarkContext,
        captured: CapturedConversation,
    ) -> EvaluationResult | None:
        """Return a native verdict when the benchmark has one, otherwise None."""
        return None

    async def cleanup(
        self,
        task: TaskSpec,
        *,
        prepared: PreparedBenchmarkContext | None,
    ) -> None:
        return None
