from __future__ import annotations

import hashlib
import json
import shlex
import venv
from pathlib import Path

import pytest

from test_swe_gym_sources_v2 import history
from gpt_trace_runner.superbench.adapters.swe_gym import guest_runtime as guest, task_sources


@pytest.fixture
def replay_prefix(tmp_path):
    prefix = tmp_path / "frozen-environment"
    venv.EnvBuilder(with_pip=True).create(prefix)
    return prefix


@pytest.fixture
def native_loading_plan():
    wheelhouse = {}
    scope = hashlib.sha256(task_sources.stable(wheelhouse) + b"\n").hexdigest()
    return {"scope": scope, "status": "not-targeted", "uninspected": [],
            "certificate": {"schema": 1, "roots": {}, "bindings": {}, "mapped": {}}}


@pytest.mark.parametrize("missing", [None, "wheel-provenance", "native-loading"])
def test_actual_candidate_setup_file_change_is_applied_after_clean_setup_before_hidden(
        history, tmp_path, monkeypatch, replay_prefix, native_loading_plan, missing):
    _, item, archive, record, *_ = history
    artifact = {**record,"path":str(archive)}
    teacher = tmp_path / "teacher"
    guest.clean_checkout(item, artifact, teacher)
    (teacher / "setup.py").write_text("CANDIDATE SETUP\n")
    patch = tmp_path / "candidate.patch"
    captured = guest.candidate_patch(teacher, item["base_commit"], patch)
    evaluator, logs, observed = tmp_path / "evaluator", tmp_path / "logs", tmp_path / "setup-observed"
    logs.mkdir()
    root = tmp_path / "runtime"
    (root / "task-provenance").mkdir(parents=True)
    (root / "task-provenance" / (item["instance_id"] + ".json")).write_text("{}")
    monkeypatch.setattr(guest, "ROOT", root)
    if missing != "wheel-provenance":
        guest._wheel_provenance_path(item).write_text(json.dumps({"schema": 1, "receipts": {}}))
    if missing != "native-loading":
        guest._native_loading_plan_path(item).write_text(json.dumps(native_loading_plan))
    monkeypatch.setattr(guest, "env_inventory", lambda prefix: {})
    monkeypatch.setattr(guest, "verify_os_packages", lambda: None)
    events = []
    def prepare(item, *, artifact, **kwargs):
        guest.clean_checkout(item, artifact, evaluator)
        with guest._capture_pip_installations(replay_prefix, kwargs["wheel_capture"], {}) as env:
            assert env["GPT_TRACE_PIP_CAPTURE_PHASE"] == "repo_setup"
            events.append("base")
        return replay_prefix
    monkeypatch.setattr(guest, "prepare", prepare)
    original_apply, original_shell = guest.apply_candidate, guest.shell
    def apply(*args, **kwargs):
        events.append("candidate")
        original_apply(*args, **kwargs)
    monkeypatch.setattr(guest, "apply_candidate", apply)
    def shell(commands, **kwargs):
        stage = Path(kwargs["log"]).name
        if stage == "eval-setup.log":
            events.append("setup")
            assert kwargs["env"]["GPT_TRACE_PIP_CAPTURE_PHASE"] == "eval_setup"
            assert Path(kwargs["env"]["GPT_TRACE_PIP_CAPTURE_DIR"]) == logs / "installed-wheel-capture"
            assert (evaluator / "setup.py").read_text() == "BASE SETUP\n"
            # An official setup mutation is restored after install, so applying
            # the exact base-relative persisted candidate remains well defined.
            original_shell(commands, cwd=evaluator, offline=False, log=kwargs["log"])
        elif stage == "hidden.log":
            events.append("hidden")
            assert (evaluator / "setup.py").read_text() == "CANDIDATE SETUP\n"
            original_shell(commands, cwd=evaluator, offline=False, log=kwargs["log"])
        else:
            events.append("tests")
            assert (evaluator / "hidden-test.txt").read_text() == "hidden after candidate\n"
            (logs / "tests.exit").write_text("1\n")
            (logs / "tests.log").write_text("FAILED native_test\n")
    monkeypatch.setattr(guest, "shell", shell)
    arguments = dict(candidate_sha256=captured["sha256"], candidate_size=captured["size"],
        setup=["cat setup.py > " + shlex.quote(str(observed)), "printf 'OFFICIAL SETUP MUTATION\\n' > setup.py"],
        hidden=["printf 'hidden after candidate\\n' > hidden-test.txt"], test_command="native test command", folder=logs, destination=evaluator)
    if missing is not None:
        error = {"wheel-provenance": "missing frozen installed wheel provenance",
                 "native-loading": "locked native loading plan is absent"}[missing]
        with pytest.raises(RuntimeError, match=error):
            guest.evaluate_clean(item, artifact, patch, **arguments)
        assert events == ["base", "setup"]
        assert (logs / "installed-wheel-capture").is_dir()
        assert not (evaluator / "hidden-test.txt").exists()
        return
    proof = guest.evaluate_clean(item, artifact, patch, **arguments)
    assert not (logs / "installed-wheel-capture").exists()
    assert events == ["base","setup","candidate","hidden","tests"]
    assert observed.read_text() == "BASE SETUP\n"
    assert (evaluator / "setup.py").read_text() == "CANDIDATE SETUP\n"
    assert proof == {"test_exit_status":1}


@pytest.mark.parametrize("missing_native_plan", [False, True])
def test_warming_freezes_repo_and_eval_install_inventories_separately(
        history, tmp_path, monkeypatch, replay_prefix, native_loading_plan, missing_native_plan):
    _, item, *_ = history
    item = {**item, "eval_setup_commands": ["official evaluation install"]}
    root = tmp_path / "runtime"
    for name in ("task-provenance", "logs", "caches/pip-index"):
        (root / name).mkdir(parents=True)
    monkeypatch.setattr(guest, "ROOT", root)
    phase = {"inventory": {"pip_freeze": "repo-dependency==1"}}
    monkeypatch.setattr(guest, "pristine_stored_env", lambda item: tmp_path / "stored-environment")
    prefix = replay_prefix
    site = prefix / "site-packages"
    site.mkdir(parents=True)
    monkeypatch.setattr(guest, "TASK_INPUT_ROOT", tmp_path)
    if not missing_native_plan:
        (tmp_path / "native-loading.json").write_text(json.dumps(native_loading_plan))
    monkeypatch.setattr(guest, "prepare", lambda *args, **kwargs: prefix)
    verified = []
    def verify_elf(target, *, scope, loading_certificate):
        assert target == prefix
        assert scope == guest._environment_native_scope(item["env_hash"])
        assert loading_certificate == native_loading_plan["certificate"]
        verified.append(loading_certificate)
        return {}
    monkeypatch.setattr(guest, "verify_native_elf", verify_elf)
    monkeypatch.setattr(guest, "env_inventory", lambda prefix: phase["inventory"])
    def eval_install(commands, **kwargs):
        assert commands == item["eval_setup_commands"]
        assert kwargs['env']['GPT_TRACE_PIP_CAPTURE_PREFIX'] == str(prefix)
        assert len(list(site.glob('gpttrace-capture-*.pth'))) == 1
        phase["inventory"] = {"pip_freeze": "repo-dependency==1\neval-dependency==2"}
    monkeypatch.setattr(guest, "shell", eval_install)
    def run(*args, **kwargs):
        if '-c' in args:
            code = args[args.index('-c') + 1]
            if 'sysconfig.get_path' in code:
                return json.dumps([str(site), str(site)]).encode()
            if 'gpttrace_capture' in code:
                assert len(list(site.glob('gpttrace-capture-*.pth'))) == 1
                return b''
            return b'{}'
        return b'[]'
    monkeypatch.setattr(guest, "run", run)
    monkeypatch.setattr(guest, "freeze_vcs_dependencies", lambda *args: None)
    monkeypatch.setattr(guest, "seed_pool_vcs", lambda *args: None)
    monkeypatch.setattr(guest, "_write_warm_state", lambda *args: None)
    if missing_native_plan:
        with pytest.raises(RuntimeError, match="missing selected native loading plan"):
            guest.warm_task(item, {})
        assert not verified
        assert not guest._native_loading_plan_path(item).exists()
        assert (tmp_path / "installed-wheel-capture").is_dir()
        return
    guest.warm_task(item, {})
    assert verified == [native_loading_plan["certificate"]]
    assert json.loads(guest._native_loading_plan_path(item).read_text()) == native_loading_plan
    assert not list(site.glob('gpttrace-capture-*.pth'))
    records = root / "task-provenance"
    assert json.loads((records / (item["instance_id"] + ".setup.json")).read_text()) == {"pip_freeze": "repo-dependency==1"}
    assert json.loads((records / (item["instance_id"] + ".json")).read_text()) == {"pip_freeze": "repo-dependency==1\neval-dependency==2"}


def test_clean_replay_verifies_each_install_against_its_own_frozen_phase(history, tmp_path, monkeypatch, replay_prefix):
    _, item, archive, record, *_ = history
    item = {**item, "repo_script_list": []}
    root, logs, checkout = tmp_path / "runtime", tmp_path / "logs", tmp_path / "checkout"
    (root / "task-provenance").mkdir(parents=True)
    logs.mkdir()
    before, after = {"pip_freeze": "repo-dependency==1"}, {"pip_freeze": "repo-dependency==1\neval-dependency==2"}
    (root / "task-provenance" / (item["instance_id"] + ".setup.json")).write_text(json.dumps(before))
    (root / "task-provenance" / (item["instance_id"] + ".json")).write_text(json.dumps(after))
    monkeypatch.setattr(guest, "ROOT", root)
    monkeypatch.setattr(guest, "configure_vcs_cache", lambda item: None)
    guest._wheel_provenance_path(item).write_text(json.dumps({"schema": 1, "receipts": {}}))
    monkeypatch.setattr(guest, "clone_env", lambda *args, **kwargs: replay_prefix)
    monkeypatch.setattr(guest, "setup_commands", lambda *args: ["official repo setup"])
    monkeypatch.setattr(guest, "verify_os_packages", lambda: None)
    phase = {"inventory": None}
    def install(commands, **kwargs):
        assert (checkout / "setup.py").read_text() == "BASE SETUP\n"
        is_repo = commands == ["official repo setup"]
        assert kwargs["env"]["GPT_TRACE_PIP_CAPTURE_PHASE"] == ("repo_setup" if is_repo else "eval_setup")
        assert Path(kwargs["env"]["GPT_TRACE_PIP_CAPTURE_DIR"]) == capture
        phase["inventory"] = before if is_repo else after
        (checkout / "setup.py").write_text("OFFICIAL INSTALL MUTATION\n")
    monkeypatch.setattr(guest, "shell", install)
    monkeypatch.setattr(guest, "env_inventory", lambda prefix: phase["inventory"])
    capture = logs / "installed-wheel-capture"
    prefix = guest.prepare(item, artifact={**record, "path": str(archive)}, destination=checkout,
                           log=logs / "setup.log", wheel_capture=capture)
    assert capture.is_dir()
    guest.evaluation_setup(item, prefix, ["official evaluation install"], logs, destination=checkout,
                           wheel_capture=capture)
    assert phase["inventory"] == after
    assert (checkout / "setup.py").read_text() == "BASE SETUP\n"
