import json
from gpt_trace_runner.superbench.adapters.swe_gym import harness


def test_local_build_input_compiler_uses_every_pinned_recipe(monkeypatch):
    def reject_network(*args, **kwargs):
        raise AssertionError('unexpected network')
    monkeypatch.setattr('urllib.request.urlopen', reject_network)
    inputs = harness.build_inputs()
    official = harness.load(reject_network)
    contract = json.loads((harness.ROOT / 'contract.json').read_bytes())
    assert inputs['pins'] == harness.PINS
    assert inputs['environments'] == contract['environments']
    assert set(inputs['tasks']) == set(contract['tasks'])
    for key, task in contract['tasks'].items():
        # The test-only tail receives fixture data, not evaluator data. The
        # preparation prefix must equal the actual official implementation.
        fixture = {**task, 'test_patch': '--- a/test_fixture.py\n+++ b/test_fixture.py\n'}
        specs = official.constants.MAP_REPO_VERSION_TO_SPECS[task['repo'].lower()][task['version']]
        commands = official.test_spec.make_eval_script_list(fixture, specs, 'testbed', '/testbed',
                                                           task['base_commit'], fixture['test_patch'])
        assert inputs['tasks'][key] == {**task, 'eval_setup_commands': commands[:-4]}
