"""Download-only SWE-Gym Lite fetcher regression tests; no network/KVM/VM."""
from __future__ import annotations
import hashlib
import contextlib
import concurrent.futures
import io
import importlib.util
import json
import os
import re
import subprocess
import threading
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('superbench_pool_under_test', ROOT / 'scripts/superbench_pool.py')
pool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pool)


class FixtureAptMetadata:
    def keyring(self, destination, *, url, fingerprint, validate, acquire):
        # These tests model the acquisition/solver orchestration. The real
        # GPG and cache implementation has its own integration tests.
        acquire(destination)



def fixture_target(full_version="3.10.14", *, platform_tag="manylinux_2_17_x86_64"):
    model=pool._target_environment_module()
    major,minor,_=full_version.split(".")
    base=model.TargetEnvironment(
        markers={
            "implementation_name":"cpython", "implementation_version":"3.13.0",
            "os_name":"posix", "platform_machine":"x86_64",
            "platform_release":"fixture-kernel", "platform_system":"Linux",
            "platform_version":"fixture-kernel-version",
            "python_full_version":"3.13.0", "python_version":"3.13",
            "platform_python_implementation":"CPython", "sys_platform":"linux",
        },
        tags=("cp313-cp313-"+platform_tag, "py3-none-any"),
        implementation="cpython", abi="cp313", architecture="x86_64",
        source="verified-target-interpreter", interpreter_sha256="f"*64,
    )
    return model.conda_target(
        full_version=full_version, base_target=base,
        python_artifact_sha256=hashlib.sha256(full_version.encode()).hexdigest(),
        source="test-locked-conda:"+major+"."+minor,
    )


class TestStaticDependencyResolution(unittest.TestCase):
    def test_cached_probe_target_fingerprint_preserves_exact_cache_identity(self):
        target = fixture_target()
        digest = pool._target_fingerprint(target)
        candidate = {
            'kind': 'wheel', 'name': 'Example_Package', 'version': '1.2.3',
            'filename': 'example_package-1.2.3-py3-none-any.whl',
            'item': {'url': 'https://files.pythonhosted.org/example_package-1.2.3.whl',
                     'digests': {'sha256': hashlib.sha256(b'exact artifact').hexdigest()}},
        }
        for no_deps in (False, True):
            self.assertEqual(
                pool._candidate_probe_identity(candidate, target, no_deps),
                pool._candidate_probe_identity_from_fingerprint(candidate, digest, no_deps),
            )

    def test_moto_named_install_requires(self):
        source = '''from setuptools import setup\ninstall_requires = ["requests>=2", "boto3>=1.9"]\nsetup(install_requires=install_requires)\n'''
        requirements, issues = pool.setup_static(source)
        self.assertEqual(requirements, {'requests>=2', 'boto3>=1.9'})
        self.assertEqual(issues, [])

    def test_dask_conditional_setup_requires_requires_known_invocation(self):
        # The 13 historical pinned Dask setup.py files switch on sys.argv.
        source = ("""import sys
from setuptools import setup
install_requires = ["pyyaml"]
if {"pytest", "test", "ptr"}.intersection(sys.argv):
    setup_requires = ["pytest-runner"]
else:
    setup_requires = []
setup(install_requires=install_requires, setup_requires=setup_requires)
""")
        requirements, issues = pool.setup_static(source, python_version='3.8')
        self.assertEqual(issues, [])
        self.assertEqual(requirements, {'pyyaml'})

    def test_unknown_conditional_dynamic_requirement_is_rejected(self):
        source = ("""if unknown_condition():
    setup_requires = unknown_package_list()
else:
    setup_requires = []
setup(setup_requires=setup_requires)
""")
        requirements, issues = pool.setup_static(source)
        self.assertEqual(requirements, set())
        self.assertTrue(any('setup_requires' in issue for issue in issues))

    def test_conditional_install_requires_requires_known_branch(self):
        source = ("""if unknown_condition():
    install_requires = ["alpha>=1", "shared"]
else:
    install_requires = ["beta>=2", "shared"]
setup(install_requires=install_requires)
""")
        requirements, issues = pool.setup_static(source)
        self.assertTrue(any('install_requires' in issue for issue in issues))
        self.assertEqual(requirements, set())

    def test_dynamic_setup_metadata_is_not_silently_ignored(self):
        requirements, issues = pool.setup_static('setup(install_requires=dynamic())')
        self.assertFalse(requirements)
        self.assertTrue(issues)

    def test_dynamic_unrelated_setup_kwargs_do_not_poison_literal_dependencies(self):
        source = 'setup_args={"name": dynamic_name(), "install_requires": ["dep==1"]}\nsetup(**setup_args)\n'
        requirements, issues = pool.setup_static(source)
        self.assertEqual(requirements,{'dep==1'})
        self.assertEqual(issues,[])

    def test_dynamic_setup_kwarg_key_is_not_silently_ignored(self):
        source = 'setup_args={dynamic_key(): ["dep==1"]}\nsetup(**setup_args)\n'
        requirements, issues = pool.setup_static(source)
        self.assertFalse(requirements)
        self.assertTrue(any('**kwargs' in item for item in issues))

    def test_requirements_and_constraints_remain_separate(self):
        sources = {'nested.txt': 'urllib3>=1\n', 'limits.txt': 'urllib3<2\n'}
        reqs, git, constraints = pool.parse_requirements(
            '-r nested.txt\n-c limits.txt\nrequests\n', 'base.txt',
            lambda name, required=False: sources[name])
        self.assertEqual(reqs, {'urllib3>=1', 'requests'})
        self.assertEqual(constraints, {'urllib3<2'})
        self.assertEqual(git, set())

    def test_hydra_git_protocol_rewrite_and_pep508(self):
        command = "sed -i 's|isort@git+git://github.com/timothycrosley/isort|isort@git+https://github.com/timothycrosley/isort|g' requirements/dev.txt"
        raw = 'isort@git+git://github.com/timothycrosley/isort.git@c54b3dd#egg=isort\n'
        changed = pool.transformed_source('facebookresearch/hydra', 'requirements/dev.txt', raw, [command])
        deps, vcs, constraints = pool.parse_requirements(changed, 'requirements/dev.txt', lambda *_: '')
        self.assertEqual(deps, set())
        self.assertEqual(constraints, set())
        self.assertEqual(vcs, {'git+https://github.com/timothycrosley/isort.git@c54b3dd#egg=isort'})

    def test_literal_file_guarded_sed_uses_pinned_source_existence(self):
        command = "[ -f setup.py ] && sed -i 's/old-dependency/new-dependency/' setup.py"
        self.assertEqual(
            pool.transformed_source('fixture', 'setup.py', 'old-dependency\n', [command]),
            'new-dependency\n',
        )
        self.assertIsNone(pool.transformed_source('fixture', 'setup.py', None, [command]))

    def test_contract_has_no_glued_adjacent_file_existence_guard(self):
        contract=json.loads((ROOT/'apps/runner/src/gpt_trace_runner/superbench/adapters/swe_gym/contract.json').read_bytes())
        glued=[]
        for task in contract['tasks'].values():
            for command in task['repo_script_list']:
                marker=command.find('[ -f ')
                if marker>0 and not command[marker-1].isspace():
                    glued.append(command)
        self.assertEqual(glued,[])

    def test_compound_shell_echo_does_not_swallow_earlier_quote_or_group_redirection(self):
        # Reproduce the exact recipe syntax retained in the pinned benchmark.
        contract=json.loads((ROOT/'apps/runner/src/gpt_trace_runner/superbench/adapters/swe_gym/contract.json').read_bytes())
        commands={command for task in contract['tasks'].values()
                  for command in task['repo_script_list']
                  if '>> requirements/requirements.txt' in command and 'echo ' in command}
        self.assertTrue(commands,'the real compound-shell fixture must be present')
        original='omegaconf>=2.0\nantlr4-python3-runtime==4.8\n'
        for command in commands:
            with self.subTest(command=command):
                transformed=pool.transformed_source('fixture','requirements/requirements.txt',
                                                     original,[command])
                self.assertEqual(transformed,original+'\npip==24.0\n')
                requirements,vcs,constraints=pool.parse_requirements(
                    transformed,'requirements/requirements.txt',lambda _name,required=False: '')
                self.assertEqual(requirements,{'omegaconf>=2.0',
                                               'antlr4-python3-runtime==4.8','pip==24.0'})
                self.assertFalse(vcs)
                self.assertFalse(constraints)

    def test_echo_append_shell_lexer_respects_quoted_operators_and_command_scope(self):
        command=('echo ";" >> requirements.txt; '
                 'echo "&&" >> requirements.txt; '
                 'python -c \'print("echo fake >> requirements.txt")\'; '
                 'echo "real" >> requirements.txt; '
                 'echo "elsewhere" >> another.txt')
        text=pool.transformed_source('fixture','requirements.txt','existing\n',[command])
        self.assertEqual(text,'existing\n;\n&&\nreal\n')
        another=pool.transformed_source('fixture','another.txt','',[command])
        self.assertEqual(another,'elsewhere\n')

    def test_echo_append_keeps_source_sed_transformation_independent(self):
        command=('sed -i \'s|git://github.com|https://github.com|g\' requirements/dev.txt; '
                 'echo "pip==24.0" >> requirements/requirements.txt')
        self.assertEqual(pool.transformed_source('fixture','requirements/dev.txt',
                         'git://github.com/example\n',[command]),'https://github.com/example\n')
        self.assertEqual(pool.transformed_source('fixture','requirements/requirements.txt',
                         'existing\n',[command]),'existing\npip==24.0\n')

    def test_literal_echo_append_refuses_runtime_shell_expansion(self):
        with self.assertRaisesRegex(RuntimeError,'dynamic echo content'):
            pool.transformed_source('fixture','requirements.txt','',
                                    ['echo "$DEPENDENCY" >> requirements.txt'])

    def test_setup_main_guard_uses_script_identity(self):
        source=('from setuptools import setup\n'
                'if __name__ == "__main__":\n'
                '    setup(install_requires=["dep>=1"])\n')
        requirements,issues=pool.setup_static(source,python_version='3.10.14')
        self.assertEqual(requirements,{'dep>=1'})
        self.assertEqual(issues,[])

    def test_setup_file_reader_and_partial_kwargs_are_resolved_without_execution(self):
        source=('from setuptools import setup\n'
                'from os.path import join, dirname, abspath\n'
                'def read_requirements(name):\n'
                '    path=join(dirname(abspath(__file__)),name)\n'
                '    with open(path) as stream:\n'
                '        return [row.strip() for row in stream.readlines()]\n'
                'def extras_require():\n'
                '    return {"test":["pytest"]}\n'
                'requirements=read_requirements("requirements.txt")\n'
                'unrelated=dynamic_value()\n'
                'kwargs={"install_requires":requirements,"extras_require":extras_require(),"data_files":unrelated}\n'
                'setup(**kwargs)\n')
        requirements,remote,issues=pool.setup_requirements_from_sources(
            source,lambda name,required=False:'alpha>=1\nbeta==2\n' if name=='requirements.txt' else None,
            python_version='3.10.14')
        self.assertEqual(requirements,{'alpha>=1','beta==2'})
        self.assertEqual(remote,set())
        self.assertEqual(issues,[])

    def test_setup_wrapper_reached_from_main_guard_is_interpreted_statically(self):
        source=('from setuptools import setup\n'
                'def run_setup(binary=False):\n'
                '    if binary:\n'
                '        ext=["native"]\n'
                '    else:\n'
                '        ext=[]\n'
                '    setup(install_requires=["six>=1.4"],ext_modules=ext)\n'
                'if __name__ == "__main__":\n'
                '    try:\n'
                '        run_setup(binary=True)\n'
                '    except RuntimeError:\n'
                '        run_setup(binary=False)\n')
        requirements,issues=pool.setup_static(source,python_version='3.10.14')
        self.assertEqual(requirements,{'six>=1.4'})
        self.assertEqual(issues,[])

    def test_setup_invocations_are_derived_from_official_commands(self):
        self.assertEqual(pool.setup_script_invocations([
            'python setup.py develop',
            'python -m pip install -e .',
        ]),(('setup.py','develop'),('setup.py','egg_info')))

    def test_pydantic_make_install_invocations_keep_order(self):
        commands = ['python -m pip install -U pip', 'pip install -r requirements/all.txt', 'pip install -e .']
        _, filenames, _, issues, _, _, steps = pool.pip_commands(commands)
        self.assertEqual(issues, [])
        self.assertEqual(len(steps), 3)
        self.assertIn('requirements/all.txt', filenames)
        self.assertEqual(steps[0]['requirements'], {'pip'})

    def test_setup_cfg_install_requires(self):
        specs, issues = pool.setup_cfg_static('[options]\ninstall_requires =\n  numpy>=1\n  pytest\n')
        self.assertEqual(specs, {'numpy>=1', 'pytest'})
        self.assertEqual(issues, [])

    def test_conda_five_python_versions_and_contract_shape(self):
        contract = json.loads((ROOT / 'apps/runner/src/gpt_trace_runner/superbench/adapters/swe_gym/contract.json').read_bytes())
        self.assertEqual(len(contract['tasks']), 230)
        self.assertEqual(len(contract['environments']), 25)
        self.assertEqual(len({row['repo'] for row in contract['tasks'].values()}), 11)
        self.assertEqual(set(pool.PYTHONS), {'3.8','3.9','3.10','3.11','3.12'})

    def test_conda_recipe_fingerprint_changes_with_recipe_bytes(self):
        contract = json.loads((ROOT / 'apps/runner/src/gpt_trace_runner/superbench/adapters/swe_gym/contract.json').read_bytes())
        script = contract['environments']['0bb835c6e5fbdbe6998741']['original_script']
        original = pool.conda_recipe_fingerprint(script)
        changed = list(script);changed[-1] = changed[-1] + ' '
        self.assertRegex(original, r'^[0-9a-f]{64}$')
        self.assertNotEqual(original, pool.conda_recipe_fingerprint(changed))

    def test_failed_captured_command_logs_stdout(self):
        failure = subprocess.CalledProcessError(
            1,
            ['fixture-tool'],
            output='{"success":false,"problems":["unsupported request"]}\n',
        )
        captured = io.StringIO()
        with patch.object(pool.subprocess, 'run', side_effect=failure), \
             contextlib.redirect_stderr(captured), \
             self.assertRaises(subprocess.CalledProcessError):
            pool.invoke(['fixture-tool', '--json'], capture=True)
        self.assertIn('failed command captured stdout', captured.getvalue())
        self.assertIn('unsupported request', captured.getvalue())

    def test_dvc_file_backed_tests_extra_and_target_python_append_are_static(self):
        setup = """from pathlib import Path
import sys
from setuptools import setup
install_requires=["base>=1"]
if sys.version_info[0] == 2:
    install_requires.append("networkx>=2.1,<2.3")
else:
    install_requires.append("networkx>=2.1")
tests_requirements=(Path("test_requirements.txt").read_text().strip().splitlines())
if sys.version_info >= (3, 6):
    tests_requirements.append("black==19.3b0")
setup(install_requires=install_requires, extras_require={"tests": tests_requirements})
"""
        files={'test_requirements.txt':'pytest>=6\ncollective.checkdocs\n'}
        deps, remote, issues = pool.setup_requirements_from_sources(
            setup, lambda name, required=False: files.get(name),
            extras={'tests'}, python_version='3.8')
        self.assertEqual(remote, set())
        self.assertEqual(issues, [])
        self.assertTrue({'base>=1','networkx>=2.1','pytest>=6',
                         'collective.checkdocs','black==19.3b0'} <= deps)
        self.assertNotIn('networkx>=2.1,<2.3', deps)

    def test_pep621_self_extras_expand_locally_instead_of_fetching_dvc(self):
        pyproject = """[build-system]
requires=["setuptools>=61"]
[project]
name="dvc"
dependencies=["base>=1"]
[project.optional-dependencies]
azure=["dvc-azure==2.21.1"]
testing=["pytest-test-utils"]
tests=["dvc[testing]", "pytest>=7"]
dev=["dvc[azure,tests]"]
"""
        deps, vcs, issues = pool.static_project(pyproject, extra_groups={'dev'})
        self.assertEqual(vcs, set())
        self.assertEqual(issues, [])
        self.assertTrue({'dvc-azure==2.21.1','pytest-test-utils','pytest>=7','base>=1'} <= deps)
        self.assertFalse(any(item.startswith('dvc[') for item in deps))

    def test_conda_solution_python_records_base_interpreter_phase(self):
        solution=[{'name':'openssl','version':'3.0.0'},
                  {'name':'python','version':'3.11.9','url':'https://example/python','sha256':'a'*64}]
        self.assertEqual(pool.conda_solution_python(solution),'3.11')



class TestAcquisitionFallbacks(unittest.TestCase):
    def test_source_only_package_is_resolved_from_static_metadata_without_host_execution(self):
        target=fixture_target("3.10.14")
        sha=hashlib.sha256(b'source').hexdigest()
        source={"name":"collective.checkdocs","version":"0.2.1",
                "requested":"collective.checkdocs==0.2.1",
                "filename":"collective.checkdocs-0.2.1.tar.gz",
                "url":"https://files.pythonhosted.org/packages/collective.checkdocs-0.2.1.tar.gz",
                "sha256":sha,"requirements":[],"provides_extra":[]}
        project={"releases":{"0.2.1":[{"packagetype":"sdist",
            "filename":source["filename"],"url":source["url"],
            "digests":{"sha256":sha},"requires_python":">=3.8"}]}}
        with tempfile.TemporaryDirectory() as tmp:
            stage=Path(tmp);candidate=pool.Pool(stage);(stage/"metadata").mkdir()
            def api(url,**_kwargs):
                if url.endswith('/pypi/collective-checkdocs/json') or url.endswith('/pypi/collective.checkdocs/json'):return project
                if url.endswith('/pypi/collective-checkdocs/0.2.1/json') or url.endswith('/pypi/collective.checkdocs/0.2.1/json'):
                    return {'info':{'name':'collective.checkdocs','version':'0.2.1',
                                    'requires_dist':[],'provides_extra':[]},
                            'urls':project['releases']['0.2.1']}
                raise AssertionError('unexpected PyPI endpoint '+url)
            def acquire_source(*_args,**_kwargs):
                artifact=candidate.objects/sha[:2]/sha
                artifact.parent.mkdir(parents=True,exist_ok=True);artifact.write_bytes(b'source')
                return source
            with patch.object(pool,"_pypi_simple_project",return_value=('0.2.1',)), \
                 patch.object(pool,"_pypi_json",side_effect=api), \
                 patch.object(pool,"acquire_source_distribution",side_effect=acquire_source) as acquire, \
                 patch.object(pool.subprocess,"run",side_effect=AssertionError("host package execution is forbidden")):
                pool.pip_closure(candidate,target,{"collective.checkdocs==0.2.1"},"plan-key")
            plan=json.loads((stage/"metadata/pip-plan-plan-key.json").read_text())
        self.assertEqual(plan["plan_schema"],pool.PIP_PLAN_SCHEMA)
        self.assertEqual(plan["target"],target.as_dict())
        self.assertEqual(plan["source_archives"],[{k:source[k] for k in ("name","version","filename","url","sha256","requirements","provides_extra")}])
        acquire.assert_called_once()

    def test_invalid_legacy_metadata_is_normalized_without_synthetic_resolver_wheels(self):
        self.assertFalse(hasattr(pool,"_write_resolver_stub"))
        self.assertFalse(hasattr(pool,"_resolver_stub_constraint"))
        self.assertEqual(pool.normalize_legacy_source_requirement(
            "PyYAML (>=5.1.*)"),"PyYAML>=5.1.dev0")
        source=(ROOT/"scripts/superbench_pool.py").read_text()
        self.assertNotIn("metadata-only wheel",source)
        self.assertNotIn("swegym-static-source-resolver",source)

    def test_dynamic_source_metadata_fails_closed_in_host_fetcher(self):
        target=fixture_target("3.10.14")
        sha="2"*64
        requirement,_,_,_,_=pool._packaging_symbols()
        selected={"packagetype":"sdist","filename":"demo-1.0.tar.gz",
                  "url":"https://files.pythonhosted.org/packages/demo-1.0.tar.gz",
                  "digests":{"sha256":sha}}
        metadata={"urls":[selected],"info":{"name":"demo"}}
        with tempfile.TemporaryDirectory() as tmp:
            candidate=pool.Pool(Path(tmp));obj=candidate.objects/sha[:2]/sha
            obj.parent.mkdir(parents=True);obj.write_bytes(b"source")
            with patch.object(pool,"_select_source_release",return_value=(requirement("demo==1.0"),"1.0",selected)), \
                 patch.object(pool,"_pypi_json",return_value=metadata), \
                 patch.object(candidate,"download",return_value=sha), \
                 patch.object(pool,"_source_archive_files",return_value={"setup.py":b"setup(install_requires=dynamic())"}), \
                 patch.object(pool.subprocess,"run",side_effect=AssertionError("dynamic setup must not execute")):
                with self.assertRaisesRegex(RuntimeError,"requires isolated target evaluation"):
                    pool.acquire_source_distribution(candidate,"demo==1.0","plan",target)

    def test_historical_pypi_inclusive_wildcard_metadata_uses_exact_legacy_lower_bound(self):
        Requirement,_,_,_,_=pool._packaging_symbols()
        requirement=Requirement('omegaconf==2.0.6')
        sha='a'*64
        selected={'packagetype':'sdist','filename':'omegaconf-2.0.6.tar.gz',
                  'url':'https://files.pythonhosted.org/packages/omegaconf-2.0.6.tar.gz',
                  'digests':{'sha256':sha}}
        metadata={'urls':[selected],
                  'info':{'name':'omegaconf','requires_dist':['PyYAML (>=5.1.*)']}}
        with tempfile.TemporaryDirectory() as tmp:
            candidate=pool.Pool(Path(tmp))
            with patch.object(pool,'_select_source_release',return_value=(requirement,'2.0.6',selected)), \
                 patch.object(pool,'_pypi_json',return_value=metadata), \
                 patch.object(candidate,'download',return_value=sha), \
                 patch.object(pool,'_source_archive_files',return_value={'PKG-INFO':b'Metadata-Version: 2.2\nName: omegaconf\nVersion: 2.0.6\nRequires-Dist: PyYAML (>=5.1.*)\n\n'}):
                target=candidate.objects/sha[:2]/sha
                target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(b'source')
                result=pool.acquire_source_distribution(
                    candidate,'omegaconf==2.0.6','plan',fixture_target('3.8.20'))
        self.assertEqual(result['requirements'],['PyYAML>=5.1.dev0'])
        Requirement(result['requirements'][0])

    def test_legacy_metadata_compatibility_matches_packaging_21_3_candidate_set(self):
        Requirement,_,Version,_,_=pool._packaging_symbols()
        self.assertEqual(pool.normalize_legacy_source_requirement('PyYAML (>=5.1)'),
                         'PyYAML>=5.1')
        normalized=pool.normalize_legacy_source_requirement(
            'demo (>=1.2.*); python_version < "4"')
        requirement=Requirement(normalized)
        self.assertEqual(str(requirement.specifier),'>=1.2.dev0')
        expected={
            '1.1':False,'1.2.dev0':True,'1.2a1':True,'1.2rc1':True,
            '1.2':True,'1.2.0':True,'1.2.post1':True,'1.2.1.dev0':True,
            '1.3':True,'2.0':True,'1.2+abc':True,
        }
        for version,accepted in expected.items():
            with self.subTest(version=version):
                self.assertEqual(
                    requirement.specifier.contains(Version(version),prereleases=True),
                    accepted)
        for value in ('PyYAML (>5.1.*)','PyYAML (<=5.1.*)',
                      'PyYAML (~=5.1.*)','PyYAML (>=banana.*)'):
            with self.subTest(value=value),self.assertRaisesRegex(
                    RuntimeError,'invalid source dependency metadata'):
                pool.normalize_legacy_source_requirement(value)


    def test_source_range_prefers_cached_compatible_version(self):
        def release(version):
            return [{'packagetype':'sdist','filename':f'demo-{version}.tar.gz',
                     'url':f'https://files.pythonhosted.org/packages/demo-{version}.tar.gz',
                     'digests':{'sha256':hashlib.sha256(version.encode()).hexdigest()},
                     'requires_python':'>=3.8'}]
        project={'releases':{'1.4':release('1.4'),'1.5':release('1.5'),'1.9':release('1.9'),'2.0':release('2.0')}}
        with tempfile.TemporaryDirectory() as tmp:
            stage=Path(tmp);candidate=pool.Pool(stage)
            shared=stage/'wheels/shared';shared.mkdir(parents=True)
            (shared/'demo-1.9-py3-none-any.whl').write_bytes(b'cached')
            with patch.object(pool,'_pypi_json',return_value=project):
                _,selected,_=pool._select_source_release(candidate,'demo>1,<2',fixture_target('3.10.14'))
        self.assertEqual(selected,'1.9')

    def test_source_range_without_cache_selects_latest_compatible(self):
        def release(version):
            return [{'packagetype':'sdist','filename':f'demo-{version}.tar.gz',
                     'url':f'https://files.pythonhosted.org/packages/demo-{version}.tar.gz',
                     'digests':{'sha256':hashlib.sha256(version.encode()).hexdigest()},
                     'requires_python':'>=3.8'}]
        project={'releases':{'1.4':release('1.4'),'1.5':release('1.5'),'1.9':release('1.9'),'2.0':release('2.0')}}
        with tempfile.TemporaryDirectory() as tmp:
            candidate=pool.Pool(Path(tmp))
            with patch.object(pool,'_pypi_json',return_value=project):
                _,selected,_=pool._select_source_release(candidate,'demo>1.4,<2',fixture_target('3.10.14'))
        self.assertEqual(selected,'1.9')

    def test_source_greater_equal_prefers_latest_compatible_release(self):
        def release(version):
            return [{'packagetype':'sdist','filename':f'demo-{version}.tar.gz',
                     'url':f'https://files.pythonhosted.org/packages/demo-{version}.tar.gz',
                     'digests':{'sha256':hashlib.sha256(version.encode()).hexdigest()},
                     'requires_python':'>=3.8'}]
        project={'releases':{'5.1':release('5.1'),'5.2':release('5.2'),'6.0':release('6.0')}}
        with tempfile.TemporaryDirectory() as tmp:
            candidate=pool.Pool(Path(tmp))
            with patch.object(pool,'_pypi_json',return_value=project):
                _,selected,_=pool._select_source_release(candidate,'demo>=5.1',fixture_target('3.10.14'))
        self.assertEqual(selected,'6.0')

    def test_source_greater_equal_skips_yanked_and_prefers_latest_release(self):
        def release(version, *, yanked=False):
            return [{'packagetype':'sdist','filename':f'demo-{version}.tar.gz',
                     'url':f'https://files.pythonhosted.org/packages/demo-{version}.tar.gz',
                     'digests':{'sha256':hashlib.sha256(version.encode()).hexdigest()},
                     'requires_python':'>=3.8','yanked':yanked}]
        project={'releases':{'5.1':release('5.1',yanked=True),
                             '5.2':release('5.2'),'6.0':release('6.0')}}
        with tempfile.TemporaryDirectory() as tmp:
            candidate=pool.Pool(Path(tmp))
            with patch.object(pool,'_pypi_json',return_value=project):
                _,selected,_=pool._select_source_release(
                    candidate,'demo>=5.1',fixture_target('3.10.14'))
        self.assertEqual(selected,'6.0')

    def test_source_greater_equal_prefers_compatible_cached_version_over_lower_pin(self):
        def release(version):
            return [{'packagetype':'sdist','filename':f'demo-{version}.tar.gz',
                     'url':f'https://files.pythonhosted.org/packages/demo-{version}.tar.gz',
                     'digests':{'sha256':hashlib.sha256(version.encode()).hexdigest()},
                     'requires_python':'>=3.8'}]
        project={'releases':{'5.1':release('5.1'),'5.2':release('5.2'),'6.0':release('6.0')}}
        with tempfile.TemporaryDirectory() as tmp:
            stage=Path(tmp);candidate=pool.Pool(stage)
            shared=stage/'wheels/shared';shared.mkdir(parents=True)
            (shared/'demo-6.0-py3-none-any.whl').write_bytes(b'cached')
            with patch.object(pool,'_pypi_json',return_value=project):
                _,selected,_=pool._select_source_release(candidate,'demo>=5.1',fixture_target('3.10.14'))
        self.assertEqual(selected,'6.0')

    def test_source_bounded_greater_equal_is_range_and_uses_latest_without_cache(self):
        def release(version):
            return [{'packagetype':'sdist','filename':f'demo-{version}.tar.gz',
                     'url':f'https://files.pythonhosted.org/packages/demo-{version}.tar.gz',
                     'digests':{'sha256':hashlib.sha256(version.encode()).hexdigest()},
                     'requires_python':'>=3.8'}]
        project={'releases':{'5.1':release('5.1'),'5.2':release('5.2'),
                             '6.0':release('6.0'),'6.1':release('6.1')}}
        with tempfile.TemporaryDirectory() as tmp:
            candidate=pool.Pool(Path(tmp))
            with patch.object(pool,'_pypi_json',return_value=project):
                _,selected,_=pool._select_source_release(candidate,'demo>=5.1,<6.1',fixture_target('3.10.14'))
        self.assertEqual(selected,'6.0')

    def test_constraint_only_greater_equal_without_cache_prefers_latest(self):
        def release(version):
            return [{'packagetype':'sdist','filename':f'demo-{version}.tar.gz',
                     'url':f'https://files.pythonhosted.org/packages/demo-{version}.tar.gz',
                     'digests':{'sha256':hashlib.sha256(version.encode()).hexdigest()},
                     'requires_python':'>=3.8'}]
        project={'releases':{'5.1':release('5.1'),'5.2':release('5.2'),'6.0':release('6.0')}}
        with tempfile.TemporaryDirectory() as tmp:
            candidate=pool.Pool(Path(tmp))
            with patch.object(pool,'_pypi_json',return_value=project):
                _,selected,_=pool._select_source_release(
                    candidate,'demo',fixture_target('3.10.14'),constraints={'demo>=5.1'})
        self.assertEqual(selected,'6.0')

    def test_exact_source_pin_accepts_explicit_yanked_release(self):
        sha=hashlib.sha256(b'source').hexdigest()
        item={'packagetype':'sdist','filename':'demo-1.0.tar.gz',
              'url':'https://files.pythonhosted.org/packages/demo-1.0.tar.gz',
              'digests':{'sha256':sha},'requires_python':'>=3.8','yanked':True}
        release={'info':{'name':'demo','version':'1.0'},'urls':[item]}
        with tempfile.TemporaryDirectory() as tmp:
            candidate=pool.Pool(Path(tmp))
            with patch.object(pool,'_pypi_exact_release',return_value=('1.0',release)):
                _req,selected,artifact=pool._select_source_release(
                    candidate,'demo==1.0',fixture_target('3.10.14'))
        self.assertEqual(selected,'1.0');self.assertEqual(artifact,item)

    def test_exact_source_pin_uses_release_endpoint_without_project_index(self):
        sha=hashlib.sha256(b'source').hexdigest()
        item={'packagetype':'sdist','filename':'demo-1.0.tar.gz',
              'url':'https://files.pythonhosted.org/packages/demo-1.0.tar.gz',
              'digests':{'sha256':sha},'requires_python':'>=3.8'}
        calls=[]
        def api(url,**_kwargs):
            calls.append(url)
            if url.endswith('/pypi/demo/1.0/json'):
                return {'info':{'name':'demo','version':'1.0'},'urls':[item]}
            raise AssertionError('full project index must not be fetched for exact source pin: '+url)
        with tempfile.TemporaryDirectory() as tmp:
            candidate=pool.Pool(Path(tmp))
            with patch.object(pool,'_pypi_simple_project',return_value=('1.0',)), \
                 patch.object(pool,'_pypi_json',side_effect=api):
                _req,version,selected=pool._select_source_release(
                    candidate,'demo==1.0',fixture_target('3.10.14'))
        self.assertEqual(version,'1.0')
        self.assertEqual(selected,item)
        self.assertEqual(calls,['https://pypi.org/pypi/demo/1.0/json'])


    def test_golden_acquisition_identity_accepts_verified_apt_manifest(self):
        target = fixture_target().as_dict()
        expected = {"schema": 1, "target_environment": target,
                    "npm_version": "10.9.9",
                    "apt_package_manifest_sha256": hashlib.sha256(b"fixture apt").hexdigest()}
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "golden-dependency.json").write_text(json.dumps(expected))
            with patch.object(pool, "__file__", str(root / "scripts" / "superbench_pool.py")):
                self.assertEqual(pool._golden_dependency(), expected)
                damaged = {**expected, "apt_package_manifest_sha256": "invalid"}
                (root / "golden-dependency.json").write_text(json.dumps(damaged))
                with self.assertRaisesRegex(RuntimeError, "invalid"):
                    pool._golden_dependency()

    def test_apt_key_uses_downloaded_content_address(self):
        pool._native_requirements_module()
        import subprocess
        with tempfile.TemporaryDirectory() as tmp:
            stage = Path(tmp)
            candidate = pool.Pool(stage)
            golden_package_list = b'testpkg 1\n'
            (stage / 'golden-packages.txt').write_bytes(golden_package_list)
            (stage / 'golden-dpkg-status').write_bytes(b'Package: testpkg\nVersion: 1\nArchitecture: all\nStatus: install ok installed\n\n')
            (stage / 'config').mkdir()
            (stage / 'config/preparation.toml').write_bytes((ROOT / 'config/preparation.toml').read_bytes())
            golden_identity = {'apt_package_manifest_sha256': hashlib.sha256(golden_package_list).hexdigest()}
            sha = hashlib.sha256(b'key-bytes').hexdigest()
            target = candidate.objects / sha[:2] / sha
            target.parent.mkdir(parents=True)
            target.write_bytes(b'key-bytes')
            def network(url, category, identity, **kwargs):
                self.assertEqual(category, 'apt')
                self.assertEqual(identity, 'signing-key')
                return sha
            def commands(args, *, cwd=None, capture=False, env=None):
                self.assertEqual(args, ['gpg', '--show-keys', '--with-colons', target])
                return 'fpr:::::::::' + pool.KALI_SIGNING_FPR + ':\n'
            def apt_commands(args):
                self.assertEqual(args[0], 'apt-get')
                if 'install' in args:
                    self.assertIn('--download-only', args)
                    archives = stage / 'apt/archives'
                    (archives/'testpkg_1_all.deb').write_bytes(b'fixture .deb')
                else:
                    self.assertEqual(args[-1], 'update')
                    self.assertIn('APT::Update::Error-Mode=any', args)
            def dpkg(args, **kwargs):
                if args[0]=='dpkg-query':return golden_package_list
                if args[0]=='apt-cache':return 'testpkg:\n  Installed: 1\n  Candidate: 1\n'
                if '--print-uris' in args:
                    raw=b'fixture .deb'
                    return f"'https://example.invalid/testpkg.deb' testpkg_1_all.deb {len(raw)} SHA256:{hashlib.sha256(raw).hexdigest()}\n"
                return 'Package: testpkg\nVersion: 1\nArchitecture: all\n'
            with patch.object(candidate, 'download', side_effect=network), \
                 patch.object(pool, 'invoke', side_effect=commands), \
                 patch.object(pool, '_apt_metadata_cache', return_value=FixtureAptMetadata()), \
                 patch.object(pool, '_prepare_signed_apt_indexes'), \
                 patch.object(pool, '_run_apt_downloads', side_effect=apt_commands), \
                 patch.object(pool, '_apt_simulate', return_value={'testpkg': '1'}), \
                 patch.object(pool, '_apt_historical_sources') as historical, \
                 patch.object(pool.subprocess, 'run', return_value=subprocess.CompletedProcess(['gpg'], 0)), \
                 patch.object(pool.subprocess, 'check_output', side_effect=dpkg), \
                 patch.object(pool, '_target_debian_architecture', return_value='amd64'), \
                 patch.object(pool, '_golden_dependency', return_value=golden_identity), \
                 patch.object(pool, '__file__', str(stage / 'scripts' / 'superbench_pool.py')):
                pool.apt_closure(candidate, {'testpkg'})
                historical.assert_not_called()
            self.assertEqual(json.loads((stage / 'metadata/apt-closure.json').read_text())['requested'], ['testpkg'])


    def test_apt_root_availability_from_candidate_policy(self):
        output = ('native:\n  Installed: 2\n  Candidate: 2\n  Version table:\n'
                  'unavailable:\n  Installed: (none)\n  Candidate: (none)\n')
        with patch.object(pool.subprocess, 'check_output', return_value=output):
            self.assertEqual(pool._apt_missing_roots([], {'native','unavailable','unknown'}),
                             {'unavailable','unknown'})
        with patch.object(pool.subprocess, 'check_output', return_value='native:\n  Candidate: \n'):
            with self.assertRaisesRegex(RuntimeError, 'empty APT candidate'):
                pool._apt_missing_roots([], {'native'})

    def test_apt_simulation_rejects_downgrades_and_removals(self):
        for output in ('The following packages will be DOWNGRADED:', 'Remv native [2]', 'Purg native [2]'):
            with self.subTest(output=output), patch.object(pool.subprocess, 'run', return_value=
                    subprocess.CompletedProcess([], 0, stdout=output, stderr='')):
                with self.assertRaisesRegex(RuntimeError, 'downgrade or remove'):
                    pool._apt_simulate([], {'native'})
        with patch.object(pool.subprocess, 'run', side_effect=[
                subprocess.CompletedProcess([], 0, stdout='Inst native [2] (1 archive [amd64])', stderr=''),
                subprocess.CompletedProcess([], 0)]):
            with self.assertRaisesRegex(RuntimeError, 'downgrade native'):
                pool._apt_simulate([], {'native'})
        with patch.object(pool.subprocess, 'run', return_value=subprocess.CompletedProcess(
                [], 0, stdout='Inst old-dev (1:2-3 archive [amd64])\nInst native [2] (2 archive [amd64])', stderr='')):
            self.assertEqual(pool._apt_simulate([], {'native', 'old-dev'}), {'native': '2', 'old-dev': '1:2-3'})

    def test_apt_historical_sources_are_planned_before_the_first_solve(self):
        pool._native_requirements_module()
        for mode in ('success', 'other-error', 'changed-native', 'still-missing', 'update-error', 'wrong-key', 'provider-only'):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as tmp:
                stage = Path(tmp)
                candidate = pool.Pool(stage)
                golden = b'native 2\n'
                (stage / 'golden-packages.txt').write_bytes(golden)
                (stage / 'golden-dpkg-status').write_bytes(b'Package: native\nVersion: 2\nArchitecture: all\nStatus: install ok installed\n\n')
                (stage / 'config').mkdir()
                policy = ROOT / 'config/preparation.toml'
                (stage / 'config/preparation.toml').write_bytes(policy.read_bytes())
                historical = tomllib.loads(policy.read_text())['apt_historical']['sources']
                keys = {row['key_url']: row['fingerprint'] for row in historical}
                keys['https://archive.kali.org/archive-key.asc'] = pool.KALI_SIGNING_FPR
                by_path = {}
                calls = []
                def download(url, category, identity, **kwargs):
                    self.assertEqual(category, 'apt')
                    raw = url.encode()
                    sha = hashlib.sha256(raw).hexdigest()
                    path = candidate.objects / sha[:2] / sha
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_bytes(raw)
                    by_path[path] = keys[url]
                    calls.append(('key', url))
                    return sha
                def gpg(args, **kwargs):
                    fingerprint = by_path[args[-1]]
                    if mode == 'wrong-key' and fingerprint != pool.KALI_SIGNING_FPR:
                        fingerprint = '0' * 40
                    return 'pub:::::::::\nfpr:::::::::' + fingerprint + ':\n'
                requested = {'native', 'old-dev', 'old-runtime'}
                native = {'native': '2'}
                combined = {**native, 'old-dev': '1', 'old-runtime': '1', 'old-transitive': '1'}
                if mode == 'changed-native':
                    combined['native'] = '3'
                if mode == 'provider-only':
                    del combined['old-runtime']
                    combined['substitute-runtime'] = '1'
                def simulate(opts, packages):
                    if any('offline-lists' in arg for arg in opts):
                        return combined
                    extra = any('sources-historical.list' in arg for arg in opts)
                    calls.append(('simulate', extra, set(packages)))
                    self.assertTrue(extra)
                    if mode == 'other-error':
                        raise subprocess.CalledProcessError(100, ['apt-get'], output='E: Unmet dependencies')
                    return combined
                def transfer(args):
                    extra = any('sources-historical.list' in arg for arg in args)
                    calls.append(('transfer', extra, 'update' if 'update' in args else 'install'))
                    if mode == 'update-error' and not extra:
                        raise subprocess.CalledProcessError(100, args, output='E: Failed to fetch archive')
                    if 'install' in args:
                        self.assertTrue(extra)
                        self.assertIn('--no-remove', args)
                        for name, version in combined.items():
                            (stage / 'apt/archives' / (name + '.deb')).write_bytes((name+'='+version).encode())
                def prepare_indexes(_pool, _apt, uri, suite, *args):
                    extra = suite in {row['suite'] for row in historical}
                    calls.append(('indexes', suite))
                    if mode == 'update-error' and not extra:
                        raise subprocess.CalledProcessError(100, ['signed-index'], output='E: Failed to fetch index')
                def dpkg(args, **kwargs):
                    if args[0]=='dpkg-query':return golden
                    if args[0]=='apt-cache':
                        extra = any('sources-historical.list' in arg for arg in args)
                        available = {'native'} | ({'old-dev','old-runtime'} if extra and mode!='still-missing' else set())
                        return ''.join(f'{name}:\n  Candidate: {combined.get(name,"1")}\n' for name in sorted(available))
                    if '--print-uris' in args:
                        return ''.join(f"'https://example.invalid/{name}.deb' {name}.deb {len((name+'='+version).encode())} SHA256:{hashlib.sha256((name+'='+version).encode()).hexdigest()}\n" for name,version in combined.items())
                    name = Path(args[-1]).stem
                    return 'Package: '+name+'\nVersion: '+combined[name]+'\nArchitecture: all\n'
                with patch.object(candidate, 'download', side_effect=download), \
                     patch.object(pool, 'invoke', side_effect=gpg), \
                     patch.object(pool, '_apt_metadata_cache', return_value=FixtureAptMetadata()), \
                     patch.object(pool, '_prepare_signed_apt_indexes', side_effect=prepare_indexes), \
                     patch.object(pool, '_run_apt_downloads', side_effect=transfer), \
                     patch.object(pool, '_apt_simulate', side_effect=simulate), \
                     patch.object(pool.subprocess, 'run', return_value=subprocess.CompletedProcess([], 0)), \
                     patch.object(pool.subprocess, 'check_output', side_effect=dpkg), \
                     patch.object(pool, '_target_debian_architecture', return_value='amd64'), \
                     patch.object(pool, '_golden_dependency', return_value={
                         'apt_package_manifest_sha256': hashlib.sha256(golden).hexdigest()}), \
                     patch.object(pool, '__file__', str(stage / 'scripts' / 'superbench_pool.py')):
                    if mode in ('success','changed-native'):
                        pool.apt_closure(candidate, requested)
                    else:
                        with self.assertRaises((RuntimeError, subprocess.CalledProcessError)):
                            pool.apt_closure(candidate, requested)
                if mode == 'update-error':
                    self.assertFalse(any(call[0] == 'key' and call[1] in {row['key_url'] for row in historical}
                                         for call in calls))
                if mode not in ('success','changed-native'):
                    self.assertFalse(any(call[0] == 'transfer' and call[2] == 'install' for call in calls))
                    self.assertFalse((stage / 'metadata/apt-closure.json').exists())
                    continue
                self.assertEqual([call for call in calls if call[0] == 'simulate'],
                                 [('simulate', True, requested)])
                self.assertEqual([call for call in calls if call[0] == 'transfer'],
                                 [('transfer', True, 'install')])
                self.assertEqual([call[1] for call in calls if call[0] == 'indexes'],
                                 ['kali-last-snapshot', *[row['suite'] for row in historical]])
                preferences = (stage / 'apt/preferences-historical').read_text()
                for row in historical:
                    self.assertIn('Pin: release n='+row['suite']+'\nPin-Priority: 1', preferences)
                    self.assertIn(row['fingerprint'], (stage / 'apt/sources-historical.list').read_text())
                manifest = json.loads((stage / 'metadata/apt-closure.json').read_text())
                self.assertEqual(manifest['missing_in_kali'], ['old-dev', 'old-runtime'])
                self.assertEqual(manifest['historical_suites'], [row['suite'] for row in historical])
                self.assertEqual({row['package']: row['version'] for row in manifest['resolved']}, combined)


class TestNativeHistoricalProviders(unittest.TestCase):
    def test_native_precedence_and_historical_unique_selection(self):
        native = {'header:demo.h': {('native-dev', 'usr/include/demo.h')}, 'soname:libexample.so.2': set()}
        historical = {'header:demo.h': {('other-dev', 'usr/include/demo.h')},
                      'soname:libexample.so.2': {('legacy-runtime', 'usr/lib/libexample.so.2')}}
        selected = pool._select_signed_native_providers(native, historical, set())
        self.assertEqual(selected['header:demo.h']['package'], 'native-dev')
        self.assertEqual(selected['soname:libexample.so.2']['package'], 'legacy-runtime')
        with self.assertRaisesRegex(RuntimeError, 'no unique'):
            pool._select_signed_native_providers(native, {}, set())
        historical['soname:libexample.so.2'].add(('ambiguous-runtime', 'usr/lib/libexample.so.2'))
        with self.assertRaisesRegex(RuntimeError, 'no unique'):
            pool._select_signed_native_providers(native, historical, set())

    def test_only_exploratory_missing_provider_can_be_negative(self):
        key = 'header:fixture.h'
        native = {key: set()}
        with self.assertRaisesRegex(RuntimeError, 'no unique'):
            pool._partition_native_providers(native, {}, set(), set())
        self.assertEqual(pool._partition_native_providers(native, {}, set(), {key}), ({}, {key}))
        historical = {key: {('fixture-dev', 'usr/include/fixture.h')}}
        providers, unavailable = pool._partition_native_providers(native, historical, set(), {key})
        self.assertEqual(providers[key]['package'], 'fixture-dev')
        self.assertEqual(unavailable, set())
        historical[key].add(('other-dev', 'usr/include/fixture.h'))
        with self.assertRaisesRegex(RuntimeError, 'no unique'):
            pool._partition_native_providers(native, historical, set(), {key})

    def test_target_native_observation_enables_historical_indexes_before_transaction(self):
        module = pool._native_requirements_module()
        policy = ROOT / 'config/preparation.toml'
        historical = tomllib.loads(policy.read_text())['apt_historical']['sources']
        paths = ['usr/lib/libexample.so.2']
        identity = 'soname:libexample.so.2@' + hashlib.sha256(json.dumps(paths, separators=(',', ':')).encode()).hexdigest()
        with tempfile.TemporaryDirectory() as tmp:
            stage = Path(tmp)
            candidate = pool.Pool(stage)
            golden = b'native 2\n'
            (stage/'golden-packages.txt').write_bytes(golden)
            (stage/'golden-dpkg-status').write_bytes(b'Package: native\nVersion: 2\nArchitecture: all\nStatus: install ok installed\n\n')
            (stage/'config').mkdir()
            (stage/'config/preparation.toml').write_bytes(policy.read_bytes())
            keys = {row['key_url']: row['fingerprint'] for row in historical}
            keys['https://archive.kali.org/archive-key.asc'] = pool.KALI_SIGNING_FPR
            key_paths = {}
            calls = []
            def download(url, *args, **kwargs):
                sha = hashlib.sha256(url.encode()).hexdigest()
                path = candidate.objects/sha[:2]/sha
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(url.encode())
                key_paths[path] = keys[url]
                return sha
            def scan(_pool, _apt, _ring, uri, suite, components, arch, wanted, fingerprint):
                self.assertEqual(wanted, {identity: set(paths)})
                calls.append(('scan', suite))
                match = {('legacy-runtime', paths[0])} if suite == historical[-1]['suite'] else set()
                return {identity: match}, {uri+'/dists/'+suite+'/Contents.gz': {'sha256': 'a'*64, 'size': 1}}
            def transaction(_pool, _apt, opts, packages, deb_arch, providers, *, private_packages):
                calls.append(('transaction', None))
                self.assertNotIn('legacy-runtime', packages)
                self.assertEqual(private_packages, {'legacy-runtime'})
                self.assertTrue(any('sources-historical.list' in value for value in opts))
                self.assertNotIn(identity, providers)
                return []
            def acquire_private(_pool, _apt, opts, providers, deb_arch):
                calls.append(('private', None))
                self.assertTrue(any('sources-historical.list' in value for value in opts))
                self.assertEqual(providers[identity]['observed_paths'], paths)
                self.assertEqual(providers[identity]['package'], 'legacy-runtime')
                providers[identity].update(placement='isolated', archive_sha256='b'*64)
                return [{'package': 'legacy-runtime', 'version': '1', 'architecture': deb_arch, 'sha256': 'b'*64,
                         'private_libraries': {identity: {'member': paths[0], 'soname': 'libexample.so.2', 'sha256': 'c'*64}}}]
            with patch.object(candidate, 'download', side_effect=download), \
                 patch.object(pool, 'invoke', side_effect=lambda args, **kw: 'pub:::::::::\nfpr:::::::::' + key_paths[args[-1]] + ':\n'), \
                 patch.object(pool, '_native_requirements_module', return_value=module), \
                 patch.object(pool, '_native_request_batch', return_value={'requirements': {identity: paths}, 'optional': []}), \
                 patch.object(pool, '_apt_metadata_cache', return_value=FixtureAptMetadata()), \
                 patch.object(pool, '_prepare_signed_apt_indexes', side_effect=lambda _pool, _apt, uri, suite, *args: calls.append(('indexes', suite))), \
                 patch.object(pool, '_verify_golden_dpkg_inventory'), \
                 patch.object(pool, '_signed_contents_matches', side_effect=scan), \
                 patch.object(pool, '_apt_missing_roots', return_value=set()), \
                 patch.object(pool, '_download_apt_transaction', side_effect=transaction), \
                 patch.object(pool, '_acquire_private_native', side_effect=acquire_private), \
                 patch.object(pool.subprocess, 'run', return_value=subprocess.CompletedProcess([], 0)), \
                 patch.object(pool, '_target_debian_architecture', return_value='amd64'), \
                 patch.object(pool, '_golden_dependency', return_value={'apt_package_manifest_sha256': hashlib.sha256(golden).hexdigest()}), \
                 patch.object(pool, '__file__', str(stage/'scripts/superbench_pool.py')):
                (stage/'metadata').mkdir()
                pool.apt_closure(candidate, {'native'}, native_requests={identity: paths})
            self.assertEqual(calls, [('indexes', 'kali-last-snapshot'), ('scan', 'kali-last-snapshot')]
                             + [('indexes', row['suite']) for row in historical]
                             + [('scan', row['suite']) for row in historical] + [('transaction', None), ('private', None)])
            result = json.loads((stage/'metadata/apt-closure.json').read_text())
            self.assertEqual(result['native_discovery']['providers'][identity]['package'], 'legacy-runtime')
            self.assertEqual(result['native_discovery']['providers'][identity]['placement'], 'isolated')
            self.assertIn(identity, result['resolved'][0]['private_libraries'])
            self.assertEqual(len(result['native_discovery']['contents_indexes']), 1+len(historical))
            candidate._pip_cache_context.cleanup()

    def test_recovery_hashes_same_inode_only_once(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            old, new = root/'old', root/'new'
            old.mkdir(); new.mkdir()
            (old/'STAGING').touch()
            raw = b'verified archive bytes'
            sha = hashlib.sha256(raw).hexdigest()
            original = old/'objects/sha256'/sha[:2]/sha
            original.parent.mkdir(parents=True)
            original.write_bytes(raw)
            dest = new/'objects/sha256'/sha[:2]/sha
            dest.parent.mkdir(parents=True)
            os.link(original, dest)
            (old/'downloads').mkdir()
            os.link(original, old/'downloads'/('conda-'+sha))
            (old/'pip-http-cache').mkdir()
            (old/'pip-http-cache'/'body').write_bytes(b'untrusted hint')
            with patch.object(pool, 'digest', wraps=pool.digest) as digest:
                self.assertEqual(pool.salvage_verified_stage(old, new, conda_artifacts={sha: {}}, reuse_plans=False), {sha})
                self.assertEqual([call.args[0] for call in digest.call_args_list], [original])
            self.assertEqual((new/'pip-http-cache'/'body').read_bytes(), b'untrusted hint')
            self.assertTrue(dest.samefile(original))


# GPT_TRACE_SWEGYM_GLOBAL_ARTIFACT_POOL_V1
def verified_registry_fixture(name, version):
    """Deterministic immutable registry evidence for offline resolver fixtures."""
    version = str(version)
    filename = f'{name}-{version}-py3-none-any.whl'
    return {'kind':'wheel','name':name,'version':version,'filename':filename,
            'item':{'url':'https://files.pythonhosted.org/'+filename,
                    'digests':{'sha256':hashlib.sha256(f'{name}/{version}'.encode()).hexdigest()}}}


class TestLockedSetupSyntaxProbe(unittest.TestCase):
    @staticmethod
    def source_archive(root, source, *, zipped, pyproject=None):
        import tarfile
        import zipfile
        buffer = io.BytesIO()
        entries = {'fixture/setup.py': source}
        if pyproject is not None:
            entries['fixture/pyproject.toml'] = pyproject
        if zipped:
            with zipfile.ZipFile(buffer, 'w') as archive:
                for name, data in entries.items():
                    archive.writestr(name, data)
        else:
            with tarfile.open(fileobj=buffer, mode='w:gz') as archive:
                for name, data in entries.items():
                    member = tarfile.TarInfo(name)
                    member.size = len(data)
                    archive.addfile(member, io.BytesIO(data))
        payload = buffer.getvalue()
        path = root / hashlib.sha256(payload).hexdigest()
        path.write_bytes(payload)
        return path

    def test_setup_syntax_accepts_warnings_and_never_executes_source(self):
        source = b'# coding: latin-1\npattern = "\\d"\nlabel = "\xe9"\nraise AssertionError("executed setup.py")\n'
        for zipped in (False, True):
            with self.subTest(zipped=zipped), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                archive = self.source_archive(root, source, zipped=zipped)
                pool._check_legacy_setup_syntax(archive, Path(sys.executable),
                                                {'root': root, 'env': dict(os.environ)})

    def test_setup_syntax_rejects_real_errors_even_without_line_number(self):
        for source, location in ((b'pattern = "\\d"\nif :\n    pass\n', ' at line 2'),
                                 (b'\x00', ''),
                                 (b'# coding: nonexistent_fixture_encoding\npass\n', '')):
            with self.subTest(source=source), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                archive = self.source_archive(root, source, zipped=False)
                interpreter = Path(sys.executable)
                with self.assertRaises(pool._IncompatibleSourceSyntax) as caught:
                    pool._check_legacy_setup_syntax(archive, interpreter,
                                                    {'root': root, 'env': dict(os.environ)})
                self.assertEqual(str(caught.exception),
                                 'verified source setup.py cannot compile on ' + str(interpreter) + location)

    def test_setup_syntax_rejects_corrupt_protocol_without_reinterpreting_it(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive = self.source_archive(root, b'pass\n', zipped=False)
            for response in (b'diagnostic\nvalid\n', b'invalid:None', b'invalid:0', b'\xff', b''):
                with self.subTest(response=response), patch.object(pool, '_native_run', return_value=response):
                    with self.assertRaisesRegex(RuntimeError, 'invalid locked Python setup.py syntax-probe response') as caught:
                        pool._check_legacy_setup_syntax(archive, Path(sys.executable),
                                                        {'root': root, 'env': dict(os.environ)})
                    self.assertNotIsInstance(caught.exception, pool._IncompatibleSourceCandidate)
                    self.assertIn(repr(response), str(caught.exception))

    def test_setup_syntax_does_not_preflight_other_backends(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive = self.source_archive(root, b'if :\n', zipped=True,
                pyproject=b'[build-system]\nrequires = ["hatchling"]\nbuild-backend = "hatchling.build"\n')
            with patch.object(pool, '_native_run', side_effect=AssertionError('unexpected syntax probe')):
                pool._check_legacy_setup_syntax(archive, Path(sys.executable),
                                                {'root': root, 'env': dict(os.environ)})


class TestGlobalPipArtifactPool(unittest.TestCase):
    def make_pool(self, root):
        root=Path(root)
        for name in ('metadata','wheels','downloads'):(root/name).mkdir(parents=True,exist_ok=True)
        return pool.Pool(root)

    @staticmethod
    def wheel_bytes(name='demo',version='1.0',requires=()):
        import zipfile
        buffer=io.BytesIO();dist=name.replace('-','_')+'-'+version+'.dist-info'
        metadata=['Metadata-Version: 2.1','Name: '+name,'Version: '+version]
        metadata.extend('Requires-Dist: '+row for row in requires);metadata.extend(['',''])
        with zipfile.ZipFile(buffer,'w') as archive:
            archive.writestr(dist+'/METADATA','\n'.join(metadata))
            archive.writestr(dist+'/WHEEL','Wheel-Version: 1.0\nTag: py3-none-any\n')
            archive.writestr(dist+'/RECORD','')
        return buffer.getvalue()

    def test_wheel_root_metadata_ignores_nested_vendor_metadata(self):
        import zipfile
        for nested in (
            'package/_vendor/dependency-2.0.dist-info/METADATA',
            'package/_vendored_packages/dependency-2.0.dist-info/METADATA',
        ):
            with self.subTest(nested=nested), tempfile.TemporaryDirectory() as tmp:
                wheel=Path(tmp)/'primary.whl'
                with zipfile.ZipFile(io.BytesIO(self.wheel_bytes('primary','1.0',
                                      requires=('actual-dependency>=2',)))) as original:
                    with zipfile.ZipFile(wheel,'w') as archive:
                        for entry in original.infolist():
                            archive.writestr(entry,original.read(entry))
                        archive.writestr(nested,
                            'Metadata-Version: 2.1\nName: dependency\nVersion: 2.0\n'
                            'Requires-Dist: unrelated-package\n\n')
                        archive.writestr(nested.removesuffix('METADATA')+'WHEEL',
                                         'Wheel-Version: 1.0\n')
                dependencies,extras=pool._wheel_core_metadata(wheel)
                self.assertEqual(dependencies,['actual-dependency>=2'])
                self.assertEqual(extras,[])

    def test_wheel_root_metadata_rejects_nested_metadata_without_root(self):
        import zipfile
        with tempfile.TemporaryDirectory() as tmp:
            wheel=Path(tmp)/'missing-root.whl'
            with zipfile.ZipFile(wheel,'w') as archive:
                archive.writestr('pkg/_vendor/dependency-1.0.dist-info/METADATA',
                    'Metadata-Version: 2.1\nName: dependency\nVersion: 1.0\n')
            with self.assertRaisesRegex(RuntimeError,'no unique root dist-info/METADATA'):
                pool._wheel_core_metadata(wheel)

    def test_wheel_root_metadata_rejects_two_root_directories(self):
        import zipfile
        with tempfile.TemporaryDirectory() as tmp:
            wheel=Path(tmp)/'ambiguous.whl'
            with zipfile.ZipFile(wheel,'w') as archive:
                for name in ('first','second'):
                    archive.writestr(name+'-1.0.dist-info/METADATA',
                        'Metadata-Version: 2.1\nName: '+name+'\nVersion: 1.0\n')
            with self.assertRaisesRegex(RuntimeError,'2 root entries'):
                pool._wheel_core_metadata(wheel)

    def test_wheel_root_metadata_rejects_missing_metadata(self):
        import zipfile
        with tempfile.TemporaryDirectory() as tmp:
            wheel=Path(tmp)/'empty.whl'
            with zipfile.ZipFile(wheel,'w') as archive:
                archive.writestr('package/__init__.py','')
            with self.assertRaisesRegex(RuntimeError,'0 root entries'):
                pool._wheel_core_metadata(wheel)

    def test_historical_requires_python_lower_bound_pylint_exact_pin(self):
        # Frozen old PyPI metadata is >=3.5.*, an invalid modern specifier.
        target=fixture_target('3.10.14')
        wheel=self.wheel_bytes('pylint','2.5.3')
        sha=hashlib.sha256(wheel).hexdigest()
        item={'packagetype':'bdist_wheel',
              'filename':'pylint-2.5.3-py3-none-any.whl',
              'url':'https://files.pythonhosted.org/packages/pylint-2.5.3-py3-none-any.whl',
              'digests':{'sha256':sha},'requires_python':'>=3.5.*'}
        info={'name':'pylint','version':'2.5.3','requires_dist':[],
              'provides_extra':[]}
        Requirement,_,_,_,_=pool._packaging_symbols()
        with tempfile.TemporaryDirectory() as tmp:
            candidate=self.make_pool(Path(tmp))
            with patch.object(pool,'_pypi_json',return_value={'info':info,'urls':[item]}):
                rows=pool._candidate_versions(candidate,'pylint',
                    [Requirement('pylint==2.5.3')],[],target)
        self.assertEqual(len(rows),1)
        self.assertEqual(rows[0]['filename'],item['filename'])
        self.assertEqual(rows[0]['item']['requires_python'],'>=3.5.*')

    def test_historical_requires_python_minimum_is_enforced(self):
        from packaging.version import Version
        check=pool._requires_python_compatible
        self.assertFalse(check('>=3.5.*',Version('3.4.9')))
        self.assertTrue(check('>=3.5.*',Version('3.5.0')))
        self.assertTrue(check('>=3.5.*',Version('3.10.14')))
        self.assertFalse(check('>=3.11.*',Version('3.10.14')))
        self.assertFalse(check('>=3.5.*,<3.10',Version('3.10.14')))
        self.assertTrue(check('>=3.5.*,<3.11',Version('3.10.14')))

    def test_historical_requires_python_sdist_uses_same_policy(self):
        target=fixture_target('3.10.14');sha=hashlib.sha256(b'sdist').hexdigest()
        item={'packagetype':'sdist','filename':'example-1.0.tar.gz',
              'url':'https://files.pythonhosted.org/packages/example-1.0.tar.gz',
              'digests':{'sha256':sha},'requires_python':'>=3.5.*'}
        meta={'info':{'name':'example','version':'1.0'},'urls':[item]}
        with tempfile.TemporaryDirectory() as tmp:
            candidate=self.make_pool(Path(tmp))
            with patch.object(pool,'_pypi_json',return_value=meta):
                _req,version,selected=pool._select_source_release(candidate,
                    'example==1.0',target)
        self.assertEqual(version,'1.0')
        self.assertEqual(selected,item)

    def test_historical_requires_python_keeps_valid_wildcard_equality(self):
        from packaging.version import Version
        check=pool._requires_python_compatible
        self.assertTrue(check('==3.10.*',Version('3.10.14')))
        self.assertFalse(check('==3.10.*',Version('3.11.0')))
        self.assertTrue(check('>=3.8,<3.12',Version('3.10.14')))

    def test_historical_requires_python_missing_wildcard_separator(self):
        from packaging.version import Version
        check=pool._requires_python_compatible
        legacy='>=2.7,!=3.0*,!=3.1*,!=3.2*'
        for version, expected in [('2.6.9',False),('2.7.18',True),('3.0.0',False),
                                  ('3.1.9',False),('3.2.6',False),('3.3.0',True),
                                  ('3.10.14',True),('3.11.10',True),('3.12.0',True)]:
            with self.subTest(version=version):
                self.assertEqual(check(legacy,Version(version)),expected)
        self.assertTrue(check('==3.11*',Version('3.11.10')))
        self.assertFalse(check('==3.11*',Version('3.12.0')))
        self.assertFalse(check("!= '3.11*'",Version('3.11.10')))
        self.assertFalse(check('>=2.7,!=3.0*,<3.11',Version('3.11.10')))

    def test_historical_requires_python_missing_separator_registry_admission(self):
        sha=hashlib.sha256(b'wheel').hexdigest()
        item={'packagetype':'bdist_wheel','filename':'jupyter_console-5.0.0-py3-none-any.whl',
              'url':'https://files.pythonhosted.org/packages/jupyter_console-5.0.0-py3-none-any.whl',
              'digests':{'sha256':sha},'requires_python':'>=2.7,!=3.0*,!=3.1*,!=3.2*'}
        rows=pool._release_artifacts('jupyter-console','5.0.0',[item],fixture_target('3.11.10'))
        self.assertEqual([row['filename'] for row in rows],[item['filename']])

    def test_historical_requires_python_other_invalid_forms_fail_closed(self):
        from packaging.version import Version
        for bad in ('>3.5.*','<=3.5.*','>=3.5.*,not-a-version',
                    '>=3.5.*; python_version<"4"', '>=bad', '!=3.1**', '!=3.1*garbage',
                    '!=3.1*,not-a-version', '>3.1*', 12, False, ''):
            with self.subTest(value=bad):
                with self.assertRaisesRegex(RuntimeError,'invalid Requires-Python'):
                    pool._requires_python_compatible(bad,Version('3.10.14'))

    def test_historical_requires_python_registry_invalid_is_not_unsatisfiable(self):
        target=fixture_target('3.10.14');sha=hashlib.sha256(b'wheel').hexdigest()
        item={'packagetype':'bdist_wheel','filename':'example-1.0-py3-none-any.whl',
              'url':'https://files.pythonhosted.org/packages/example-1.0-py3-none-any.whl',
              'digests':{'sha256':sha},'requires_python':'>3.5.*'}
        with self.assertRaisesRegex(RuntimeError,'invalid Requires-Python'):
            pool._release_artifacts('example','1.0',[item],target)

    def test_historical_requires_python_registry_incompatible_is_excluded(self):
        target=fixture_target('3.10.14');sha=hashlib.sha256(b'wheel').hexdigest()
        item={'packagetype':'bdist_wheel','filename':'example-1.0-py3-none-any.whl',
              'url':'https://files.pythonhosted.org/packages/example-1.0-py3-none-any.whl',
              'digests':{'sha256':sha},'requires_python':'>=3.11.*'}
        self.assertEqual(pool._release_artifacts('example','1.0',[item],target),[])

    def test_incompatible_misbucketed_historical_wheel_cannot_poison_release(self):
        target=fixture_target('3.10.14')
        bad={'packagetype':'bdist_wheel','filename':'regex-2015.11.05b-cp25-none-win32.whl',
             'url':'https://files.pythonhosted.org/packages/regex-2015.11.05b-cp25-none-win32.whl',
             'digests':{'sha256':hashlib.sha256(b'bad-wheel').hexdigest()},
             'requires_python':'>=2.5'}
        source={'packagetype':'sdist','filename':'regex-2015.11.05.tar.gz',
                'url':'https://files.pythonhosted.org/packages/regex-2015.11.05.tar.gz',
                'digests':{'sha256':hashlib.sha256(b'source').hexdigest()}}
        rows=pool._release_artifacts('regex','2015.11.05',[bad,source],target)
        self.assertEqual([(row['kind'],row['filename']) for row in rows],
                         [('sdist','regex-2015.11.05.tar.gz')])

    def test_incompatible_wheel_does_not_validate_irrelevant_requires_python(self):
        target=fixture_target('3.10.14')
        item={'packagetype':'bdist_wheel','filename':'example-1.0-cp25-none-win32.whl',
              'url':'https://files.pythonhosted.org/packages/example-1.0-cp25-none-win32.whl',
              'digests':{'sha256':hashlib.sha256(b'old-wheel').hexdigest()},
              'requires_python':'>3.5.*'}
        self.assertEqual(pool._release_artifacts('example','1.0',[item],target),[])

    def test_target_compatible_misbucketed_wheel_is_not_a_release_candidate(self):
        target=fixture_target('3.10.14')
        wrong={'packagetype':'bdist_wheel','filename':'example-2.0-py3-none-any.whl',
               'url':'https://files.pythonhosted.org/packages/example-2.0-py3-none-any.whl',
               'digests':{'sha256':hashlib.sha256(b'wrong').hexdigest()}}
        good={'packagetype':'bdist_wheel','filename':'example-1.0-py3-none-any.whl',
              'url':'https://files.pythonhosted.org/packages/example-1.0-py3-none-any.whl',
              'digests':{'sha256':hashlib.sha256(b'good').hexdigest()}}
        rows=pool._release_artifacts('example','1.0',[wrong,good],target)
        self.assertEqual([row['filename'] for row in rows],['example-1.0-py3-none-any.whl'])

    def test_parseable_misbucketed_sdist_is_not_a_release_candidate(self):
        target=fixture_target('3.10.14')
        wrong={'packagetype':'sdist','filename':'example-2.0.tar.gz',
               'url':'https://files.pythonhosted.org/packages/example-2.0.tar.gz',
               'digests':{'sha256':hashlib.sha256(b'wrong-source').hexdigest()}}
        self.assertEqual(pool._release_artifacts('example','1.0',[wrong],target),[])

    def project(self,payload,*,name='demo',version='1.0'):
        sha=hashlib.sha256(payload).hexdigest()
        return {'releases':{version:[{'packagetype':'bdist_wheel',
            'filename':f'{name}-{version}-py3-none-any.whl',
            'url':f'https://files.pythonhosted.org/packages/{name}-{version}-py3-none-any.whl',
            'digests':{'sha256':sha},'requires_python':'>=3.8'}]}},sha

    def test_group_identity_is_order_independent_but_target_specific(self):
        target=fixture_target('3.10.14')
        one=pool.pip_group_key(target,{'pillow','pandas'},{'numpy<2'},False)
        two=pool.pip_group_key(target,{'pandas','pillow'},{'numpy<2'},False)
        other=pool.pip_group_key(fixture_target('3.10.15'),{'pandas','pillow'},{'numpy<2'},False)
        self.assertEqual(one,two);self.assertNotEqual(one,other)

    def test_static_registry_plan_uses_target_tags_without_spawning_pip(self):
        target=fixture_target('3.10.14');payload=self.wheel_bytes();project,sha=self.project(payload)
        with tempfile.TemporaryDirectory() as tmp:
            stage=Path(tmp);candidate=self.make_pool(stage);calls=[]
            def fetch(url,path,*,sha=None,sri=None,limit=2**37,integrity_digests=None):
                calls.append(url);Path(path).write_bytes(payload);return hashlib.sha256(payload).hexdigest()
            def api(url,**_kwargs):
                if url.endswith('/pypi/demo/json'):return project
                if url.endswith('/pypi/demo/1.0/json'):
                    return {'info':{'name':'demo','version':'1.0','requires_dist':[],
                                    'provides_extra':[]},'urls':project['releases']['1.0']}
                raise AssertionError('unexpected PyPI endpoint '+url)
            with patch.object(pool,'_pypi_simple_project',return_value=('1.0',)), \
                 patch.object(pool,'_pypi_json',side_effect=api), \
                 patch.object(pool,'fetch',side_effect=fetch), \
                 patch.object(pool.subprocess,'run',side_effect=AssertionError('pip/build execution is forbidden')):
                pool.pip_closure(candidate,target,{'demo==1.0'},'group')
            plan=json.loads((stage/'metadata/pip-plan-group.json').read_text())
            self.assertEqual(plan['plan_schema'],pool.PIP_PLAN_SCHEMA)
            self.assertEqual(plan['target'],target.as_dict())
            self.assertEqual(plan['files'],[{'filename':'demo-1.0-py3-none-any.whl','sha256':sha}])
            self.assertEqual(calls,['https://files.pythonhosted.org/packages/demo-1.0-py3-none-any.whl'])

    def test_registry_exact_pin_uses_release_endpoint_without_project_index(self):
        target=fixture_target('3.10.14')
        sha=hashlib.sha256(b'demo').hexdigest()
        item={'packagetype':'bdist_wheel','filename':'demo-1.0-py3-none-any.whl',
              'url':'https://files.pythonhosted.org/packages/demo-1.0-py3-none-any.whl',
              'digests':{'sha256':sha},'requires_python':'>=3.8'}
        calls=[]
        def api(url,**_kwargs):
            calls.append(url)
            if url.endswith('/pypi/demo/1.0/json'):
                return {'info':{'name':'demo','version':'1.0','requires_dist':[],
                                'provides_extra':[]},'urls':[item]}
            raise AssertionError('full project index must not be fetched for exact registry pin: '+url)
        Requirement,_,_,_,_=pool._packaging_symbols()
        with tempfile.TemporaryDirectory() as tmp:
            candidate=self.make_pool(Path(tmp))
            with patch.object(pool,'_pypi_simple_project',return_value=('1.0',)), \
                 patch.object(pool,'_pypi_json',side_effect=api):
                rows=pool._candidate_versions(candidate,'demo',[Requirement('demo==1.0')],[],target)
        self.assertEqual(len(rows),1)
        self.assertEqual(rows[0]['version'],'1.0')
        self.assertEqual(calls,['https://pypi.org/pypi/demo/1.0/json'])

    def test_exact_pin_maps_pep440_equivalent_text_to_stored_release_identity(self):
        with patch.object(pool,'_pypi_simple_project',return_value=('23.3','24.0','24.1')):
            self.assertEqual(pool._canonical_pypi_release('pip','24.0.0'),'24.0')

    def test_exact_release_uses_direct_endpoint_before_simple_fallback(self):
        calls=[]
        payload={'info':{'name':'demo','version':'1.0'},'urls':[]}
        def api(url,**_kwargs):
            calls.append(url);return payload
        with patch.object(pool,'_pypi_json',side_effect=api),              patch.object(pool,'_pypi_simple_project',side_effect=AssertionError('simple index must stay cold')):
            stored,result=pool._pypi_exact_release('demo','1.0')
        self.assertEqual(stored,'1.0');self.assertIs(result,payload)
        self.assertEqual(calls,['https://pypi.org/pypi/demo/1.0/json'])

    def test_exact_release_uses_simple_index_only_after_alias_404(self):
        calls=[]
        failure=__import__('urllib').error.HTTPError(
            'https://pypi.org/pypi/pip/24.0.0/json',404,'missing',{},None)
        payload={'info':{'name':'pip','version':'24.0'},'urls':[]}
        def api(url,**_kwargs):
            calls.append(url)
            if url.endswith('/24.0.0/json'):raise failure
            if url.endswith('/24.0/json'):return payload
            raise AssertionError(url)
        with patch.object(pool,'_pypi_json',side_effect=api),              patch.object(pool,'_pypi_simple_project',return_value=('23.3','24.0','24.1')) as simple:
            stored,result=pool._pypi_exact_release('pip','24.0.0')
        self.assertEqual(stored,'24.0');self.assertIs(result,payload);simple.assert_called_once_with('pip')
        self.assertEqual(calls,['https://pypi.org/pypi/pip/24.0.0/json',
                                'https://pypi.org/pypi/pip/24.0/json'])

    def test_exact_registry_pin_accepts_explicit_yanked_release(self):
        target=fixture_target('3.10.14');payload=self.wheel_bytes('demo','1.0')
        sha=hashlib.sha256(payload).hexdigest()
        item={'packagetype':'bdist_wheel','filename':'demo-1.0-py3-none-any.whl',
              'url':'https://files.pythonhosted.org/packages/demo-1.0-py3-none-any.whl',
              'digests':{'sha256':sha},'requires_python':'>=3.8','yanked':True}
        release={'info':{'name':'demo','version':'1.0','requires_dist':[],
                         'provides_extra':[]},'urls':[item]}
        Requirement,_,_,_,_=pool._packaging_symbols()
        with tempfile.TemporaryDirectory() as tmp:
            candidate=self.make_pool(Path(tmp))
            with patch.object(pool,'_pypi_exact_release',return_value=('1.0',release)):
                rows=pool._candidate_versions(candidate,'demo',[Requirement('demo==1.0')],[],target)
        self.assertEqual([(row['name'],row['version']) for row in rows],[('demo','1.0')])

    def test_exact_pin_prefers_candidate_specific_pep658_metadata(self):
        target=fixture_target('3.10.14')
        core=(b'Metadata-Version: 2.1\nName: demo\nVersion: 1.0\n'
              b'Requires-Dist: dep==2\n\n')
        sha=hashlib.sha256(b'demo').hexdigest()
        candidate={'kind':'wheel','name':'demo','version':'1.0',
                   'filename':'demo-1.0-py3-none-any.whl',
                   'item':{'url':'https://files.pythonhosted.org/packages/demo-1.0-py3-none-any.whl',
                           'digests':{'sha256':sha},
                           'core-metadata':{'sha256':hashlib.sha256(core).hexdigest()}},
                   '_release_info':{'requires_dist':['dep==1'],'provides_extra':[]}}
        with tempfile.TemporaryDirectory() as tmp:
            candidate_pool=self.make_pool(Path(tmp))
            with patch.object(pool,'_read_https',return_value=core) as read:
                record=pool._candidate_release_metadata(
                    candidate_pool,candidate,'exact',target,{}, {})
        self.assertEqual(record['requirements'],['dep==2'])
        read.assert_called_once()



    def test_yanked_only_historical_dependency_is_resolved_and_audited(self):
        # An all-yanked project with no explicit pin is still reproducible;
        # package names, artifact digests and versions are fixture-derived.
        target=fixture_target('3.10.14')
        payloads={v:self.wheel_bytes('historic-stubs',v) for v in ('1.0','1.1')}
        releases={};downloads={}
        for version,body in payloads.items():
            sha=hashlib.sha256(body).hexdigest()
            url=f'https://files.pythonhosted.org/packages/historic_stubs-{version}-py3-none-any.whl'
            entry={'packagetype':'bdist_wheel',
                   'filename':f'historic_stubs-{version}-py3-none-any.whl',
                   'url':url,'digests':{'sha256':sha},
                   'requires_python':'>=3.8','yanked':True,
                   'yanked_reason':'upstream withdrew this historical stub'}
            releases[version]=[entry];downloads[url]=body
        def api(url,**_kwargs):
            if url.endswith('/pypi/historic-stubs/json'):
                return {'releases':releases}
            version=url.split('/pypi/historic-stubs/',1)[1].removesuffix('/json')
            return {'info':{'name':'historic-stubs','version':version,
                            'requires_dist':[],'provides_extra':[]},
                    'urls':releases[version]}
        def fetch(url,path,*,sha=None,**kwargs):
            body=downloads[url];self.assertEqual(hashlib.sha256(body).hexdigest(),sha)
            Path(path).write_bytes(body);return hashlib.sha256(body).hexdigest()
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);candidate=self.make_pool(root);output=io.StringIO()
            with patch.object(pool,'_pypi_json',side_effect=api), \
                 patch.object(pool,'fetch',side_effect=fetch), \
                 contextlib.redirect_stdout(output):
                pool.pip_closure(candidate,target,{'historic-stubs>=1'},'withdrawn')
            plan=json.loads((root/'metadata/pip-plan-withdrawn.json').read_text())
            self.assertEqual(plan['resolver_policy']['name'],pool.PIP_RESOLVER_POLICY)
            self.assertEqual(plan['packages'][0]['version'],max(payloads,key=pool._packaging_symbols()[2]))
            self.assertIs(plan['packages'][0]['yanked'],True)
            self.assertEqual(plan['packages'][0]['yanked_reason'],
                             'upstream withdrew this historical stub')
            self.assertIn('WARNING',output.getvalue())

    def test_active_release_wins_over_newer_yanked_version(self):
        target=fixture_target('3.10.14')
        project={};Requirement,_,_,_,_=pool._packaging_symbols()
        for version,is_yanked in [('1.0',False),('2.0',True)]:
            project[version]=[{'packagetype':'bdist_wheel',
                'filename':f'example-{version}-py3-none-any.whl',
                'url':f'https://files.pythonhosted.org/packages/example-{version}-py3-none-any.whl',
                'digests':{'sha256':hashlib.sha256(version.encode()).hexdigest()},
                'requires_python':'>=3.8','yanked':is_yanked}]
        with tempfile.TemporaryDirectory() as tmp:
            candidate=self.make_pool(Path(tmp))
            with patch.object(pool,'_pypi_json',return_value={'releases':project}):
                result=pool._candidate_versions(candidate,'example',
                    [Requirement('example>=1')],[],target)
            self.assertEqual([r['version'] for r in result],['1.0'])

    def test_yanked_candidate_requires_compatible_version_and_target(self):
        target=fixture_target('3.10.14')
        Requirement,_,_,_,_=pool._packaging_symbols()
        row={'packagetype':'bdist_wheel','filename':'example-1.0-py3-none-any.whl',
             'url':'https://files.pythonhosted.org/packages/example-1.0-py3-none-any.whl',
             'digests':{'sha256':hashlib.sha256(b'candidate').hexdigest()},
             'requires_python':'>=3.8','yanked':True}
        with tempfile.TemporaryDirectory() as tmp:
            candidate=self.make_pool(Path(tmp))
            with patch.object(pool,'_pypi_json',return_value={'releases':{'1.0':[row]}}):
                result=pool._candidate_versions(candidate,'example',
                    [Requirement('example>=2')],[],target)
            self.assertEqual(result,[])
            incompatible={**row,'requires_python':'>=999'}
            with patch.object(pool,'_pypi_json',return_value={'releases':{'1.0':[incompatible]}}):
                result=pool._candidate_versions(candidate,'example',
                    [Requirement('example>=1')],[],target)
            self.assertEqual(result,[])

    def test_new_resolver_policy_salvages_cas_without_reusing_stale_pip_decisions(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);old=root/'old';fresh=root/'fresh'
            for stage in (old,fresh):
                (stage/'objects/sha256').mkdir(parents=True)
                (stage/'metadata').mkdir()
                (stage/'STAGING').write_text('retained stage')
            archive=b'completed Conda content from previous download'
            sha=hashlib.sha256(archive).hexdigest()
            file=old/'objects/sha256'/sha[:2]/sha
            file.parent.mkdir(parents=True);file.write_bytes(archive)
            previous_plan={'artifact_model':pool.PIP_ARTIFACT_MODEL,
                'plan_schema':pool.PIP_PLAN_SCHEMA-1,
                'packages':[{'kind':'wheel','name':'fixture','version':'1.0',
                             'filename':'fixture-1.0-py3-none-any.whl','sha256':sha}]}
            (old/'metadata/pip-plan-stale.json').write_text(json.dumps(previous_plan))
            recovered=pool.salvage_verified_stage(old,fresh,conda_artifacts={sha:{}})
            materialized=fresh/'objects/sha256'/sha[:2]/sha
            self.assertIn(sha,recovered)
            self.assertTrue(materialized.samefile(file))
            self.assertEqual(materialized.read_bytes(),archive)
            self.assertFalse((fresh/'metadata/pip-plan-stale.json').exists())
            self.assertTrue((old/'metadata/pip-plan-stale.json').exists())

    def test_yanked_range_can_resolve_only_when_active_version_violates_constraint(self):
        target=fixture_target('3.10.14');Requirement,_,_,_,_=pool._packaging_symbols()
        def entry(version,withdrawn):
            return {'packagetype':'bdist_wheel',
                'filename':f'example-{version}-py3-none-any.whl',
                'url':f'https://files.pythonhosted.org/packages/example-{version}-py3-none-any.whl',
                'digests':{'sha256':hashlib.sha256(version.encode()).hexdigest()},
                'requires_python':'>=3.8','yanked':withdrawn}
        projects={'releases':{'1.0':[entry('1.0',True)],'2.0':[entry('2.0',False)]}}
        with tempfile.TemporaryDirectory() as tmp:
            candidate=self.make_pool(Path(tmp))
            with patch.object(pool,'_pypi_json',return_value=projects):
                chosen=pool._candidate_versions(candidate,'example',
                    [Requirement('example>=1')],[Requirement('example<2')],target)
            self.assertEqual([c['version'] for c in chosen],['1.0'])
            self.assertIs(chosen[0]['item']['yanked'],True)

    def test_registry_lower_bound_prefers_latest_compatible_release(self):
        target=fixture_target('3.10.14')
        payloads={
            ('root','1.0'):self.wheel_bytes('root','1.0',requires=('dep<2',)),
            ('root','2.0'):self.wheel_bytes('root','2.0',requires=('dep>=2',)),
            ('dep','1.0'):self.wheel_bytes('dep','1.0'),
            ('dep','2.0'):self.wheel_bytes('dep','2.0'),
        }
        projects={};downloads={}
        for (name,version),payload in payloads.items():
            sha=hashlib.sha256(payload).hexdigest()
            url=f'https://files.pythonhosted.org/packages/{name}-{version}-py3-none-any.whl'
            row={'packagetype':'bdist_wheel','filename':f'{name}-{version}-py3-none-any.whl',
                 'url':url,'digests':{'sha256':sha},'requires_python':'>=3.8'}
            projects.setdefault(name,{'releases':{}})['releases'][version]=[row]
            downloads[url]=payload
        dependencies={('root','1.0'):['dep<2'],('root','2.0'):['dep>=2'],
                      ('dep','1.0'):[],('dep','2.0'):[]}
        def metadata(url,**_kwargs):
            tail=url.split('/pypi/',1)[1].removesuffix('/json').strip('/').split('/')
            name=tail[0]
            if len(tail)==1:return projects[name]
            version=tail[1]
            return {'info':{'name':name,'version':version,
                            'requires_dist':dependencies[(name,version)],'provides_extra':[]},
                    'urls':projects[name]['releases'][version]}
        calls=[]
        def fetch(url,path,*,sha=None,sri=None,limit=2**37,integrity_digests=None):
            calls.append(url);payload=downloads[url];Path(path).write_bytes(payload)
            actual=hashlib.sha256(payload).hexdigest();self.assertEqual(actual,sha);return actual
        with tempfile.TemporaryDirectory() as tmp:
            stage=Path(tmp);candidate=self.make_pool(stage)
            with patch.object(pool,'_pypi_json',side_effect=metadata),patch.object(pool,'fetch',side_effect=fetch):
                pool.pip_closure(candidate,target,{'root>=1.0','dep>=2.0'},'lower-bound')
            plan=json.loads((stage/'metadata/pip-plan-lower-bound.json').read_text())
        selected={row['name']:row['version'] for row in plan['packages']}
        self.assertEqual(selected,{'dep':'2.0','root':'2.0'})
        self.assertEqual(set(downloads)-set(calls),{
            'https://files.pythonhosted.org/packages/root-1.0-py3-none-any.whl',
            'https://files.pythonhosted.org/packages/dep-1.0-py3-none-any.whl'})
        self.assertEqual(len(calls),2)
        self.assertEqual(plan['plan_schema'],pool.PIP_PLAN_SCHEMA)
        self.assertEqual(plan['resolver_policy']['name'],pool.PIP_RESOLVER_POLICY)


    def test_registry_lower_bound_skips_yanked_exact_release(self):
        target=fixture_target('3.10.14')
        def row(version, *, yanked=False):
            payload=self.wheel_bytes('demo',version)
            sha=hashlib.sha256(payload).hexdigest()
            return payload,{'packagetype':'bdist_wheel',
                'filename':f'demo-{version}-py3-none-any.whl',
                'url':f'https://files.pythonhosted.org/packages/demo-{version}-py3-none-any.whl',
                'digests':{'sha256':sha},'requires_python':'>=3.8','yanked':yanked}
        payload_200,r200=row('2.0.0',yanked=True)
        payload_201,r201=row('2.0.1')
        payload_202,r202=row('2.0.2')
        project={'releases':{'2.0.0':[r200],'2.0.1':[r201],'2.0.2':[r202]}}
        payloads={r201['url']:payload_201,r202['url']:payload_202}
        def api(url,**_kwargs):
            if url.endswith('/pypi/demo/json'):return project
            version=url.split('/pypi/demo/',1)[1].removesuffix('/json')
            selected={'2.0.1':r201,'2.0.2':r202}[version]
            return {'info':{'name':'demo','version':version,'requires_dist':[],
                            'provides_extra':[]},'urls':[selected]}
        calls=[]
        def fetch(url,path,*,sha=None,sri=None,limit=2**37,integrity_digests=None):
            calls.append(url);payload=payloads[url];Path(path).write_bytes(payload)
            actual=hashlib.sha256(payload).hexdigest();self.assertEqual(actual,sha);return actual
        with tempfile.TemporaryDirectory() as tmp:
            stage=Path(tmp);candidate=self.make_pool(stage)
            with patch.object(pool,'_pypi_json',side_effect=api),patch.object(pool,'fetch',side_effect=fetch):
                pool.pip_closure(candidate,target,{'demo>=2'},'missing-lower')
            plan=json.loads((stage/'metadata/pip-plan-missing-lower.json').read_text())
        self.assertEqual([(row['name'],row['version']) for row in plan['packages']],[('demo','2.0.2')])
        self.assertEqual(calls,[r202['url']])

    def test_registry_broad_lower_bound_prefers_newest_without_version_ladder(self):
        target=fixture_target('3.10.14')
        _,_,Version,_,_=pool._packaging_symbols()
        def candidate(name,version):
            return {'kind':'wheel','name':name,'version':str(version),
                    'filename':f'{name}-{version}-py3-none-any.whl',
                    'item':{'url':f'https://files.pythonhosted.org/{name}-{version}.whl',
                            'digests':{'sha256':hashlib.sha256(f'{name}-{version}'.encode()).hexdigest()}}}
        aws=tuple((Version(str(version)),candidate('awscli',version)) for version in range(1,129))
        bot=((Version('128'),candidate('botocore',128)),)
        def releases(name,_target,_cache=None,*,allow_yanked=False):
            if name=='awscli':return aws
            if name=='botocore':return bot
            raise AssertionError('unexpected project '+name)
        def exact(name,version,_target,_cache=None):
            if name=='botocore' and version=='128':return bot
            raise AssertionError('unexpected exact release '+name+'=='+str(version))
        def metadata(_pool,item,_key,_target,_probe_cache,_artifact_cache,**_kwargs):
            requirements=['botocore=='+item['version']] if item['name']=='awscli' else []
            return {**item,'sha256':item['item']['digests']['sha256'],'url':item['item']['url'],
                    'requirements':requirements,'provides_extra':[]}
        with tempfile.TemporaryDirectory() as tmp:
            candidate_pool=self.make_pool(Path(tmp));output=io.StringIO()
            with patch.object(pool,'_registry_release_candidates',side_effect=releases), \
                 patch.object(pool,'_registry_exact_release_candidate',side_effect=exact), \
                 patch.object(pool,'_candidate_release_metadata',side_effect=metadata), \
                 contextlib.redirect_stdout(output):
                solved=pool._resolve_registry_plan(
                    candidate_pool,target,{'awscli>=1','botocore==128'},(),'wide',materialize=False)
        self.assertEqual({row['name']:row['version'] for row in solved},{'awscli':'128','botocore':'128'})
        summary = re.search(r'\bpubgrub decisions=(\d+)\b', output.getvalue())
        self.assertIsNotNone(summary, output.getvalue())
        self.assertLessEqual(int(summary.group(1)), len(solved) + 1, output.getvalue())

    def test_resolver_decision_logging_is_logarithmically_bounded(self):
        target=fixture_target('3.10.14');domain_size=64
        def candidate(version):
            return verified_registry_fixture('conflict', version)
        def versions(_pool,name,_requirements,_constraints,_target,release_cache=None,preferred_versions=None,*,include_all=False):
            if name=='conflict':return [candidate(version) for version in range(domain_size,0,-1)]
            if name=='missing':return []
            raise AssertionError('unexpected package '+name)
        def metadata(_pool,item,_key,_target,_probe_cache,_artifact_cache,**_kwargs):
            return {**item,'sha256':item['item']['digests']['sha256'],'url':item['item']['url'],
                    'requirements':['missing==1'],'provides_extra':[]}
        with tempfile.TemporaryDirectory() as tmp:
            candidate_pool=self.make_pool(Path(tmp));output=io.StringIO()
            with patch.object(pool,'_candidate_versions',side_effect=versions), \
                 patch.object(pool,'_candidate_release_metadata',side_effect=metadata), \
                 contextlib.redirect_stdout(output), \
                 self.assertRaisesRegex(RuntimeError,'unsatisfiable') as failure:
                pool._resolve_registry_plan(candidate_pool,target,{'conflict>=1'},(),'bounded-log',materialize=False)
        summary = re.search(r'\bdecisions=(\d+)\b', str(failure.exception))
        self.assertIsNotNone(summary, str(failure.exception))
        # One root decision and one empty-domain decision are counted in
        # addition to the candidate versions PubGrub rejects.
        self.assertLessEqual(int(summary.group(1)), domain_size + 2, str(failure.exception))
        self.assertEqual(output.getvalue().count('decision '), 0)

    def test_conflict_directed_backjump_skips_irrelevant_version_combinations(self):
        target=fixture_target('3.10.14');noise=[f'noise-{index}' for index in range(8)]
        requirements={name+'>=1' for name in noise}|{'conflict>=1'}
        calls=[]
        def candidate(name,version):
            return verified_registry_fixture(name, version)
        def versions(_pool,name,_requirements,_constraints,_target,release_cache=None,preferred_versions=None,*,include_all=False):
            self.assertTrue(include_all)
            if name=='conflict':return [candidate(name,index) for index in range(1,4)]
            if name=='missing':return []
            if name in noise:return [candidate(name,1),candidate(name,2)]
            raise AssertionError('unexpected package '+name)
        def metadata(_pool,item,_key,_target,_probe_cache,_artifact_cache,**_kwargs):
            calls.append((item['name'],item['version']))
            dependencies=['missing==1'] if item['name']=='conflict' else []
            return {**item,'sha256':item['item']['digests']['sha256'],'url':item['item']['url'],
                    'requirements':dependencies,'provides_extra':[]}
        with tempfile.TemporaryDirectory() as tmp:
            candidate_pool=self.make_pool(Path(tmp))
            with patch.object(pool,'_candidate_versions',side_effect=versions),                  patch.object(pool,'_candidate_release_metadata',side_effect=metadata),                  self.assertRaisesRegex(RuntimeError,'unsatisfiable'):
                pool._resolve_registry_plan(candidate_pool,target,requirements,(),'backjump')
        self.assertEqual(len(calls),len(noise)+3)
        self.assertEqual(sum(name=='conflict' for name,_version in calls),3)
        self.assertTrue(all(sum(name==noise_name for name,_version in calls)==1 for noise_name in noise))

    def test_shared_resolver_cache_reuses_parsed_metadata_across_closures(self):
        target=fixture_target('3.10.14')
        payloads={
            'root-a':self.wheel_bytes('root-a','1.0',requires=('shared==1.0',)),
            'root-b':self.wheel_bytes('root-b','1.0',requires=('shared==1.0',)),
            'shared':self.wheel_bytes('shared','1.0'),
        }
        projects={};downloads={}
        for name,payload in payloads.items():
            sha=hashlib.sha256(payload).hexdigest();filename=f"{name.replace('-', '_')}-1.0-py3-none-any.whl"
            url=f'https://files.pythonhosted.org/packages/{filename}'
            projects[name]={'releases':{'1.0':[{'packagetype':'bdist_wheel',
                'filename':filename,'url':url,
                'digests':{'sha256':sha},'requires_python':'>=3.8'}]}}
            downloads[url]=payload
        project_calls=[];release_calls=[];metadata_reads=[];real_metadata=pool._wheel_core_metadata
        def project(url,**_kwargs):
            tail=url.split('/pypi/',1)[1].removesuffix('/json').strip('/').split('/')
            name=tail[0]
            if len(tail)==1:
                project_calls.append(name);return projects[name]
            version=tail[1];release_calls.append((name,version))
            requirements={'root-a':['shared==1.0'],'root-b':['shared==1.0'],'shared':[]}[name]
            return {'info':{'name':name,'version':version,'requires_dist':requirements,
                            'provides_extra':[]},'urls':projects[name]['releases'][version]}
        def fetch(url,path,*,sha=None,sri=None,limit=2**37,integrity_digests=None):
            payload=downloads[url];Path(path).write_bytes(payload)
            actual=hashlib.sha256(payload).hexdigest();self.assertEqual(actual,sha);return actual
        def read_metadata(path, **identity):
            metadata_reads.append(Path(path).name);return real_metadata(path, **identity)
        with tempfile.TemporaryDirectory() as tmp:
            candidate_pool=self.make_pool(Path(tmp));cache={'release_metadata':{},'artifact_metadata':{},'releases':{}}
            with patch.object(pool,'_pypi_simple_project',return_value=('1.0',)),                  patch.object(pool,'_pypi_json',side_effect=project),                  patch.object(pool,'fetch',side_effect=fetch),                  patch.object(pool,'_wheel_core_metadata',side_effect=read_metadata):
                pool.pip_closure(candidate_pool,target,{'root-a==1.0'},'first',resolver_cache=cache)
                pool.pip_closure(candidate_pool,target,{'root-b==1.0'},'second',resolver_cache=cache)
        # The stable PubGrub universe requires the project index, even when
        # the first incoming edge happens to be an exact version pin.
        # Across both closures the project and wheel metadata are each read once.
        self.assertEqual(project_calls.count('shared'),1)
        self.assertEqual(release_calls.count(('shared','1.0')),0)
        self.assertEqual(len(metadata_reads),3)

    def test_pep658_core_metadata_avoids_release_json_and_rejected_artifact_downloads(self):
        target=fixture_target('3.10.14')
        root1=self.wheel_bytes('root','1.0',requires=('dep<2',))
        root2=self.wheel_bytes('root','2.0',requires=('dep>=2',))
        dep2=self.wheel_bytes('dep','2.0')
        payloads={('root','1.0'):root1,('root','2.0'):root2,('dep','2.0'):dep2}
        metadata={
            ('root','1.0'):b'Metadata-Version: 2.1\nName: root\nVersion: 1.0\nRequires-Dist: dep<2\n\n',
            ('root','2.0'):b'Metadata-Version: 2.1\nName: root\nVersion: 2.0\nRequires-Dist: dep>=2\n\n',
            ('dep','2.0'):b'Metadata-Version: 2.1\nName: dep\nVersion: 2.0\n\n',
        }
        projects={};downloads={};metadata_urls={}
        for (name,version),payload in payloads.items():
            sha=hashlib.sha256(payload).hexdigest();meta=metadata[(name,version)]
            filename=f'{name}-{version}-py3-none-any.whl'
            url=f'https://files.pythonhosted.org/packages/{filename}'
            row={'packagetype':'bdist_wheel','filename':filename,'url':url,
                 'digests':{'sha256':sha},'requires_python':'>=3.8',
                 'core-metadata':{'sha256':hashlib.sha256(meta).hexdigest()}}
            projects.setdefault(name,{'releases':{}})['releases'][version]=[row]
            downloads[url]=payload;metadata_urls[url+'.metadata']=meta
        calls=[];metadata_calls=[]
        def api(url,**_kwargs):
            tail=url.split('/pypi/',1)[1].removesuffix('/json').strip('/').split('/')
            if len(tail)!=1:raise AssertionError('release JSON should not be needed with PEP 658')
            return projects[tail[0]]
        def read(url,**_kwargs):
            metadata_calls.append(url);return metadata_urls[url]
        def fetch(url,path,*,sha=None,sri=None,limit=2**37,integrity_digests=None):
            calls.append(url);payload=downloads[url];Path(path).write_bytes(payload)
            actual=hashlib.sha256(payload).hexdigest();self.assertEqual(actual,sha);return actual
        with tempfile.TemporaryDirectory() as tmp:
            candidate=self.make_pool(Path(tmp))
            with patch.object(pool,'_pypi_json',side_effect=api), \
                 patch.object(pool,'_read_https',side_effect=read), \
                 patch.object(pool,'fetch',side_effect=fetch):
                pool.pip_closure(candidate,target,{'root>=1.0','dep>=2.0'},'pep658')
        self.assertIn('https://files.pythonhosted.org/packages/root-2.0-py3-none-any.whl.metadata',metadata_calls)
        self.assertNotIn('https://files.pythonhosted.org/packages/root-1.0-py3-none-any.whl.metadata',metadata_calls)
        self.assertNotIn('https://files.pythonhosted.org/packages/root-1.0-py3-none-any.whl',calls)
        self.assertEqual(set(calls),{
            'https://files.pythonhosted.org/packages/root-2.0-py3-none-any.whl',
            'https://files.pythonhosted.org/packages/dep-2.0-py3-none-any.whl'})

    def test_artifact_metadata_controls_closure_even_when_release_json_differs(self):
        target=fixture_target('3.10.14')
        payloads={'demo':self.wheel_bytes('demo','1.0',requires=('dep==1.0',)),
                  'dep':self.wheel_bytes('dep','1.0')}
        def artifact(name):
            return {'packagetype':'bdist_wheel','filename':name+'-1.0-py3-none-any.whl',
                    'url':'https://files.pythonhosted.org/'+name+'.whl',
                    'digests':{'sha256':hashlib.sha256(payloads[name]).hexdigest()}}
        def api(url,**_kwargs):
            parts=url.split('/pypi/',1)[1].removesuffix('/json').split('/')
            name=parts[0]
            if len(parts)==1:
                return {'releases':{'1.0':[artifact(name)]}}
            if parts==[name,'1.0']:
                # Release metadata deliberately contradicts the wheel's
                # verified Requires-Dist field; the wheel remains authoritative.
                return {'info':{'name':name,'version':'1.0','requires_dist':[],
                                'provides_extra':[]},'urls':[artifact(name)]}
            raise AssertionError('unexpected PyPI endpoint '+url)
        def fetch(url,path,**_kwargs):
            data=payloads[Path(url).stem];Path(path).write_bytes(data)
            return hashlib.sha256(data).hexdigest()
        with tempfile.TemporaryDirectory() as tmp:
            candidate=self.make_pool(Path(tmp))
            with patch.object(pool,'_pypi_json',side_effect=api),patch.object(pool,'fetch',side_effect=fetch):
                result=pool._resolve_registry_plan(candidate,target,{'demo==1.0'},[], 'metadata-specific')
            self.assertEqual({item['name'] for item in result},{'demo','dep'})

    def test_different_logical_plans_share_one_physical_cas_object(self):
        payload=self.wheel_bytes();project,sha=self.project(payload)
        with tempfile.TemporaryDirectory() as tmp:
            stage=Path(tmp);candidate=self.make_pool(stage);calls=[]
            def fetch(url,path,*,sha=None,sri=None,limit=2**37,integrity_digests=None):
                calls.append(url);Path(path).write_bytes(payload);return hashlib.sha256(payload).hexdigest()
            def api(url,**_kwargs):
                if url.endswith('/pypi/demo/json'):return project
                if url.endswith('/pypi/demo/1.0/json'):
                    return {'info':{'name':'demo','version':'1.0','requires_dist':[],
                                    'provides_extra':[]},'urls':project['releases']['1.0']}
                raise AssertionError('unexpected PyPI endpoint '+url)
            with patch.object(pool,'_pypi_simple_project',return_value=('1.0',)), \
                 patch.object(pool,'_pypi_json',side_effect=api),patch.object(pool,'fetch',side_effect=fetch):
                pool.pip_closure(candidate,fixture_target('3.8.20'),{'demo==1.0'},'first')
                pool.pip_closure(candidate,fixture_target('3.10.14'),{'demo==1.0'},'second')
            self.assertEqual(set(candidate.links),{sha})
            self.assertEqual(set(candidate.provenance['python']),{'first','second'})
            self.assertEqual(len(calls),1)
            self.assertFalse((stage/'wheels/shared').exists())

    def test_verified_completed_plan_reuses_cas_without_resolver_or_network(self):
        target_env=fixture_target('3.10.14')
        with tempfile.TemporaryDirectory() as tmp:
            stage=Path(tmp);candidate=self.make_pool(stage);payload=self.wheel_bytes();sha=hashlib.sha256(payload).hexdigest()
            artifact=candidate.objects/sha[:2]/sha;artifact.parent.mkdir(parents=True);artifact.write_bytes(payload)
            candidate.verified_objects.add(sha);key=pool.pip_group_key(target_env,{'demo==1.0'})
            package={'kind':'wheel','name':'demo','version':'1.0','filename':'demo-1.0-py3-none-any.whl',
                     'sha256':sha,'url':'https://files.pythonhosted.org/packages/demo-1.0-py3-none-any.whl',
                     'requirements':[],'provides_extra':[]}
            plan={'artifact_model':pool.PIP_ARTIFACT_MODEL,'plan_schema':pool.PIP_PLAN_SCHEMA,
                  'resolver_policy':{'schema':pool.PIP_PLAN_SCHEMA,'name':pool.PIP_RESOLVER_POLICY,
                      'target_fingerprint':pool._target_fingerprint(target_env),'runtime':pool._resolver_runtime_identity()},
                  'target':target_env.as_dict(),'python':target_env.python_full_version,
                  'requested':['demo==1.0'],'constraints':[],'no_deps':False,
                  'packages':[package],'files':[{'filename':package['filename'],'sha256':sha}],
                  'source_archives':[]}
            (stage/'metadata'/('pip-plan-'+key+'.json')).write_text(json.dumps(plan))
            with patch.object(pool,'_resolve_registry_plan',side_effect=AssertionError('resolver must not run')):
                self.assertTrue(pool.reuse_pip_plan(candidate,target_env,{'demo==1.0'},key))
            self.assertEqual(set(candidate.links),{sha})

    def test_resume_reuses_verified_bytes_but_not_legacy_resolution_decisions(self):
        target_env=fixture_target('3.10.14')
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);old=root/'old';new=root/'new'
            (old/'objects/sha256').mkdir(parents=True);(old/'metadata').mkdir();(old/'downloads').mkdir();(old/'STAGING').write_text('legacy')
            payload=b'legacy bytes';sha=hashlib.sha256(payload).hexdigest();obj=old/'objects/sha256'/sha[:2]/sha
            obj.parent.mkdir();obj.write_bytes(payload)
            key=pool.pip_group_key(target_env,{'demo==1.0'})
            legacy={'python':'3.10','requested':['demo==1.0'],'constraints':[],'no_deps':False,
                    'files':[{'filename':'demo.whl','sha256':sha}],'source_archives':[]}
            (old/'metadata'/('pip-plan-'+key+'.json')).write_text(json.dumps(legacy))
            new.mkdir();(new/'objects').mkdir();(new/'metadata').mkdir();(new/'downloads').mkdir()
            verified=pool.salvage_verified_stage(old,new)
            self.assertEqual(verified,{sha})
            self.assertTrue((new/'objects/sha256'/sha[:2]/sha).is_file())
            self.assertFalse((new/'metadata'/('pip-plan-'+key+'.json')).exists())

    def test_pip_groups_use_configured_parallelism(self):
        target_env=fixture_target('3.10.14').as_dict()
        groups={str(index):{'target':target_env,'requirements':['demo==1.0'],
                            'constraints':[],'no_deps':False,'required':True,
                            'tasks':['task-'+str(index)],'steps':['install']}
                for index in range(4)}
        lock=threading.Lock();gate=threading.Barrier(2,timeout=5)
        active=0;maximum=0
        def resolve(_pool,_target,_reqs,_constraints,key,**kwargs):
            nonlocal active,maximum
            self.assertIs(kwargs['materialize'],False)
            with lock:
                active+=1;maximum=max(maximum,active)
            gate.wait()
            with lock:active-=1
            return [{'kind':'wheel','name':'demo','version':'1.0','filename':key+'.whl',
                     'sha256':hashlib.sha256(key.encode()).hexdigest(),
                     'download_size':len(key.encode()),
                     'url':'https://files.pythonhosted.org/'+key+'.whl',
                     'requirements':[],'provides_extra':[]}]
        def materialize(_pool,records,key,*args,**kwargs):
            for row in records:
                payload=row['url'].rsplit('/',1)[-1].removesuffix('.whl').encode()
                self.assertEqual(hashlib.sha256(payload).hexdigest(),row['sha256'])
                path=_pool.objects/row['sha256'][:2]/row['sha256']
                path.parent.mkdir(parents=True,exist_ok=True)
                path.write_bytes(payload)
            return records
        with tempfile.TemporaryDirectory() as tmp:
            candidate=self.make_pool(Path(tmp))
            try:
                with patch.object(pool,'_pip_worker_controls',return_value=(2,2)), \
                     patch.object(pool,'_native_resolve_registry',side_effect=resolve), \
                     patch.object(pool,'_materialize_solution',side_effect=materialize), \
                     patch.object(pool,'_resolver_runtime_identity',return_value={'test':'sealed'}):
                    pool.acquire_pip_groups(candidate,groups)
            finally:
                candidate._pip_cache_context.cleanup()
        self.assertEqual(maximum,2)

    def test_required_parallel_group_failure_remains_fatal(self):
        target_env=fixture_target('3.10.14').as_dict()
        groups={
            'a':{'target':target_env,'requirements':['broken'],'constraints':[],'no_deps':False,'required':True,'tasks':['task-a'],'steps':['install']},
            'b':{'target':target_env,'requirements':['later'],'constraints':[],'no_deps':False,'required':True,'tasks':['task-b'],'steps':['install']},
        }
        def resolve(_pool,_target,_reqs,_constraints,key,**_kwargs):
            if key=='a':raise RuntimeError('boom')
            return [{'kind':'wheel','name':'later','version':'1.0','filename':'later.whl',
                     'sha256':hashlib.sha256(b'later').hexdigest(),
                     'url':'https://files.pythonhosted.org/later.whl',
                     'requirements':[],'provides_extra':[]}]
        with tempfile.TemporaryDirectory() as tmp:
            candidate=self.make_pool(Path(tmp))
            with patch.object(pool,'_pip_worker_controls',return_value=(2,2)), \
                 patch.object(pool,'_native_resolve_registry',side_effect=resolve), \
                 self.assertRaisesRegex(RuntimeError,'required native pip closure a failed: boom'):
                pool.acquire_pip_groups(candidate,groups)

    def test_planning_failure_does_not_publish_unvalidated_sibling(self):
        target_env=fixture_target('3.10.14').as_dict()
        groups={name:{'target':target_env,'requirements':[name+'==1.0'],
                      'constraints':[],'no_deps':False,'required':True,
                      'tasks':['task-'+name],'steps':['install']}
                for name in ('alpha','beta')}
        ready=threading.Event()
        def resolve(_pool,_target,_reqs,_constraints,key,**_kwargs):
            if key=='beta':
                self.assertTrue(ready.wait(timeout=5))
                raise RuntimeError('planned sibling failure')
            ready.set()
            return [{'kind':'wheel','name':'alpha','version':'1.0',
                     'filename':'alpha-1.0-py3-none-any.whl',
                     'sha256':hashlib.sha256(b'alpha').hexdigest(),
                     'url':'https://files.pythonhosted.org/alpha.whl',
                     'requirements':[],'provides_extra':[]}]
        with tempfile.TemporaryDirectory() as tmp:
            candidate=self.make_pool(Path(tmp))
            try:
                with patch.object(pool,'_pip_worker_controls',return_value=(2,2)), \
                     patch.object(pool,'_native_resolve_registry',side_effect=resolve), \
                     self.assertRaisesRegex(RuntimeError,'planned sibling failure'):
                    pool.acquire_pip_groups(candidate,groups)
                self.assertFalse(list((Path(tmp)/'metadata').glob('pip-plan-*.json')))
            finally:
                candidate._pip_cache_context.cleanup()

    def test_cached_dependency_compatibility_prevents_pairwise_version_explosion(self):
        target=fixture_target('3.10.14')
        _,_,Version,_,_=pool._packaging_symbols()
        versions=range(1,41)
        def candidate(name,version):
            value=str(version)
            return {'kind':'wheel','name':name,'version':value,
                    'filename':f'{name}-{value}-py3-none-any.whl',
                    'item':{'url':f'https://files.pythonhosted.org/{name}-{value}.whl',
                            'digests':{'sha256':hashlib.sha256(f'{name}-{value}'.encode()).hexdigest()}}}
        universes={name:tuple((Version(str(v)),candidate(name,v)) for v in versions)
                   for name in ('awscli','boto3','botocore')}
        def release(name,_target,_cache=None,**_kwargs):return universes[name]
        def exact(name,version,_target,_cache=None):
            return tuple(row for row in universes[name] if row[0]==Version(version))
        metadata_probes=[]
        def metadata(_pool,item,_key,_target,_probe,_artifact,**_kwargs):
            metadata_probes.append((item['name'], item['version']))
            def compute():
                deps=(['botocore=='+item['version']] if item['name']=='awscli'
                      else ['botocore==1'] if item['name']=='boto3' else [])
                return {**item,'sha256':item['item']['digests']['sha256'],
                        'url':item['item']['url'],'requirements':deps,'provides_extra':[]}
            identity=pool._candidate_probe_identity(item,_target,False)
            return pool._memo_get_or_compute(_probe,identity,compute)
        with tempfile.TemporaryDirectory() as tmp:
            candidate_pool=self.make_pool(Path(tmp));output=io.StringIO()
            with patch.object(pool,'_registry_release_candidates',side_effect=release), \
                 patch.object(pool,'_registry_exact_release_candidate',side_effect=exact), \
                 patch.object(pool,'_candidate_release_metadata',side_effect=metadata), \
                 contextlib.redirect_stdout(output):
                result=pool._resolve_registry_plan(candidate_pool,target,
                    {'awscli>=1','boto3>=1'},(),'aws-pair-regression',materialize=False)
            chosen={row['name']:row['version'] for row in result}
            self.assertEqual(chosen['awscli'],'1')
            self.assertEqual(chosen['botocore'],'1')
            self.assertIn(chosen['boto3'],{str(v) for v in versions})
            summary=output.getvalue()
            import re
            self.assertIn('pubgrub decisions=', summary)
            decisions=int(re.search(r'decisions=(\d+)',summary).group(1))
            self.assertLess(decisions,len(versions)*len(universes),summary)
            self.assertLessEqual(len(metadata_probes),decisions,summary)

    def test_adaptive_prefetch_expands_as_resolvers_finish(self):
        activity=pool._ResolverActivity(8)
        for _ in range(8):activity.enter()
        self.assertEqual(activity.width(),1)
        for _ in range(4):activity.leave()
        self.assertEqual(activity.width(),2)
        for _ in range(3):activity.leave()
        self.assertEqual(activity.width(),8)
        activity.leave()

    def test_resolver_prefetches_candidate_metadata_concurrently(self):
        target=fixture_target('3.10.14')
        barrier=__import__('threading').Barrier(2)
        candidate_rows=[
            verified_registry_fixture('demo', '1.0'),
            verified_registry_fixture('demo', '2.0'),
        ]
        def versions(*_args,**_kwargs):return candidate_rows
        def metadata(_pool,item,_key,_target,_probe_cache,_artifact_cache,**_kwargs):
            barrier.wait(timeout=5)
            return {**item,'sha256':item['item']['digests']['sha256'],
                    'url':item['item']['url'],
                    'requirements':[],'provides_extra':[]}
        def materialize(_pool,records,_key,_target,_cache,**_kwargs):return records
        with tempfile.TemporaryDirectory() as tmp:
            candidate=self.make_pool(Path(tmp))
            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as executor, \
                 patch.object(pool,'_candidate_versions',side_effect=versions), \
                 patch.object(pool,'_candidate_release_metadata',side_effect=metadata), \
                 patch.object(pool,'_materialize_solution',side_effect=materialize):
                result=pool._resolve_registry_plan(
                    candidate,target,{'demo>=1'},(),'prefetch',
                    resolver_cache={'release_metadata':pool._SingleFlightCache(),
                                    'artifact_metadata':pool._SingleFlightCache(),
                                    'releases':pool._SingleFlightCache(),
                                    'preferred_versions':{},
                                    'metadata_prefetch':2,
                                    'metadata_executor':executor})
        self.assertEqual(len(result),1)

    def test_resolver_discovers_unresolved_domains_concurrently(self):
        target=fixture_target('3.10.14')
        barrier=__import__('threading').Barrier(2)
        def versions(_pool,name,*_args,**_kwargs):
            barrier.wait(timeout=5)
            return [verified_registry_fixture(name, '1.0')]
        def metadata(_pool,item,_key,_target,_probe_cache,_artifact_cache,**_kwargs):
            return {**item,'sha256':item['item']['digests']['sha256'],
                    'url':item['item']['url'],
                    'requirements':[],'provides_extra':[]}
        def materialize(_pool,records,_key,_target,_cache,**_kwargs):return records
        with tempfile.TemporaryDirectory() as tmp:
            candidate=self.make_pool(Path(tmp))
            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as executor, \
                 patch.object(pool,'_candidate_versions',side_effect=versions), \
                 patch.object(pool,'_candidate_release_metadata',side_effect=metadata), \
                 patch.object(pool,'_materialize_solution',side_effect=materialize):
                result=pool._resolve_registry_plan(
                    candidate,target,{'alpha==1.0','beta==1.0'},(),'domains',
                    resolver_cache={'release_metadata':pool._SingleFlightCache(),
                                    'artifact_metadata':pool._SingleFlightCache(),
                                    'releases':pool._SingleFlightCache(),
                                    'preferred_versions':{},
                                    'metadata_prefetch':1,
                                    'metadata_executor':executor})
        self.assertEqual({row['name'] for row in result},{'alpha','beta'})

    def test_singleton_domain_and_metadata_use_io_executor(self):
        target=fixture_target('3.10.14')
        threads=[]
        row=verified_registry_fixture('demo', '1.0')
        def versions(*_args,**_kwargs):
            threads.append(('domain',__import__('threading').current_thread().name))
            return [row]
        def metadata(_pool,item,_key,_target,_probe_cache,_artifact_cache,**_kwargs):
            threads.append(('metadata',__import__('threading').current_thread().name))
            return {**item,'sha256':item['item']['digests']['sha256'],
                    'url':item['item']['url'],
                    'requirements':[],'provides_extra':[]}
        with tempfile.TemporaryDirectory() as tmp:
            candidate=self.make_pool(Path(tmp))
            with concurrent.futures.ThreadPoolExecutor(max_workers=1,thread_name_prefix='fixture-io') as executor,                  patch.object(pool,'_candidate_versions',side_effect=versions),                  patch.object(pool,'_candidate_release_metadata',side_effect=metadata),                  patch.object(pool,'_materialize_solution',side_effect=lambda _pool,records,*_args,**_kwargs:records):
                result=pool._resolve_registry_plan(
                    candidate,target,{'demo==1.0'},(),'singleton',
                    resolver_cache={'release_metadata':pool._SingleFlightCache(),
                                    'artifact_metadata':pool._SingleFlightCache(),
                                    'releases':pool._SingleFlightCache(),
                                    'preferred_versions':{},
                                    'metadata_prefetch':1,
                                    'metadata_executor':executor})
        self.assertEqual(len(result),1)
        self.assertEqual([kind for kind,_name in threads],['domain','metadata'])
        self.assertTrue(all(name.startswith('fixture-io') for _kind,name in threads))

    def test_winning_artifacts_materialize_concurrently(self):
        target=fixture_target('3.10.14')
        barrier=__import__('threading').Barrier(2)
        records=[]
        for name in ('alpha','beta'):
            records.append({'kind':'wheel','name':name,'version':'1.0',
                            'filename':name+'-1.0-py3-none-any.whl',
                            'sha256':hashlib.sha256(name.encode()).hexdigest(),
                            'url':'https://files.pythonhosted.org/'+name+'.whl',
                            'requirements':[],'provides_extra':[]})
        def materialize(_pool,candidate,_key,_target,_cache):
            barrier.wait(timeout=5)
            return {'kind':candidate['kind'],'name':candidate['name'],'version':candidate['version'],
                    'filename':candidate['filename'],
                    'sha256':candidate['item']['digests']['sha256'],
                    'url':candidate['item']['url'],'requirements':[],'provides_extra':[]}
        with tempfile.TemporaryDirectory() as tmp:
            candidate_pool=self.make_pool(Path(tmp))
            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as executor,                  patch.object(pool,'_materialize_candidate_metadata',side_effect=materialize):
                result=pool._materialize_solution(
                    candidate_pool,records,'materialize',target,{},executor=executor)
        self.assertEqual([row['name'] for row in result],['alpha','beta'])


    def test_git_mirrors_bound_pack_work_by_cpu_affinity(self):
        barrier=__import__('threading').Barrier(2);calls=[];lock=__import__('threading').Lock()
        def mirror(_stage,repo,commits,*,label='git'):
            with lock:calls.append((repo,tuple(sorted(commits)),label))
            barrier.wait(timeout=5)
            return Path('/tmp')/(repo.replace('/','_')+'.git')
        repositories={'one/repo':{'a'*40},'two/repo':{'b'*40}}
        with patch.object(pool,'_acquisition_workers',return_value=8), \
             patch.object(pool.os,'sched_getaffinity',return_value={0,1}), \
             patch.object(pool,'mirror_commits',side_effect=mirror), \
             patch.object(pool,'ensure_version_refs',return_value={}):
            mirrors,refs=pool._acquire_git_mirrors(
                Path('/tmp'),repositories,freeze_version_refs=True)
        self.assertEqual(set(mirrors),set(repositories))
        self.assertEqual(refs,{repo:{} for repo in repositories})
        self.assertEqual(len(calls),2)

    def test_git_fetch_retries_quietly_inside_same_preparation(self):
        failure = subprocess.CompletedProcess(['git'], 128, stdout='',
            stderr='RPC failed; curl 92 HTTP/2 stream closed')
        success = subprocess.CompletedProcess(['git'], 0, stdout='', stderr='')
        with patch.object(pool, '_git_run_fetch', side_effect=[failure, success]) as runner, \
             patch.object(pool, '_git_clear_failed_fetch_locks'), \
             patch.object(pool.time, 'sleep') as sleeper:
            pool._git_fetch(Path('/tmp/mirror.git'), 'modin-project/modin', ['a'*40])
        self.assertEqual(runner.call_count, 2)
        sleeper.assert_called_once_with(1)
        command = runner.call_args_list[0].args[0]
        self.assertNotIn('--quiet', command)
        self.assertIn('--progress', command)
        self.assertIn('--no-recurse-submodules', command)
        self.assertIn('--no-auto-maintenance', command)
        self.assertIn('--no-tags', command)
        self.assertEqual(runner.call_args_list[0].kwargs['repo'], 'modin-project/modin')

    def test_git_fetch_independent_attempt_deadlines_allow_all_retries(self):
        controls = tomllib.loads((ROOT / 'config/preparation.toml').read_text())['acquisition']
        self.assertNotIn('git_fetch_total_timeout_seconds', controls)
        attempt_budget = controls['git_fetch_attempt_timeout_seconds']
        attempts = controls['git_fetch_attempts']
        elapsed = [0.0]
        requested = []

        def failing_fetch(*args, timeout, **kwargs):
            requested.append(timeout)
            elapsed[0] += timeout
            raise subprocess.TimeoutExpired(args[0], timeout)

        def advance_backoff(delay):
            elapsed[0] += delay

        with patch.object(pool, '_git_run_fetch', side_effect=failing_fetch), \
             patch.object(pool, '_git_clear_failed_fetch_locks'), \
             patch.object(pool.time, 'monotonic', side_effect=lambda: elapsed[0]), \
             patch.object(pool.time, 'sleep', side_effect=advance_backoff):
            with self.assertRaisesRegex(RuntimeError, 'Git fetch failed after ' + str(attempts)):
                pool._git_fetch(Path('/tmp/mirror.git'), 'modin-project/modin', ['a'*40])
        self.assertEqual(len(requested), attempts)
        self.assertTrue(all(value == attempt_budget for value in requested))
        self.assertEqual(elapsed[0], attempts * attempt_budget
                         + sum(controls['git_fetch_retry_backoff_seconds']))

    def test_git_fetch_rejects_attempt_deadline_longer_than_versioned_budget(self):
        controls = tomllib.loads((ROOT / 'config/preparation.toml').read_text())['acquisition']
        with self.assertRaisesRegex(ValueError, 'deadline exceeds versioned subprocess budget'):
            pool._git_fetch(Path('/tmp/mirror.git'), 'modin-project/modin', ['a'*40],
                            timeout=controls['git_fetch_attempt_timeout_seconds'] + 1)

    def test_one_hour_subprocess_deadlines_are_absent_from_runtime(self):
        for relative in ('scripts/superbench_pool.py', 'scripts/build_local_templates.py'):
            with self.subTest(path=relative):
                self.assertNotRegex((ROOT / relative).read_text(), r'timeout\s*=\s*3600\b')

    def test_git_fetch_exhaustion_reports_bounded_stderr(self):
        attempts = pool._git_acquisition_controls()['git_fetch_attempts']
        failure = subprocess.CompletedProcess(['git'], 128, stdout='', stderr='fatal: ' + ('x'*5000))
        with patch.object(pool, '_git_run_fetch', return_value=failure) as runner, \
             patch.object(pool, '_git_clear_failed_fetch_locks'), \
             patch.object(pool.time, 'sleep'):
            with self.assertRaisesRegex(RuntimeError,
                    'Git fetch failed after ' + str(attempts) + ' attempts for modin-project/modin') as raised:
                pool._git_fetch(Path('/tmp/mirror.git'), 'modin-project/modin', ['a'*40])
        self.assertEqual(runner.call_count, attempts)
        self.assertLess(len(str(raised.exception)), 800)

    def test_same_filename_different_bytes_are_separate_cas_objects(self):
        with tempfile.TemporaryDirectory() as tmp:
            candidate=self.make_pool(Path(tmp));first=Path(tmp)/'one.whl';second=Path(tmp)/'two.whl'
            first.write_bytes(b'one');second.write_bytes(b'two')
            one=candidate.put(first,'python','one');two=candidate.put(second,'python','two')
            self.assertNotEqual(one,two)
            self.assertTrue((candidate.objects/one[:2]/one).is_file())
            self.assertTrue((candidate.objects/two[:2]/two).is_file())

    def test_required_network_acquisition_is_never_issue_accumulation(self):
        source=(ROOT/'scripts/superbench_pool.py').read_text()
        self.assertNotIn("pool.issue('pip:'",source);self.assertNotIn("pool.issue('APT'",source)
        self.assertNotIn("pool.issue('npm-global'",source)
        self.assertIn("raise RuntimeError('required VCS closure failed",source)
        self.assertIn('PIP_ARTIFACT_MODEL',source)


class TestResolverConcurrency(unittest.TestCase):
    def test_single_flight_computes_one_value_for_concurrent_waiters(self):
        memo=pool._SingleFlightCache()
        gate=__import__('threading').Barrier(4)
        calls=[];lock=__import__('threading').Lock()
        def worker():
            gate.wait(timeout=5)
            return memo.get_or_compute('shared',produce)
        def produce():
            with lock:calls.append('produce')
            __import__('time').sleep(0.02)
            return 'value'
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as executor:
            results=list(executor.map(lambda _index:worker(),range(4)))
        self.assertEqual(results,['value']*4)
        self.assertEqual(calls,['produce'])



class TestTemporaryDnsFailureRetries(unittest.TestCase):
    def test_direct_eai_again_is_retried_through_https_metadata_transport(self):
        url = 'https://pypi.org/pypi/dns-retry-fixture/json'
        transient = pool.socket.gaierror(pool.socket.EAI_AGAIN, 'temporary DNS failure')
        with patch.object(pool, '_read_expected_https_once',
                          side_effect=[transient, b'{"name":"dns-retry-fixture"}']) as reader, \
             patch.object(pool, '_network_slots', return_value=threading.BoundedSemaphore(pool._acquisition_workers())), \
             patch.object(pool.time, 'sleep') as sleeper:
            response = pool._read_https(url, timeout=90, limit=1024,
                                        user_agent='test', expected_host='pypi.org')
        self.assertEqual(response, b'{"name":"dns-retry-fixture"}')
        self.assertEqual(reader.call_count, 2)
        sleeper.assert_called_once_with(pool._network_retries()[1][0])

    def test_permanent_dns_error_fails_without_retry_direct_and_wrapped(self):
        url = 'https://pypi.org/pypi/dns-noname-fixture/json'
        for exception in (
            pool.socket.gaierror(pool.socket.EAI_NONAME, 'name does not exist'),
            pool.urllib.error.URLError(
                pool.socket.gaierror(pool.socket.EAI_NONAME, 'name does not exist')),
        ):
            with self.subTest(exception=type(exception).__name__), \
                 patch.object(pool, '_read_expected_https_once', side_effect=exception) as reader, \
                 patch.object(pool, '_network_slots', return_value=threading.BoundedSemaphore(pool._acquisition_workers())), \
                 patch.object(pool.time, 'sleep') as sleeper, \
                 self.assertRaises(type(exception)):
                pool._read_https(url, timeout=90, limit=1024,
                                 user_agent='test', expected_host='pypi.org')
            self.assertEqual(reader.call_count, 1)
            sleeper.assert_not_called()

    def test_wrapped_transient_dns_error_uses_same_retry_budget(self):
        url = 'https://pypi.org/pypi/dns-wrapped-fixture/json'
        failure = pool.urllib.error.URLError(
            pool.socket.gaierror(pool.socket.EAI_AGAIN, 'temporary DNS failure'))
        with patch.object(pool, '_read_expected_https_once',
                          side_effect=[failure, b'{}']) as reader, \
             patch.object(pool, '_network_slots', return_value=threading.BoundedSemaphore(pool._acquisition_workers())), \
             patch.object(pool.time, 'sleep') as sleeper:
            self.assertEqual(pool._read_https(url, timeout=90, limit=1024,
                             user_agent='test', expected_host='pypi.org'), b'{}')
        self.assertEqual(reader.call_count, 2)
        sleeper.assert_called_once_with(pool._network_retries()[1][0])

    def test_transient_dns_failure_stops_at_configured_retry_budget(self):
        url = 'https://pypi.org/pypi/dns-budget-fixture/json'
        failure = pool.socket.gaierror(pool.socket.EAI_AGAIN, 'temporary DNS failure')
        with patch.object(pool, '_read_expected_https_once', side_effect=failure) as reader, \
             patch.object(pool, '_network_slots', return_value=threading.BoundedSemaphore(pool._acquisition_workers())), \
             patch.object(pool.time, 'sleep') as sleeper, \
             self.assertRaises(pool.socket.gaierror):
            pool._read_https(url, timeout=90, limit=1024,
                             user_agent='test', expected_host='pypi.org')
        self.assertEqual(reader.call_count, pool._network_retries()[0])
        self.assertEqual(sleeper.call_args_list,
                         [((delay,), {}) for delay in pool._network_retries()[1]])


class TestNetworkRetries(unittest.TestCase):
    class Response:
        def __init__(self, url, events, headers=None):
            self.url = url
            self.events = list(events)
            self.headers = headers or {}
            self.status = 206 if "Content-Range" in self.headers else 200

        def __enter__(self): return self
        def __exit__(self, *args): return False

        def read(self, _size):
            if not self.events: return b''
            item = self.events.pop(0)
            if isinstance(item, BaseException): raise item
            return item

    def test_midstream_timeout_resumes_persisted_partial_with_exact_range(self):
        url = 'https://repo.example.test/pkg.conda'
        payload = b'complete artifact'
        expected = hashlib.sha256(payload).hexdigest()
        prefix = payload[:7]
        first = self.Response(url, [prefix, TimeoutError('read timed out')],
                              {'Content-Length': str(len(payload))})
        second = self.Response(url, [payload[len(prefix):], b''],
                               {'Content-Length': str(len(payload) - len(prefix)),
                                'Content-Range': f'bytes {len(prefix)}-{len(payload)-1}/{len(payload)}'})
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'artifact'
            log = io.StringIO()
            with patch.object(pool, '_open_https', side_effect=[first, second]) as opener, \
                 patch.object(pool.time, 'sleep') as sleeper, \
                 contextlib.redirect_stderr(log):
                actual = pool.fetch(url, path, sha=expected)
            self.assertEqual(actual, expected)
            self.assertEqual(path.read_bytes(), payload)
            self.assertEqual(opener.call_count, 2)
            sleeper.assert_called_once_with(1)
            self.assertIn('network retry 2/5 in 1s after TimeoutError', log.getvalue())

    def test_resume_rejects_wrong_content_range_without_discarding_prefix(self):
        url = 'https://repo.example.test/pkg.conda'
        payload = b'exact verified bytes'
        prefix = payload[:8]
        first = self.Response(url, [prefix, TimeoutError('interrupted read')],
                              {'Content-Length': str(len(payload))})
        incorrect = self.Response(url, [payload[len(prefix):], b''],
                                  {'Content-Range': f'bytes {len(prefix) + 1}-{len(payload)-1}/{len(payload)}',
                                   'Content-Length': str(len(payload) - len(prefix))})
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'artifact'
            with patch.object(pool, '_open_https', side_effect=[first, incorrect]) as opener, \
                 patch.object(pool.time, 'sleep') as sleeper, \
                 self.assertRaisesRegex(RuntimeError, 'range differs from retained prefix'):
                pool.fetch(url, path, sha=hashlib.sha256(payload).hexdigest())
            self.assertEqual(path.read_bytes(), prefix)
            self.assertEqual(opener.call_count, 2)
            sleeper.assert_called_once_with(1)

    def test_expected_https_metadata_reuses_one_connection_per_thread(self):
        class Response:
            status=200;reason='OK';headers={'Content-Length':'2'}
            def getheader(self,name,default=''):return self.headers.get(name,default)
            def read(self,*_args):return b'{}'
        class Connection:
            def __init__(self,*_args,**_kwargs):self.sock=None;self.requests=[]
            def request(self,*args,**kwargs):self.requests.append((args,kwargs))
            def getresponse(self):return Response()
            def close(self):pass
        pool._HTTPS_CONNECTIONS.connections={}
        with patch.object(pool.http.client,'HTTPSConnection',side_effect=Connection) as factory:
            self.assertEqual(pool._read_expected_https_once(
                'https://pypi.org/pypi/a/json',timeout=10,limit=1024,
                user_agent='test',expected_host='pypi.org'),b'{}')
            self.assertEqual(pool._read_expected_https_once(
                'https://pypi.org/pypi/b/json',timeout=10,limit=1024,
                user_agent='test',expected_host='pypi.org'),b'{}')
        self.assertEqual(factory.call_count,1)

    def test_expected_https_metadata_requests_and_decodes_gzip(self):
        import gzip
        payload=b'{"name":"demo","values":['+b'1,'*256+b'0]}'
        encoded=gzip.compress(payload)
        class Response:
            status=200;reason='OK'
            def __init__(self):
                self.headers={'Content-Length':str(len(encoded)),'Content-Encoding':'gzip'}
                self._stream=io.BytesIO(encoded)
            def getheader(self,name,default=''):return self.headers.get(name,default)
            def read(self,*args):return self._stream.read(*args)
        class Connection:
            def __init__(self,*_args,**_kwargs):self.sock=None;self.headers=None
            def request(self,_method,_path,headers=None):self.headers=headers
            def getresponse(self):return Response()
            def close(self):pass
        connection=Connection()
        pool._HTTPS_CONNECTIONS.connections={}
        with patch.object(pool.http.client,'HTTPSConnection',return_value=connection):
            raw=pool._read_expected_https_once(
                'https://pypi.org/pypi/demo/json',timeout=10,limit=len(payload),
                user_agent='test',expected_host='pypi.org')
        self.assertEqual(raw,payload)
        self.assertEqual(connection.headers['Accept-Encoding'],'gzip')

    def test_metadata_size_rejection_does_not_drain_unbounded_body(self):
        class Response:
            headers={'Content-Length':'4096','Content-Encoding':'identity'}
            def getheader(self,name,default=''):return self.headers.get(name,default)
            def read(self,*_args):raise AssertionError('oversized body must not be drained')
        with self.assertRaisesRegex(RuntimeError,'exceeds limit'):
            pool._read_metadata_response(Response(),1024)

    def test_corrupt_gzip_metadata_is_retried(self):
        url='https://pypi.org/pypi/retry-gzip-fixture/json'
        with patch.object(pool,'_read_expected_https_once',
                          side_effect=[pool.MetadataDecodeError('truncated'),b'{"ok":true}']) as reader,              patch.object(pool.time,'sleep') as sleeper:
            self.assertEqual(pool._pypi_json(url),{'ok':True})
        self.assertEqual(reader.call_count,2)
        sleeper.assert_called_once_with(1)


    def test_retryable_http_503_is_retried_for_metadata(self):
        url = 'https://pypi.org/pypi/demo/json'
        failure = pool.urllib.error.HTTPError(url, 503, 'service unavailable', {}, None)
        with patch.object(pool,'_read_expected_https_once',
                          side_effect=[failure,b'{"name":"demo"}']) as reader, \
             patch.object(pool.time, 'sleep') as sleeper:
            self.assertEqual(pool._pypi_json(url), {'name': 'demo'})
        self.assertEqual(reader.call_count, 2)
        sleeper.assert_called_once_with(1)

    def test_nonretryable_http_404_fails_immediately(self):
        url = 'https://pypi.org/pypi/missing/json'
        failure = pool.urllib.error.HTTPError(url, 404, 'missing', {}, None)
        with patch.object(pool,'_read_expected_https_once',side_effect=failure) as reader, \
             patch.object(pool.time, 'sleep') as sleeper, \
             self.assertRaises(pool.urllib.error.HTTPError):
            pool._pypi_json(url)
        self.assertEqual(reader.call_count, 1)
        sleeper.assert_not_called()

    def test_network_retry_budget_is_bounded(self):
        attempts, backoffs = pool._network_retries()
        limit = pool._operation_timeout()
        clock = 0
        budgets = []

        def advance(seconds):
            nonlocal clock
            clock += seconds

        def transfer():
            budgets.append(pool._network_remaining())
            advance(limit)
            pool._network_remaining()

        with patch.object(pool.time, 'monotonic', side_effect=lambda: clock), \
             patch.object(pool.time, 'sleep', side_effect=advance), \
             self.assertRaises(TimeoutError):
            pool._network_retry('fixture', transfer)
        self.assertEqual(budgets, [limit] * attempts)
        self.assertEqual(clock, limit * attempts + sum(backoffs))

    def test_network_slot_wait_precedes_the_attempt_budget(self):
        limit = pool._operation_timeout()
        clock = 0

        @contextlib.contextmanager
        def slot():
            nonlocal clock
            clock += limit + 1
            yield

        with patch.object(pool, '_network_slots', side_effect=slot), \
             patch.object(pool.time, 'monotonic', side_effect=lambda: clock):
            self.assertEqual(pool._network_retry('fixture', pool._network_remaining), limit)

    def test_monotonic_attempt_interrupts_a_continuously_trickling_body(self):
        disconnected = threading.Event()
        reader, writer = pool.socket.socketpair()
        with reader, writer:
            def trickle():
                try:
                    writer.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 1024\r\n\r\n')
                    while not disconnected.wait(0.01):
                        writer.sendall(b'x')
                except BrokenPipeError:
                    disconnected.set()

            sender = threading.Thread(target=trickle)
            sender.start()
            try:
                reader.settimeout(3)
                with patch.object(pool, '_operation_timeout', return_value=0.2), \
                     self.assertRaisesRegex(TimeoutError, 'attempt exceeded'):
                    with pool._network_deadline() as attempt:
                        attempt.watch(reader)
                        with pool.http.client.HTTPResponse(reader) as response:
                            response.begin()
                            pool._read_metadata_response(response, 1024)
                self.assertTrue(disconnected.wait(1))
            finally:
                disconnected.set()
                sender.join()

    def test_dns_timeout_reaps_the_resolver_process(self):
        with tempfile.TemporaryDirectory() as folder:
            recorded_pid = Path(folder) / 'resolver-pid'
            program = ("import os,time\nfrom pathlib import Path\n"
                       f"Path({str(recorded_pid)!r}).write_text(str(os.getpid()))\n"
                       "time.sleep(30)")
            with patch.object(pool, '_RESOLVE_HTTPS_ADDRESS', program), \
                 patch.object(pool, '_operation_timeout', return_value=0.5), \
                 self.assertRaises(TimeoutError):
                with pool._network_deadline():
                    pool._network_connect(('fixture.invalid', 443), 30, None)
            pid = int(recorded_pid.read_text())
            self.assertFalse(Path('/proc', str(pid)).exists())

    def test_checksum_mismatch_retries_from_zero_and_discards_bad_bytes(self):
        url = 'https://repo.example.test/pkg.conda'
        good = b'good bytes'
        expected = hashlib.sha256(good).hexdigest()
        first = self.Response(url, [b'bad bytes', b''])
        second = self.Response(url, [good, b''])
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'artifact'
            log = io.StringIO()
            with patch.object(pool, '_open_https', side_effect=[first, second]) as opener, \
                 patch.object(pool.time, 'sleep') as sleeper, \
                 contextlib.redirect_stderr(log):
                actual = pool.fetch(url, path, sha=expected)
            self.assertEqual(actual, expected)
            self.assertEqual(path.read_bytes(), good)
            self.assertEqual(opener.call_count, 2)
            sleeper.assert_called_once_with(1)
            self.assertIn('network retry 2/5 in 1s after DownloadIntegrityError', log.getvalue())

    def test_checksum_mismatch_retry_budget_is_bounded(self):
        url = 'https://repo.example.test/pkg.conda'
        expected = hashlib.sha256(b'good bytes').hexdigest()
        responses = [self.Response(url, [b'bad bytes', b'']) for _ in range(pool._network_retries()[0])]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'artifact'
            with patch.object(pool, '_open_https', side_effect=responses) as opener, \
                 patch.object(pool.time, 'sleep') as sleeper, \
                 self.assertRaisesRegex(pool.DownloadIntegrityError, 'sha256 mismatch'):
                pool.fetch(url, path, sha=expected)
            self.assertEqual(opener.call_count, pool._network_retries()[0])
            self.assertEqual(sleeper.call_count, pool._network_retries()[0] - 1)
            self.assertFalse(path.exists())


class TestDeduplication(unittest.TestCase):
    def test_concurrent_same_url_is_downloaded_once(self):
        with tempfile.TemporaryDirectory() as tmp:
            acquired=pool.Pool(Path(tmp))
            payload=b'concurrent immutable payload'
            sha=hashlib.sha256(payload).hexdigest()
            calls=[];lock=__import__('threading').Lock();gate=__import__('threading').Barrier(2)
            def network(url,path,*,sha=None,sri=None,limit=2**37,integrity_digests=None):
                with lock:calls.append(url)
                Path(path).write_bytes(payload)
                return hashlib.sha256(payload).hexdigest()
            def work(identity):
                gate.wait(timeout=5)
                return acquired.download('https://example.test/shared','python',identity,sha=sha)
            with patch.object(pool,'fetch',side_effect=network), \
                 concurrent.futures.ThreadPoolExecutor(max_workers=2) as executor:
                results=list(executor.map(work,('one','two')))
            self.assertEqual(results,[sha,sha])
            self.assertEqual(calls,['https://example.test/shared'])
            self.assertEqual(set(acquired.provenance['python']),{'one','two'})

    def test_npm_sri_closure_uses_versioned_parallel_io_capacity(self):
        urls={
            'https://registry.npmjs.org/a/-/a-1.0.0.tgz':'sha512-a',
            'https://registry.npmjs.org/b/-/b-1.0.0.tgz':'sha512-b',
        }
        barrier=__import__('threading').Barrier(2)
        active=[];lock=__import__('threading').Lock()
        with tempfile.TemporaryDirectory() as tmp:
            candidate=pool.Pool(Path(tmp))
            def download(url,category,identity,*,sha=None,sri=None):
                with lock:active.append((url,category,identity,sri))
                barrier.wait(timeout=5)
                return hashlib.sha256(url.encode()).hexdigest()
            with patch.object(candidate,'download',side_effect=download), \
                 patch.object(pool,'_acquisition_workers',return_value=2):
                result=pool._download_sri_closure(candidate,urls,'npm')
        self.assertEqual(set(result),set(urls))
        self.assertEqual(len(active),2)
        self.assertTrue(all(category=='npm' and identity==url for url,category,identity,_sri in active))

    def test_sha_and_url_share_one_download(self):
        with tempfile.TemporaryDirectory() as tmp:
            acquired = pool.Pool(Path(tmp))
            data = b'one identical upstream file\n'
            sha = hashlib.sha256(data).hexdigest()
            calls = []
            def network(url, path, *, sha=None, sri=None, limit=2**37, integrity_digests=None):
                calls.append(url)
                Path(path).write_bytes(data)
                if integrity_digests is not None:
                    import hashlib as h
                    integrity_digests.update({'sha384': h.sha384(data).digest(), 'sha512': h.sha512(data).digest()})
                return hashlib.sha256(data).hexdigest()
            with patch.object(pool, 'fetch', side_effect=network):
                acquired.download('https://example.test/one', 'python', 'task-a', sha=sha)
                acquired.download('https://example.test/one', 'python', 'task-b', sha=sha)
                acquired.download('https://example.test/two', 'python', 'task-c', sha=sha)
            self.assertEqual(calls, ['https://example.test/one'])
            self.assertEqual(len(acquired.links), 1)
            self.assertEqual(set(acquired.provenance['python']), {'task-a','task-b','task-c'})


class TestVerifiedPoolResume(unittest.TestCase):
    def test_cas_reuse_is_hardlinked_verified_and_no_network(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);old=root/'old';new=root/'fresh'
            (old/'objects'/'sha256').mkdir(parents=True)
            (old/'STAGING').write_text('legacy stage')
            data=b'locked conda payload';sha=hashlib.sha256(data).hexdigest()
            obj=old/'objects'/'sha256'/sha[:2]/sha
            obj.parent.mkdir();obj.write_bytes(data)
            (old/'downloads').mkdir()
            raw=old/'downloads'/hashlib.sha256(b'https://example.test/pkg').hexdigest()
            os.link(obj,raw)
            new.mkdir()
            for name in ('objects','downloads'):(new/name).mkdir()
            verified=pool.salvage_verified_stage(old,new)
            self.assertEqual(verified,{sha})
            copy=new/'objects'/'sha256'/sha[:2]/sha
            self.assertTrue(obj.samefile(copy))
            candidate=pool.Pool(new);candidate.verified_objects.update(verified)
            with patch.object(pool,'fetch',side_effect=AssertionError('network forbidden')):
                self.assertEqual(candidate.download('https://example.test/pkg','conda','env',sha=sha),sha)

    def test_interrupted_git_mirrors_drop_stale_locks_but_keep_verified_commits(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);old=root/'old';new=root/'new';work=root/'work'
            old.mkdir();new.mkdir()
            (old/'STAGING').write_text('interrupted')

            def git(*argv):
                return subprocess.run(['git',*map(str,argv)],check=True,
                                      capture_output=True,text=True).stdout.strip()

            git('init','--quiet',work)
            (work/'source.txt').write_text('verified source tree\n')
            git('-C',work,'add','source.txt')
            git('-C',work,'-c','user.name=Fixture',
                '-c','user.email=fixture@example.invalid',
                'commit','--quiet','-m','pinned source')
            commit=git('-C',work,'rev-parse','HEAD')
            self.assertRegex(commit,r'^[0-9a-f]{40}$')
            locks=('shallow.lock','packed-refs.lock',
                   'refs/heads/gpttrace-pinned-'+commit+'.lock',
                   'objects/pack/multi-pack-index.lock')
            for kind in ('git','git-extra'):
                mirror=old/kind/'fixture_example.git'
                mirror.parent.mkdir()
                git('clone','--quiet','--bare',work,mirror)
                for name in locks:
                    path=mirror/name
                    path.parent.mkdir(parents=True,exist_ok=True)
                    path.write_bytes(b'interrupted Git transaction')

            self.assertEqual(pool.salvage_verified_stage(old,new),set())
            for kind in ('git','git-extra'):
                source=old/kind/'fixture_example.git'
                recovered=new/kind/'fixture_example.git'
                for name in locks:
                    self.assertTrue((source/name).is_file())
                    self.assertFalse((recovered/name).exists())
                self.assertTrue((recovered/'config').is_file())
                with patch.object(pool,'_git_fetch',side_effect=AssertionError(
                        'verified commit must not need another network transfer')):
                    self.assertEqual(
                        pool.mirror_commits(new,'fixture/example',{commit},label=kind),
                        recovered)
                self.assertIsNone(pool._git_tree_closure_issue(recovered,{commit}))
                self.assertEqual(git('--git-dir',recovered,'rev-parse',
                                     'refs/heads/gpttrace-pinned-'+commit),commit)

    def test_corrupt_old_object_is_not_reused(self):
        with tempfile.TemporaryDirectory() as tmp:
            old=Path(tmp)/'old';new=Path(tmp)/'new'
            (old/'objects'/'sha256').mkdir(parents=True)
            (old/'STAGING').write_text('legacy')
            sha='a'*64
            item=old/'objects'/'sha256'/sha[:2]/sha
            item.parent.mkdir();item.write_bytes(b'corrupt')
            new.mkdir();(new/'objects').mkdir()
            self.assertEqual(pool.salvage_verified_stage(old,new),set())
            self.assertFalse((new/'objects'/'sha256'/sha[:2]/sha).exists())
            self.assertEqual(item.read_bytes(),b'corrupt')

    def test_retained_partial_or_unpinned_download_is_discarded(self):
        with tempfile.TemporaryDirectory() as tmp:
            stage=Path(tmp);artifact=pool.Pool(stage)
            url='https://example.test/unpinned';raw=stage/'downloads'/hashlib.sha256(url.encode()).hexdigest()
            raw.parent.mkdir(exist_ok=True);raw.write_bytes(b'partial')
            full=b'complete';calls=[]
            def fake_fetch(u,p,*,sha=None,sri=None,limit=2**37,integrity_digests=None):
                calls.append(u);Path(p).write_bytes(full);return hashlib.sha256(full).hexdigest()
            with patch.object(pool,'fetch',side_effect=fake_fetch):
                artifact.download(url,'test','identity')
            self.assertEqual(calls,[url]);self.assertEqual(raw.read_bytes(),full)

    def test_git_mirror_with_exact_pinned_commit_avoids_network(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);repo='test/example';commit='a'*40
            folder=root/'git'/'test_example.git'
            folder.mkdir(parents=True)
            def command(argv,*,cwd=None,capture=False,env=None,timeout=None):
                if 'rev-parse' in argv:return 'true'
                if 'cat-file' in argv:return ''
                if 'update-ref' in argv:return None
                raise AssertionError('network or git init forbidden: '+repr(argv))
            with patch.object(pool,'invoke',side_effect=command),patch.object(
                    pool.subprocess,'run',return_value=type('Result',(),{'returncode':0})()):
                self.assertEqual(pool.mirror_commits(root,repo,{commit}),folder)

    def test_broker_selects_only_a_quiescent_matching_legacy_stage(self):
        from types import SimpleNamespace
        from workstation_broker import preparation
        select = preparation.retained_dependency_stage
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);poolroot=root/'pool';poolroot.mkdir()
            legacy=poolroot/'incoming';legacy.mkdir(mode=0o700)
            (legacy/'STAGING').write_text('legacy')
            reusable='a'*64
            obj=legacy/'objects'/'sha256'/reusable[:2]/reusable
            obj.parent.mkdir(parents=True);obj.write_bytes(b'reusable')
            jobs=root/'preparations';jobs.mkdir()
            operation='1'*64;(jobs/operation).mkdir()
            previous={'phase':'interrupted','compatibility':{
                'fetch_kind':'download-only-pool-v4','pool_schema':4,'platform':'linux-x86_64',
                'pins':{'same':True},'conda_lock_sha256':'c'*64,'fetcher_sha256':'a'*64},
                'operation_id':operation,'attempt':1,'result':None}
            active={'compatibility':{**previous['compatibility'],'pins':{'same':False},
                                     'fetcher_sha256':'b'*64}}
            class Manager:
                root=jobs
                def _read(self,op):return previous
                def _containers(self,state):return []
            with patch.object(preparation.JobScope, 'members', return_value=[]):
                account=SimpleNamespace(pw_uid=os.getuid())
                self.assertEqual(select(Manager(),poolroot,active,account),legacy)
                previous['phase']='running'
                self.assertIsNone(select(Manager(),poolroot,active,account))
                previous['phase']='interrupted'
                active['compatibility']['pool_schema']=5
                self.assertIsNone(select(Manager(),poolroot,active,account))

    def test_retained_symlink_is_rejected_without_modification(self):
        with tempfile.TemporaryDirectory() as tmp:
            old=Path(tmp)/'old';new=Path(tmp)/'new'
            old.mkdir();new.mkdir();(old/'STAGING').write_text('legacy')
            (old/'bad').symlink_to('/etc')
            with self.assertRaisesRegex(RuntimeError,'unsafe retained'):
                pool.salvage_verified_stage(old,new)
            self.assertTrue((old/'bad').is_symlink())


class TestPublicationRecovery(unittest.TestCase):
    def test_published_verified_pool_is_reconciled_without_artifact_rehash_or_retry(self):
        import ast
        import hashlib
        import types
        source = (ROOT / 'apps/workstation-broker/src/workstation_broker/preparation.py').read_text()
        tree = ast.parse(source)
        cls = next(node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == 'PreparationManager')
        method = next(node for node in cls.body if isinstance(node, ast.FunctionDef) and node.name == '_reconcile')
        dependencies = [node for node in tree.body if isinstance(node, ast.FunctionDef)
                        and node.name in {'verify_published_inventory', '_retired_pool', 'identifier'}]
        self.assertEqual({node.name for node in dependencies},
                         {'verify_published_inventory', '_retired_pool', 'identifier'})
        class Scope:
            @staticmethod
            def members(state): return []
            @staticmethod
            def close(state): return state
        namespace = {'JobScope': Scope, 'TERMINAL': {'ready','failed','canceled','interrupted'},
                     'RuntimeError': RuntimeError, 'Path': Path, 'json': json, 'hashlib': hashlib,
                     'safe': lambda path, **kwargs: Path(path), 'SHA': pool.SHA}
        exec(compile(ast.fix_missing_locations(ast.Module(body=[*dependencies, method], type_ignores=[])),
                     str(ROOT / 'apps/workstation-broker/src/workstation_broker/preparation.py'), 'exec'), namespace)
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp) / 'golden.qcow2'; base.write_bytes(b'unrelated')
            ready = base.parent / 'dependency-pool' / 'ready'; ready.mkdir(parents=True)
            operation = '7' * 64
            contract=json.loads((ROOT/'apps/runner/src/gpt_trace_runner/superbench/adapters/swe_gym/contract.json').read_bytes())
            coverage={'tasks':len(contract['tasks']),'repos':len({row['repo'] for row in contract['tasks'].values()}),
                      'conda_recipes':len(contract['environments'])}
            record = {'operation_id': operation, 'complete': True,
                      'kind': 'download-only-pool', **coverage}
            (ready/'inventory.json').write_text(json.dumps(record))
            expected = {'kind':'download-only-pool','complete':True,
                        'pool_directory':str(ready),**coverage,'runtime_integrated':True,
                        'prepared_setups':True,'generation':'8'*64,
                        'manifest_sha256': hashlib.sha256((ready/'inventory.json').read_bytes()).hexdigest()}
            state = {'phase':'interrupted','operation_id':operation,
                     'publication_verified':expected, 'error':'worker died after rename'}
            class FakeManager:
                def __init__(self): self.base=base; self.saved=[]
                def _reap(self): pass
                def _containers(self, *_): return []
                def _write(self, value): self.saved.append(value)
                def slot_busy(self): return False
            manager = FakeManager()
            recovered = namespace['_reconcile'](manager, state)
            self.assertEqual(recovered['phase'], 'ready')
            self.assertEqual(recovered['result'], expected)
            self.assertEqual(len(manager.saved), 1)

    def test_unverified_published_pool_is_not_automatically_accepted(self):
        source = (ROOT / 'apps/workstation-broker/src/workstation_broker/preparation.py').read_text()
        self.assertIn('publication_verified', source)
        self.assertIn("inventory.get('operation_id')", source)
        self.assertIn('actual_files != expected | {"inventory.json"}', source)


class TestPinnedRealWorldRegressions(unittest.TestCase):
    def test_hydra_file_backed_install_requires_without_execution(self):
        # Matches actual hydra 94bbaaad setup.py metadata source syntax.
        setup = ("""from setuptools import setup
import pathlib
import pkg_resources
with pathlib.Path("requirements/requirements.txt").open() as requirements_txt:
    install_requires = [str(requirement) for requirement in pkg_resources.parse_requirements(requirements_txt)]
setup(install_requires=install_requires)
""")
        data = {'requirements/requirements.txt':'omegaconf>=2.0\nantlr4-python3-runtime==4.8\n'}
        deps, remote, issues = pool.setup_requirements_from_sources(setup,
            lambda name, required=False:data[name])
        self.assertEqual(issues, [])
        self.assertEqual(remote, set())
        self.assertEqual(deps, {'omegaconf>=2.0','antlr4-python3-runtime==4.8'})

    def test_conan_file_backed_install_requires_without_execution(self):
        # Matches actual conan 345be91 setup.py metadata source syntax.
        setup = ("""from setuptools import setup
project_requirements = get_requires("conans/requirements.txt")
project_requirements.extend(get_requires("conans/requirements_server.txt"))
setup(install_requires=project_requirements)
""")
        data = {'conans/requirements.txt':'requests>=2\n',
                'conans/requirements_server.txt':'bottle==0.12\n',
                'conans/requirements_dev.txt':'pytest>=6\n'}
        deps, remote, issues = pool.setup_requirements_from_sources(setup,
            lambda name, required=False:data[name], extras={'dev'})
        self.assertTrue(issues)
        self.assertEqual(remote, set())
        self.assertEqual(deps, {'requests>=2','bottle==0.12'})

    def test_conan_legacy_single_runtime_file_without_execution(self):
        # Matches the older Conan layout used by eight pinned SWE-Gym commits.
        setup = ("""from setuptools import setup
project_requirements = get_requires('conans/requirements.txt')
dev_requirements = get_requires('conans/requirements_dev.txt')
setup(install_requires = project_requirements,
      extras_require={'dev': dev_requirements, 'test': dev_requirements})
""")
        data = {'conans/requirements.txt':'requests>=2\nurllib3<2\n',
                'conans/requirements_dev.txt':'pytest>=6\n'}
        deps, remote, issues = pool.setup_requirements_from_sources(setup,
            lambda name, required=False:data[name], extras={'test'})
        self.assertTrue(issues)
        self.assertEqual(remote, set())
        self.assertEqual(deps, {'requests>=2','urllib3<2','pytest>=6'})

    def test_conan_audited_file_reader_function_is_resolved_without_execution(self):
        setup=("""from setuptools import setup
def get_requires(filename):
    requirements=[]
    with open(filename,"rt") as stream:
        for line in stream.read().splitlines():
            if not line.strip().startswith("#"):
                requirements.append(line)
    return requirements
project_requirements=get_requires("conans/requirements.txt")
project_requirements.extend(get_requires("conans/requirements_server.txt"))
setup(install_requires=project_requirements)
""")
        data={'conans/requirements.txt':'requests>=2\n# ignored\n',
              'conans/requirements_server.txt':'bottle==0.12\n'}
        deps,remote,issues=pool.setup_requirements_from_sources(
            setup,lambda name,required=False:data[name])
        self.assertEqual(deps,{'requests>=2','bottle==0.12'})
        self.assertEqual(remote,set())
        self.assertEqual(issues,[])

    def test_modin_spreadsheet_setup_kwargs_reads_pinned_runtime_requirements(self):
        # Matches modin-spreadsheet@49ffd89: dynamic setup_args metadata plus a
        # fixed requirements.txt used for install_requires.
        setup = ("""from setuptools import setup

def read_requirements(basename):
    return dynamic_reader(basename)

def extras_require():
    return {'test': ['pytest']}

reqs = read_requirements("requirements.txt")
setup_args = {
    "name": dynamic_name(),
    "install_requires": reqs,
    "extras_require": extras_require(),
}
setup(version=dynamic_version(), **setup_args)
""")
        data = {'requirements.txt':'jupyter>=1.0.0\nnotebook>=6.0.3\nipywidgets>=7.0.0\n'}
        deps, remote, issues = pool.setup_requirements_from_sources(setup,
            lambda name, required=False:data[name])
        self.assertTrue(issues)
        self.assertEqual(remote, set())
        self.assertEqual(deps, {'jupyter>=1.0.0','notebook>=6.0.3','ipywidgets>=7.0.0'})

    def test_unrecognized_dynamic_setup_fails_closed(self):
        deps, remote, issues = pool.setup_requirements_from_sources(
            'setup(install_requires=run_untrusted_setup())',
            lambda name, required=False: 'bad')
        self.assertFalse(deps); self.assertFalse(remote); self.assertTrue(issues)

    def test_git_project_with_tool_only_pyproject_still_parses_setup(self):
        with patch.object(pool, 'git_file', side_effect=lambda mirror, commit, path, **kwargs:
                {'pyproject.toml':'[tool.black]\nline-length=88\n',
                 'setup.py':'setup(install_requires=["dep==1.0"])\n'}.get(path)):
            deps,remote,issues = pool.git_requirements('unused','a'*40)
        self.assertEqual(deps,{'dep==1.0'})
        self.assertEqual(remote,set()); self.assertEqual(issues,[])

    def test_git_project_with_pep508_nested_reference(self):
        with patch.object(pool, 'git_file', side_effect=lambda mirror, commit, path, **kwargs:
                {'pyproject.toml':('[project]\nname="thing"\n'
                    'dependencies=["other @ git+https://github.com/example/other.git@'
                    + 'a'*40 + '"]\n')}.get(path)):
            deps,remote,issues = pool.git_requirements('unused','a'*40)
        self.assertEqual(deps,set()); self.assertEqual(issues,[])
        self.assertEqual(len(remote),1)

    def test_no_deps_is_not_dropped_by_pip_parser(self):
        _,_,_,problems,_,_,steps = pool.pip_commands(['python -m pip install --no-deps -e .'])
        self.assertEqual(problems,[])
        self.assertEqual(len(steps),1)
        self.assertTrue(steps[0]['no_deps'])

    def test_version_refs_are_derived_from_source_metadata_not_repository_name(self):
        mirror=Path('/tmp/mirror')
        repo='example/project'
        pinned='b'*40
        def fake(args,**kwargs):
            if 'show-ref' not in args:
                raise AssertionError('unexpected Git command '+str(args))
            return ('a'*40)+' refs/tags/v1\n'
        # Freeze tags through the actual _git_fetch entry point. Invoking a
        # real Git subprocess against a fabricated mirror is not a unit test.
        with patch.object(pool,'_source_requires_version_refs',return_value=True) as needs_refs, \
             patch.object(pool,'_git_fetch') as fetch_tags, \
             patch.object(pool,'invoke',side_effect=fake) as invoke_git:
            refs=pool.ensure_version_refs(mirror,repo,{pinned})
        self.assertEqual(refs,{'refs/tags/v1':'a'*40})
        needs_refs.assert_called_once_with(mirror,pinned)
        fetch_tags.assert_called_once_with(
            mirror,repo,['+refs/tags/*:refs/tags/*'],explicit_tags=True)
        invoke_git.assert_called_once_with(
            ['git','--git-dir',mirror,'show-ref','--tags','-d'],capture=True)
        source=(ROOT/'scripts/superbench_pool.py').read_text()
        self.assertNotIn("repo in {'bokeh/bokeh','pandas-dev/pandas'}",source)

    def test_version_refs_skip_git_network_when_source_does_not_need_tags(self):
        with patch.object(pool,'_source_requires_version_refs',return_value=False), \
             patch.object(pool,'_git_fetch',side_effect=AssertionError('unexpected Git network')), \
             patch.object(pool,'invoke',side_effect=AssertionError('unexpected Git command')):
            self.assertEqual(pool.ensure_version_refs(
                Path('/tmp/mirror'),'example/project',{'b'*40}),{})

    def test_published_contract_cannot_be_empty_cas(self):
        with tempfile.TemporaryDirectory() as tmp:
            stage=Path(tmp)
            (stage/'metadata').mkdir()
            candidate=pool.Pool(stage)
            with self.assertRaisesRegex(RuntimeError,'incomplete dependency closure'):
                pool.audit_inventory(candidate,{}, {}, {}, 'a'*64)
            inventory=json.loads((stage/'inventory.json').read_text())
            self.assertFalse(inventory['complete'])
            self.assertTrue(any('no acquired content-addressed objects' in x for x in inventory['issues']))

    def test_broker_does_not_export_credential_environment(self):
        broker=(ROOT/'apps/workstation-broker/src/workstation_broker/preparation.py').read_text()
        physical=broker.split('def _prepare(manager, state):',1)[1].split('def worker(operation_id, slot_fd):',1)[0]
        self.assertNotIn('os.environ.copy()',physical)
        self.assertNotIn('dict(os.environ',physical)
        self.assertIn('PIP_CONFIG_FILE',physical)
        self.assertIn('child.wait(timeout=cleanup_timeout)',physical)
        self.assertIn("acquisition['unregistered_work_timeout_seconds']",physical)
        self.assertNotIn('acquisition_job_timeout_seconds',physical)
        controls = tomllib.loads((ROOT/'config/preparation.toml').read_text())
        self.assertNotIn('job_timeout_hours', controls['acquisition'])
        self.assertGreaterEqual(controls['acquisition']['unregistered_work_timeout_seconds'],
                           controls['acquisition']['timeout_seconds'])
        self.assertIn('os.killpg(child.pid, signal.SIGKILL)',physical)

    def test_conda_lock_downloads_each_sha_once_and_materializes_transactions(self):
        with tempfile.TemporaryDirectory() as tmp:
            stage=Path(tmp)
            for name in ('objects','downloads','metadata'):(stage/name).mkdir()
            candidate=pool.Pool(stage)
            one=b'archive-one';two=b'archive-two'
            sha1=hashlib.sha256(one).hexdigest();sha2=hashlib.sha256(two).hexdigest()
            lock={'artifacts':{
                sha1:{'name':'python','version':'3.10.1','build':'x','url':'https://conda.anaconda.org/conda-forge/linux-64/python-3.10.1-x.conda','sha256':sha1,'channel':'https://conda.anaconda.org/conda-forge/linux-64','subdir':'linux-64'},
                sha2:{'name':'pip','version':'24.0','build':'y','url':'https://conda.anaconda.org/conda-forge/noarch/pip-24.0-y.conda','sha256':sha2,'channel':'https://conda.anaconda.org/conda-forge/noarch','subdir':'noarch'}},
                'environments':{
                    'a':{'transactions':[{'key':'env-a','python':'3.10','packages':[sha1,sha2]}]},
                    'b':{'transactions':[{'key':'env-b','python':'3.10','packages':[sha1]}]}}}
            payload={lock['artifacts'][sha1]['url']:one,lock['artifacts'][sha2]['url']:two}
            calls=[]
            def network(url,path,*,sha=None,sri=None,limit=2**37,integrity_digests=None,on_block=None):
                calls.append(url);Path(path).write_bytes(payload[url])
                if on_block is not None:on_block(len(payload[url]))
                actual=hashlib.sha256(payload[url]).hexdigest()
                self.assertEqual(actual,sha);return actual
            with patch.object(pool,'fetch',side_effect=network):
                plans,base=pool.acquire_locked_conda(candidate,lock)
            self.assertEqual(set(calls),set(payload));self.assertEqual(len(calls),2)
            self.assertEqual(plans,{'a':['env-a'],'b':['env-b']})
            self.assertEqual(base,{'a':'3.10','b':'3.10'})
            self.assertTrue((stage/'metadata/conda-env-a.json').is_file())
            self.assertTrue((stage/'metadata/conda-env-b.json').is_file())
            self.assertEqual(set(candidate.provenance['conda']),{'env-a','env-b'})

class TestContractClosureRegressionV4(unittest.TestCase):
    def test_contract_direct_conda_create_covers_all_five_non_yaml_envs(self):
        contract = json.loads((ROOT / 'apps/runner/src/gpt_trace_runner/superbench/adapters/swe_gym/contract.json').read_bytes())
        direct = {}
        tasks = {}
        for env, entry in contract['environments'].items():
            if pool.conda_yaml(entry['original_script']) is None:
                direct[env] = pool.conda_direct_specs(entry['original_script'])
        for task in contract['tasks'].values():
            tasks[task['env_hash']] = tasks.get(task['env_hash'], 0) + 1
        self.assertEqual(len(direct), 5)
        self.assertEqual(sum(tasks[env] for env in direct), 205)
        self.assertEqual({tuple(value) for value in direct.values()},
                         {('python=3.8',),('python=3.9',),('python=3.10',),
                          ('python=3.11',),('python=3.12',)})

    def test_contract_post_create_conda_overrides_are_detected_as_separate_transactions(self):
        contract = json.loads((ROOT / 'apps/runner/src/gpt_trace_runner/superbench/adapters/swe_gym/contract.json').read_bytes())
        post = {env: pool.conda_post_install_specs(entry['original_script'])
                for env, entry in contract['environments'].items()}
        post = {env: value for env, value in post.items() if value}
        self.assertEqual(len(post), 5)
        self.assertTrue(all(len(value) == 1 for value in post.values()))
        self.assertEqual(sorted(value[0][0] for value in post.values()),
                         ['python=3.10','python=3.9','python=3.9','python=3.9','python=3.9'])

    def test_committed_conda_lock_covers_all_25_envs_and_30_transactions(self):
        adapter=ROOT/'apps/runner/src/gpt_trace_runner/superbench/adapters/swe_gym'
        pins=json.loads((adapter/'pins.json').read_bytes())
        contract=json.loads((adapter/'contract.json').read_bytes())
        lock,lock_sha=pool.load_conda_lock(adapter,pins,contract)
        self.assertRegex(lock_sha,r'^[0-9a-f]{64}$')
        self.assertEqual(len(lock['environments']),25)
        self.assertEqual(sum(len(row['transactions']) for row in lock['environments'].values()),30)
        self.assertEqual(set(row['transactions'][-1]['python'] for row in lock['environments'].values()),set(pool.PYTHONS))
        source=(ROOT/'scripts/superbench_pool.py').read_text()
        self.assertNotIn('micromamba',source.lower())
        self.assertNotIn('def conda_resolve(',source)

    def test_contract_environment_pip_phase_precedes_python_override(self):
        adapter=ROOT/'apps/runner/src/gpt_trace_runner/superbench/adapters/swe_gym'
        contract = json.loads((adapter/'contract.json').read_bytes())
        pins = json.loads((adapter/'pins.json').read_bytes())
        lock,_ = pool.load_conda_lock(adapter,pins,contract)
        phased=[]
        for env,entry in contract['environments'].items():
            content=pool.conda_yaml(entry['original_script'])
            if not content: continue
            _,pips=pool.conda_pip_split(content)
            post=pool.conda_post_install_specs(entry['original_script'])
            if pips and post: phased.append((env,pips,post))
        self.assertEqual(len(phased),5)
        for env,rows,post in phased:
            self.assertTrue(rows and post)
            self.assertEqual(len(lock['environments'][env]['transactions']),2)
        source=(ROOT/'scripts/superbench_pool.py').read_text()
        self.assertIn("base_target_by_env[env]=transaction_targets[row['transactions'][0]['key']]",source)
        self.assertIn('discover_locked_conda(pool,conda_lock)',source)
        self.assertNotIn('acquire_locked_conda(pool,conda_lock)',source)
        self.assertIn("bucket='environment'",source)

    def test_poetry_isort_optional_dependencies_do_not_become_invalid_pip_specs(self):
        pyproject = """[tool.poetry]
name="isort"
version="4.3.21"
[tool.poetry.dependencies]
python="^3.6"
appdirs={version="^1.4.0", optional=true}
pipreqs={version="*", optional=true}
tomlkit={version="0.5.3", optional=true}
[tool.poetry.extras]
xdg_home=["appdirs"]
[build-system]
requires=["poetry>=0.12"]
build-backend="poetry.masonry.api"
"""
        deps, vcs, issues = pool.static_project(pyproject)
        self.assertEqual(issues, [])
        self.assertEqual(vcs, set())
        self.assertEqual(deps, set())
        build, build_issues = pool._sdist_pyproject_requirements(pyproject)
        self.assertEqual(build_issues, [])
        self.assertIn('poetry>=0.12', build)
        deps, _, issues = pool.static_project(pyproject, extra_groups={'xdg_home'})
        self.assertEqual(issues, [])
        self.assertIn('appdirs>=1.4.0,<2.0.0', deps)

    def test_dvc_shell_chain_keeps_second_and_command_and_optional_true_steps(self):
        command = ('python -m pip install "cython<3.0.0" && '
                   'python -m pip install --no-build-isolation pyyaml==5.4.1; '
                   'python -m pip install -r test-requirements.txt || true')
        _, _, _, issues, _, _, steps = pool.pip_commands([command])
        self.assertEqual(issues, [])
        self.assertEqual(len(steps), 3)
        self.assertEqual(steps[0]['requirements'], {'cython<3.0.0'})
        self.assertEqual(steps[1]['requirements'], {'pyyaml==5.4.1'})
        self.assertFalse(steps[1]['optional'])
        self.assertEqual(steps[2]['files'], {'test-requirements.txt'})
        self.assertTrue(steps[2]['optional'])

    def test_dvc_setup_extras_resolve_all_remote_lists_without_execution(self):
        setup = """from setuptools import setup
install_requires=["ply>=3.9"]
gs=["google-cloud-storage==1.13.0"]
s3=["boto3==1.7.4"]
azure=["azure-storage-blob==1.3.0"]
ssh=["paramiko>=2.4.1"]
all_remotes=gs+s3+azure+ssh
setup(install_requires=install_requires,
      extras_require={"all":all_remotes,"gs":gs,"s3":s3,"azure":azure,"ssh":ssh})
"""
        deps, issues = pool.setup_static(
            setup, extras={'tests','dev','all_remotes','all','testing'})
        self.assertEqual(issues, [])
        self.assertTrue({'google-cloud-storage==1.13.0','boto3==1.7.4',
                         'azure-storage-blob==1.3.0','paramiko>=2.4.1'} <= deps)

    def test_modin_spreadsheet_setup_args_reads_pinned_requirements(self):
        setup = """def read_requirements(basename): pass
reqs = read_requirements("requirements.txt")
setup_args = {"install_requires": reqs}
setup(version=get_version(), **setup_args)
"""
        files = {'requirements.txt':'jupyter>=1.0.0\nnotebook>=6.0.3\nipywidgets>=7.0.0\n'}
        deps, remote, issues = pool.setup_requirements_from_sources(
            setup, lambda name, required=False: files.get(name))
        self.assertTrue(issues)
        self.assertEqual(remote, set())
        self.assertEqual(deps, {'jupyter>=1.0.0','notebook>=6.0.3','ipywidgets>=7.0.0'})

    def test_mock_ssh_server_file_backed_requirements_are_static(self):
        setup = """def read_requirements():
    with open("requirements.txt") as stream:
        return stream.read().splitlines()
setup(install_requires=read_requirements())
"""
        files = {'requirements.txt':'paramiko>=2.1\ncryptography>=1.5\n'}
        deps, remote, issues = pool.setup_requirements_from_sources(
            setup, lambda name, required=False: files.get(name))
        self.assertEqual(issues, [])
        self.assertEqual(remote, set())
        self.assertEqual(deps, {'paramiko>=2.1','cryptography>=1.5'})

    def test_uninvoked_setup_wrapper_is_not_executed_statically(self):
        setup = """from setuptools import setup
def run_setup():
    tests_require = read_tests()
    setup(install_requires=["six>=1.4"], tests_require=tests_require)
"""
        deps, issues = pool.setup_static(setup)
        self.assertEqual(deps,set())
        self.assertTrue(issues)

    def test_contract_apt_upgrade_is_explicitly_identified_for_64_tasks(self):
        contract = json.loads((ROOT / 'apps/runner/src/gpt_trace_runner/superbench/adapters/swe_gym/contract.json').read_bytes())
        upgrade = []
        packages = set()
        for logical, task in contract['tasks'].items():
            found, verbs = pool.apt_recipe_operations(task['repo_script_list'])
            packages.update(found)
            if verbs: upgrade.append(logical)
        self.assertEqual(len(upgrade), 64)
        self.assertTrue({'cmake','build-essential','openjdk-17-jdk',
                         'openjdk-17-jre','libpq-dev'} <= packages)

    def test_vcs_npm_resolution_is_lock_only_and_ignores_scripts(self):
        package = json.dumps({'name':'fixture','version':'1.0.0',
                              'dependencies':{'dep':'^1.0.0'}})
        integrity = 'sha512-' + __import__('base64').b64encode(
            hashlib.sha512(b'archive').digest()).decode()
        with tempfile.TemporaryDirectory() as tmp:
            candidate = pool.Pool(Path(tmp))
            (Path(tmp)/'npm').mkdir()
            (Path(tmp)/'metadata').mkdir()
            commands = []
            def git_source(mirror, commit, path, **kwargs):
                return package if path == 'package.json' else None
            def run(candidate_pool, args, *, cwd, env, timeout=1800):
                commands.append([str(x) for x in args])
                lock={'packages':{'':{'name':'fixture','version':'1.0.0'},
                                  'node_modules/dep':{
                                      'version':'1.2.3',
                                      'resolved':'https://registry.npmjs.org/dep/-/dep-1.2.3.tgz',
                                      'integrity':integrity}}}
                (Path(cwd)/'package-lock.json').write_text(json.dumps(lock))
                return ''
            with patch.object(pool,'git_files_named',return_value=['package.json']), \
                 patch.object(pool,'git_file',side_effect=git_source), \
                 patch.object(pool,'_run_pinned_npm',side_effect=run), \
                 patch.object(candidate,'download',side_effect=AssertionError('premature npm acquisition')), \
                 patch.object(pool,'_pinned_npm_version',return_value='10.9.9'):
                artifacts=pool.npm_package_json_closure(
                    candidate,'mirror','b'*40,'owner/repo','identity')
            self.assertEqual(len(artifacts),1)
            flat=' '.join(commands[0])
            self.assertIn('--package-lock-only',flat)
            self.assertIn('--ignore-scripts',flat)
            self.assertEqual(list((Path(tmp)/'npm').iterdir()), [])
            self.assertNotIn("invoke(['npm'", (ROOT/'scripts/superbench_pool.py').read_text())

    def test_pip_parallelism_bounds_cpu_without_throttling_io(self):
        controls=tomllib.loads((ROOT/'config/preparation.toml').read_text())
        configured=controls['acquisition']['workers']
        self.assertEqual(pool._metadata_prefetch_width(configured,configured),1)
        # The CPU worker limit must follow the live CPU allowance, while the
        # separately configured I/O budget is unaffected by CPU affinity.
        original_read_text=Path.read_text
        def controlled_resources(path,*args,**kwargs):
            if path==Path('/proc/meminfo'):
                per_worker=controls['acquisition']['pip_solver_worker_memory_mb']
                return f'MemAvailable: {2*per_worker*1024} kB\n'
            if path==Path('/proc/self/cgroup'):
                return '0::/\n'
            if path==Path('/sys/fs/cgroup/cpu.max'):
                return 'max 100000\n'
            if path==Path('/sys/fs/cgroup/memory.max'):
                return 'max\n'
            return original_read_text(path,*args,**kwargs)
        with patch.object(pool.os,'sched_getaffinity',return_value={0}), \
             patch.object(Path,'read_text',new=controlled_resources):
            cpu_workers,metadata_workers=pool._pip_worker_controls()
        self.assertEqual(cpu_workers,1)
        self.assertEqual(metadata_workers,configured)
        with patch.object(pool.os,'sched_getaffinity',return_value=set(range(8))), \
             patch.object(Path,'read_text',new=controlled_resources), \
             patch.object(Path,'is_file',return_value=True):
            self.assertEqual(pool._pip_worker_controls(), (2, configured))

        source=(ROOT/'scripts/superbench_pool.py').read_text()
        self.assertIn("config/preparation.toml",source)
        import inspect
        self.assertIn('sched_getaffinity',inspect.getsource(pool._pip_worker_controls))
        io_functions=(pool._acquisition_workers,pool._metadata_prefetch_width,
                      pool.acquire_locked_conda,pool._download_sri_closure)
        for function in io_functions:
            with self.subTest(function=function.__name__):
                self.assertNotIn('sched_getaffinity',inspect.getsource(function))
        self.assertNotIn("CONDA_LOCK_WORKERS",source)
        self.assertIn("plan_sri_closure(pool,npm_urls,'npm')",source)
        self.assertIn("_acquire_git_mirrors(stage,submodule_commits,label='git-extra')",source)
        self.assertNotIn("pip_closure_workers",source)
        self.assertNotIn("pip_metadata_workers",source)

    def test_pip_parallelism_requires_versioned_acquisition_capacity(self):
        original=pool.__file__
        try:
            with tempfile.TemporaryDirectory() as tmp:
                root=Path(tmp);(root/'scripts').mkdir();(root/'config').mkdir()
                fake=root/'scripts/superbench_pool.py';fake.write_text('# fixture')
                pool.__file__=str(fake);pool._acquisition_workers.cache_clear()
                with self.assertRaisesRegex(RuntimeError,'missing staged preparation controls'):
                    pool._acquisition_workers()
                (root/'config/preparation.toml').write_text('[acquisition]\nworkers = 0\n')
                pool._acquisition_workers.cache_clear()
                with self.assertRaisesRegex(RuntimeError,'invalid acquisition worker control'):
                    pool._acquisition_workers()
        finally:
            pool.__file__=original;pool._acquisition_workers.cache_clear()

    def test_execution_host_requirements_include_fetch_runtime(self):
        requirements=(ROOT/'requirements.txt').read_text().splitlines()
        self.assertIn('python3-pip', requirements)
        self.assertIn('openssl', requirements)
        self.assertIn('nodejs', requirements)
        self.assertIn('npm', requirements)


    def test_npm_cli_version_is_derived_from_verified_golden_dependency_identity(self):
        dependency={'schema':1,'target_environment':{'schema':2},'npm_version':'10.9.9'}
        with patch.object(pool,'_golden_dependency',return_value=dependency):
            self.assertEqual(pool._pinned_npm_version(),'10.9.9')
        source=(ROOT/'scripts/superbench_pool.py').read_text()
        self.assertNotIn('NPM_NODE18_VERSION',source)
        self.assertNotIn('registry.npmjs.org/npm/latest',source)
        self.assertNotIn('config/distributed.toml',source)
        self.assertIn('golden-dependency.json',source)
        self.assertIn('_pinned_npm_version()',source)

    def test_pipx_application_uses_verified_golden_target_not_testbed_minor(self):
        dependency={'schema':1,'target_environment':{
            'schema':2,'markers':{'python_full_version':'3.13.7'}},'npm_version':'10.9.9'}
        with patch.object(pool,'_golden_dependency',return_value=dependency):
            self.assertEqual(pool._golden_system_python(),'3.13.7')
        source=(ROOT/'scripts/superbench_pool.py').read_text()
        self.assertNotIn('GOLDEN_SYSTEM_PYTHON',source)
        self.assertIn('resolver_target=golden_target',source)
        guest=(ROOT/'apps/runner/src/gpt_trace_runner/superbench/adapters/swe_gym/guest_runtime.py').read_text()
        self.assertNotIn('--python /usr/bin/python3',guest)
        self.assertIn('shutil.which("python3")',guest)



if __name__ == '__main__':
    unittest.main()


class TestPinnedMinicondaBootstrapFilename(unittest.TestCase):
    def test_executes_verified_cas_bytes_under_the_pinned_sh_name(self):
        """Miniconda checks $0 ends with .sh; SHA-named CAS files cannot run."""
        with (ROOT / 'config/preparation.toml').open('rb') as stream:
            pin = tomllib.load(stream)['bootstrap']
        with tempfile.TemporaryDirectory() as temporary:
            scratch = Path(temporary)
            sha = pin['miniconda_sha256']
            archive = scratch / 'objects' / sha[:2] / sha
            archive.parent.mkdir(parents=True)
            archive.write_bytes(b'synthetic pinned installer fixture')
            runtime_root = scratch / 'runtime'
            runtime_root.mkdir()
            runtime = {'root': runtime_root, 'env': {}, 'bootstrapped': False}
            observed = []

            class Candidate:
                objects = scratch / 'objects'

                def download(self, url, category, identity, *, sha=None):
                    self_url = 'https://repo.anaconda.com/miniconda/' + pin['miniconda_archive']
                    self_check = (url, category, identity, sha)
                    assert self_check == (self_url, 'bootstrap', 'miniconda-installer',
                                          pin['miniconda_sha256'])
                    observed.append('download')

                def verify_object(self, requested):
                    assert requested == sha
                    observed.append('verified')
                    return archive.stat().st_size

            def execute(args, target, *, timeout=7200):
                assert target is runtime
                assert args[0] == '/bin/bash'
                assert Path(args[1]).name == pin['miniconda_archive']
                assert Path(args[1]).suffix == '.sh'
                assert Path(args[1]).samefile(archive)
                assert args[2:4] == ['-b', '-p']
                assert Path(args[4]) == runtime_root / 'conda'
                assert observed == ['download', 'verified']
                observed.append('run')
                binary = Path(args[4]) / 'bin' / 'conda'
                binary.parent.mkdir(parents=True)
                binary.write_bytes(b'fixture')
                return b''

            with patch.object(pool, '_native_run', side_effect=execute):
                conda = pool._native_bootstrap(Candidate(), runtime)
                self.assertEqual(conda, runtime_root / 'conda/bin/conda')
                self.assertTrue(runtime['bootstrapped'])
                self.assertEqual(observed, ['download', 'verified', 'run'])
                self.assertEqual(pool._native_bootstrap(Candidate(), runtime), conda)
                self.assertEqual(observed, ['download', 'verified', 'run'])
