"""Mocked checks for the A100-specific admission and launch path."""
from contextlib import redirect_stdout
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import time
import unittest
from unittest.mock import Mock, patch

import pilot
import runtime


GPU = 'NVIDIA A100-SXM4-80GB, 81920, 79000, 580.126.20, 8.0, Disabled'
CGROUP = '/sys/fs/cgroup'
GIB = runtime.GIB


def v1_files(*, hybrid=False, member='/pod/child', root='/pod'):
    mount = CGROUP + '/memory'
    leaf = mount + '/child'
    unlimited = '9223372036854771712'
    files = {
        '/proc/self/cgroup': f'8:memory:{member}\n' + ('0::/wrong\n' if hybrid else ''),
        '/proc/self/mountinfo': f'30 20 0:27 {root} {mount} rw - cgroup cgroup rw,memory\n'
        + (f'31 20 0:28 / {CGROUP}/unified rw - cgroup2 cgroup rw\n' if hybrid else ''),
        leaf + '/cgroup.procs': '17',
    }
    for path, limit, usage in ((mount, str(160 * GIB), 140 * GIB), (leaf, unlimited, 2 * GIB)):
        files.update({path + '/memory.limit_in_bytes': limit, path + '/memory.usage_in_bytes': str(usage),
                      path + '/memory.use_hierarchy': '1',
                      path + '/memory.stat': f'hierarchical_memory_limit {160 * GIB}\ntotal_swap 0'})
    return files


def read_fixture(files, path):
    if str(path) not in files:
        raise FileNotFoundError(str(path))
    return files[str(path)]


class A100Tests(unittest.TestCase):
    def test_gpu_identity_driver_and_idle_headroom(self):
        self.assertEqual(runtime.gpu_resources(GPU, cold=True)['cold_free_floor_mib'], 77415)
        for bad in (
            GPU.replace('SXM4-80GB', 'SXM4-40GB'),
            GPU.replace('A100-SXM4-80GB', 'H100 NVL'),
            GPU.replace('SXM4-80GB', 'PCIe-80GB'),
            GPU.replace('81920', '40960'),
            GPU.replace('Disabled', 'Enabled'),
            GPU.replace('8.0', '9.0'),
            GPU.replace('580.126.20', '580.126.19'),
            GPU.replace('79000', '77414'),
            GPU + '\n' + GPU,
        ):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                runtime.gpu_resources(bad, cold=True)
        runtime.gpu_resources(GPU.replace('79000', '0'), cold=False)

    def test_resource_gate_uses_narrowest_cgroup_and_distinguishes_disk_stages(self):
        proc = {
            '/proc/meminfo': 'MemTotal: 209715200 kB\nMemAvailable: 31457280 kB\n',
            '/proc/self/cgroup': '0::/container/leaf\n',
            '/proc/self/mountinfo': f'1 0 0:1 / {CGROUP} rw - cgroup2 cgroup rw\n',
            '/proc/swaps': 'Filename Type Size Used Priority\n',
            '/proc/vmstat': 'pswpout 0\n',
            CGROUP + '/container/leaf/cgroup.procs': '17',
            CGROUP + '/cgroup.type': 'domain',
        }
        for path, maximum, used in (
            (CGROUP, 'max', 0), (CGROUP + '/container', str(160 * GIB), 140 * GIB),
            (CGROUP + '/container/leaf', str(170 * GIB), 5 * GIB),
        ):
            proc.update({path + '/memory.max': maximum, path + '/memory.current': str(used),
                         path + '/memory.swap.current': '0'})
        disk = SimpleNamespace(free=100_000_000_000)
        with (patch.object(Path, 'read_text', lambda path: read_fixture(proc, path)),
              patch.object(runtime.os, 'getpid', return_value=17),
              patch.object(runtime.subprocess, 'check_output', return_value=GPU),
              patch.object(runtime.shutil, 'disk_usage', return_value=disk)):
            admitted = runtime.resources('/workspace', before_download=True)
            self.assertEqual(admitted['ram_bytes'], 160 * GIB)
            self.assertEqual(admitted['ram_available_bytes'], 20 * GIB)
            disk.free = 89_999_999_999
            with self.assertRaisesRegex(ValueError, 'free disk below'):
                runtime.resources('/workspace', before_download=True)
            runtime.resources('/workspace')
            for path, value, reason in (
                (CGROUP + '/container/memory.max', str(149 * GIB), 'below 150 GiB'),
                (CGROUP + '/container/memory.current', str(149 * GIB), 'below 12 GiB'),
                (CGROUP + '/container/memory.swap.current', '1', 'swap is in use'),
                ('/proc/swaps', proc['/proc/swaps'] + '/dev/swap\n', 'swap is in use'),
                ('/proc/self/cgroup', '1:memory:/container\n', 'memory cgroup mount unavailable'),
            ):
                previous = proc[path]
                proc[path] = value
                with self.subTest(path=path), self.assertRaisesRegex(ValueError, reason):
                    runtime.resources('/workspace')
                proc[path] = previous

    def test_preflight_requires_reviewed_torch_stack_before_bind(self):
        torch = SimpleNamespace(version=SimpleNamespace(cuda='13.0'), __version__='mock',
                                cuda=SimpleNamespace(is_available=lambda: True, device_count=lambda: 1,
                                                     get_device_capability=lambda _: (8, 0)))
        image = runtime.IDENTITY['image_linux_amd64']
        with (patch.object(runtime.platform, 'system', return_value='Linux'),
              patch.object(runtime.platform, 'machine', return_value='x86_64'),
              patch.object(runtime.importlib.metadata, 'version', return_value='0.33.0'),
              patch.object(runtime, 'resources', return_value={}) as resources,
              patch.dict('sys.modules', torch=torch),
              patch.object(runtime.socket, 'socket') as sock):
            self.assertEqual(runtime.preflight('/workspace', image, before_download=True)['cuda'], '13.0')
            resources.assert_called_once_with('/workspace', cold=True, before_download=True, sample=None)
            sock.return_value.__enter__.return_value.bind.assert_called_once_with(('127.0.0.1', 8000))
            sock.reset_mock()
            torch.cuda.get_device_capability = lambda _: (9, 0)
            with self.assertRaisesRegex(ValueError, 'Torch CUDA'):
                runtime.preflight('/workspace', image)
            with self.assertRaisesRegex(ValueError, 'exact platform image'):
                runtime.preflight('/workspace', 'untagged')
            sock.assert_not_called()

    def test_v1_and_hybrid_select_memory_mount_in_both_namespace_views(self):
        for hybrid in (False, True):
            for member in ('/pod/child', '/child'):
                with self.subTest(hybrid=hybrid, member=member):
                    files = v1_files(hybrid=hybrid, member=member)
                    result = {}
                    with patch.multiple(runtime.os, getpid=lambda: 17, sysconf=lambda _: 4096):
                        levels, bounded = runtime.cgroup_memory(result, lambda path: read_fixture(files, path))
                    self.assertEqual(result['cgroup_version'], 1)
                    self.assertEqual(result['cgroup_mount_root'], '/pod')
                    self.assertEqual(result['cgroup_path'], CGROUP + '/memory/child')
                    self.assertIsNone(levels[0]['limit_bytes'])
                    self.assertEqual(bounded[0]['available_bytes'], 20 * GIB)

    def test_v2_true_root_has_no_memory_files_but_namespaced_root_must_have_them(self):
        leaf = CGROUP + '/child'
        files = {
            '/proc/self/cgroup': '0::/child',
            '/proc/self/mountinfo': f'30 20 0:27 / {CGROUP} rw - cgroup2 cgroup rw',
            CGROUP + '/cgroup.controllers': 'cpu memory',
            leaf + '/cgroup.procs': '17', leaf + '/memory.max': 'max',
            leaf + '/memory.current': '0', leaf + '/memory.swap.current': '0',
        }
        with patch.object(runtime.os, 'getpid', return_value=17):
            _, bounded = runtime.cgroup_memory({}, lambda path: read_fixture(files, path))
            self.assertEqual(bounded, [])
            files[CGROUP + '/cgroup.type'] = 'domain'
            with self.assertRaisesRegex(ValueError, 'incomplete cgroup v2 root'):
                runtime.cgroup_memory({}, lambda path: read_fixture(files, path))
            files['/proc/self/cgroup'] = '0::/'
            files['/proc/self/mountinfo'] = f'30 20 0:27 /pod {CGROUP} rw - cgroup2 cgroup rw'
            files[CGROUP + '/cgroup.procs'] = '17'
            for name, value in (('memory.max', str(160 * GIB)), ('memory.current', '0'), ('memory.swap.current', '0')):
                files[f'{CGROUP}/{name}'] = value
            sample = {}
            _, bounded = runtime.cgroup_memory(sample, lambda path: read_fixture(files, path))
            self.assertEqual(sample['cgroup_path'], CGROUP)
            self.assertEqual(bounded[0]['limit_bytes'], 160 * GIB)

    def test_v1_missing_corrupt_or_inaccessible_counters_do_not_fall_back(self):
        mount = CGROUP + '/memory'
        for name, value, error in (
            ('memory.limit_in_bytes', None, FileNotFoundError),
            ('memory.usage_in_bytes', '-1', ValueError),
            ('memory.limit_in_bytes', 'max', ValueError),
            ('memory.limit_in_bytes', str(1 << 64), ValueError),
            ('memory.use_hierarchy', '0', ValueError),
            ('memory.stat', f'hierarchical_memory_limit {140 * GIB}\ntotal_swap 0', ValueError),
            ('memory.stat', f'hierarchical_memory_limit {160 * GIB}', ValueError),
        ):
            with self.subTest(name=name, value=value):
                files = v1_files(hybrid=True)
                if value is None:
                    del files[f'{mount}/{name}']
                else:
                    files[f'{mount}/{name}'] = value
                with (patch.multiple(runtime.os, getpid=lambda: 17, sysconf=lambda _: 4096),
                      self.assertRaises(error)):
                    runtime.cgroup_memory({}, lambda path: read_fixture(files, path))

    def test_memory_mount_requires_matching_pid_and_rejects_ambiguity(self):
        files = v1_files(hybrid=True)
        first = CGROUP + '/memory/child/cgroup.procs'
        with patch.object(runtime.os, 'getpid', return_value=17):
            files[first] = '18'
            with self.assertRaisesRegex(ValueError, 'mount unavailable or ambiguous'):
                runtime.cgroup_memory({}, lambda path: read_fixture(files, path))
            files[first] = '17'
            files['/proc/self/mountinfo'] += '32 20 0:27 /pod /alternate rw - cgroup cgroup rw,memory'
            files['/alternate/child/cgroup.procs'] = '17'
            with self.assertRaisesRegex(ValueError, 'mount unavailable or ambiguous'):
                runtime.cgroup_memory({}, lambda path: read_fixture(files, path))

    def test_resource_command_shows_stop_reason_and_observed_sample(self):
        def blocked(*args, sample, **kwargs):
            sample.update(cgroup_version=1, ram_bytes=140 * GIB)
            raise ValueError('effective RAM below 150 GiB')

        with (redirect_stdout(io.StringIO()) as output, patch.object(runtime, 'preflight', side_effect=blocked),
              patch.object(runtime.subprocess, 'Popen', side_effect=AssertionError('unexpected launch'))):
            self.assertEqual(runtime.main(['resources', '--image', runtime.IDENTITY['image_linux_amd64']]), 2)
        report = json.loads(output.getvalue())
        self.assertEqual(report['status'], 'BLOCKED')
        self.assertIn('below 150 GiB', report['reason'])
        self.assertEqual(report['resources']['cgroup_version'], 1)

    def test_launch_pins_gpu_backends_and_disables_offload(self):
        args = runtime.server_command(Path('/frozen/snapshot'))
        for flag, expected in {
            '--host': '127.0.0.1', '--attention-backend': 'TRITON_ATTN', '--moe-backend': 'marlin',
            '--model-impl': 'vllm', '--load-format': 'safetensors', '--cpu-offload-gb': '0',
            '--offload-group-size': '0', '--max-model-len': '16384', '--max-num-seqs': '1',
            '--tensor-parallel-size': '1', '--gpu-memory-utilization': '0.92',
        }.items():
            self.assertEqual(args[args.index(flag) + 1], expected)
        self.assertNotIn('--kv-offloading-size', args)

    def test_marlin_must_be_observed_and_no_other_mxfp4_backend_seen(self):
        with TemporaryDirectory() as tmp:
            log = Path(tmp) / 'vllm.log'
            log.write_text("INFO Using 'MARLIN' Mxfp4 MoE backend.\n")
            runtime.verify_marlin_log(log)
            for content in ('', "INFO Using 'EMULATION' Mxfp4 MoE backend.\n", log.read_text() +
                            "INFO Using 'CPU' Mxfp4 MoE backend.\n"):
                log.write_text(content)
                with self.assertRaisesRegex(ValueError, 'Marlin selection not verified'):
                    runtime.verify_marlin_log(log)

    def test_missing_backend_log_blocks_before_model_and_closes_process(self):
        with TemporaryDirectory() as tmp:
            directory = Path(tmp)
            snapshot = directory / 'snapshot'
            provider, process, journal = Mock(), Mock(), Mock()
            process.poll.return_value = None
            provider.request.side_effect = [
                {}, {'version': '0.33.0'}, {'data': [{'id': runtime.MODEL, 'root': str(snapshot)}]},
            ]
            image = runtime.IDENTITY['image_linux_amd64']
            with (patch.object(runtime, 'preflight', return_value={'driver': 'mock', 'torch': 'mock', 'cuda': '13.0'}),
                  patch.object(runtime, 'validate_snapshot', return_value=snapshot),
                  patch.object(runtime, 'LocalVllm', return_value=provider),
                  patch.object(runtime.subprocess, 'Popen', return_value=process),
                  self.assertRaisesRegex(ValueError, 'Marlin selection not verified')):
                with runtime.serve(snapshot, directory, journal, time.monotonic() + 30, image) as server:
                    server.send({})
            provider.send.assert_not_called()
            process.terminate.assert_called_once()

    def test_mock_timeout_stops_after_one_send_and_live_lock_is_separate(self):
        with TemporaryDirectory() as tmp:
            out = Path(tmp) / 'run'
            with (patch.object(pilot.Path, 'resolve', return_value=Path('/workspace/gpt-oss-pilot-results')),
                  self.assertRaisesRegex(ValueError, 'one-use Pod lock')):
                pilot.run(out, live=True, created=pilot.time.time())
            with patch.object(pilot.Scripted, 'send', side_effect=TimeoutError('mock A100 timeout')) as send:
                self.assertEqual(pilot.run(out), 'INCOMPLETE')
            self.assertEqual(send.call_count, 1)
            self.assertEqual(pilot.verify(out)['attempts'], 1)
            rows = pilot.events(out)
            self.assertEqual(next(row for row in rows if row['kind'] == 'halted')['reason'], 'TimeoutError')
            self.assertFalse(any(row['kind'] in ('evidence_final', 'lab_score') for row in rows))
