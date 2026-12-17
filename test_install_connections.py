"""Connection updates: disposable registration, no live admin/vault/network calls."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import host
import macos_install as installer
from test_install_awspolicy import installation


def plan(source, args, deployment):
    old = (deployment.private / 'config/manifest.json').read_bytes()
    env = json.loads((deployment.shared / 'client.json').read_bytes()).get('environment', {})
    args.update_connections = True
    args.expect_connections = installer.connections_fingerprint(old, env)
    manifest = json.loads(old)
    manifest['secrets']['EXAMPLE'] = {'placements': [{'kind': 'header', 'hosts': ['api.example.com'], 'name': 'authorization', 'template': 'Bearer {secret}', 'methods': ['GET']}]}
    (source / 'manifest.json').write_text(json.dumps(manifest))
    (source / 'client-environment.json').write_text(json.dumps({'EXAMPLE_TOKEN': 'secret'+'ref:EXAMPLE'}))
    return old


class ConnectionsTests(unittest.TestCase):
    def test_login_vault_reservation_is_explicit_and_does_not_enable_logins(self):
        from secretstore import _login_store, LoginStoreConfigError
        self.assertEqual(_login_store({'vault':'Logins','reserve':True},'Runtime',{}),{'vault':'Logins'})
        for value in ({'vault':'Logins'}, {'vault':'Logins','reserve':False}, {'vault':'Logins','reserve':1}, {'vault':'Runtime','reserve':True}):
            with self.subTest(value=value), self.assertRaises(LoginStoreConfigError):
                _login_store(value,'Runtime',{})

    def test_stopped_explicit_compare_and_swap_only(self):
        with installation() as (source, args, dep):
            old = plan(source, args, dep)
            before = {p.name: p.read_bytes() for p in (dep.private / 'config').iterdir()}
            registration = (host.ROOT / 'instances/candidate.json').read_bytes()
            args.update_connections = False
            with self.assertRaises(host.HostError): installer.install(args)
            args.update_connections = True
            with patch.object(installer, 'require_stopped_resources') as stopped:
                installer.install(args)
                stopped.assert_called_once_with(dep)
            self.assertNotEqual((dep.private / 'config/manifest.json').read_bytes(), old)
            self.assertEqual((dep.private / 'config/aws-policy.json').read_bytes(), before['aws-policy.json'])
            self.assertEqual((host.ROOT / 'instances/candidate.json').read_bytes(), registration)
            self.assertEqual(json.loads((dep.shared / 'client.json').read_bytes())['environment'], {'EXAMPLE_TOKEN': 'secret'+'ref:EXAMPLE'})
            self.assertFalse((dep.private / 'connection-update.pending').exists())
            with patch.object(installer, 'require_stopped_resources'), self.assertRaises(host.HostError):
                installer.install(args)  # stale review cannot replay

    def test_running_or_uninspected_refused(self):
        with installation() as (source, args, dep):
            old = plan(source, args, dep)
            with patch.object(installer, 'require_stopped_resources', side_effect=host.HostError('running')):
                with self.assertRaises(host.HostError): installer.install(args)
            self.assertEqual((dep.private / 'config/manifest.json').read_bytes(), old)

    def test_global_policy_vault_binding_or_baseline_changes_refused(self):
        for mutation in ('account', 'global', 'binding', 'baseline', 'aws'):
            with self.subTest(mutation=mutation), installation() as (source, args, dep):
                old = plan(source, args, dep)
                manifest = json.loads((source / 'manifest.json').read_bytes())
                if mutation == 'account': manifest['account']['vault'] = 'Changed'
                if mutation == 'global': manifest['audit'] = {'enabled': False}
                if mutation == 'binding': args.agent_dir = Path('/different')
                if mutation == 'baseline': args.expect_connections = '0' * 64
                if mutation == 'aws': (source / 'aws-policy.json').write_text('{"version":1,"rules":[]}\n')
                (source / 'manifest.json').write_text(json.dumps(manifest))
                with patch.object(installer, 'require_stopped_resources'), self.assertRaises(Exception):
                    installer.install(args)
                self.assertEqual((dep.private / 'config/manifest.json').read_bytes(), old)

    def test_mixed_modes_and_missing_digest_refused(self):
        with installation() as (source, args, dep):
            plan(source, args, dep)
            args.update_aws_policy = True
            with self.assertRaises(host.HostError): installer.install(args)
            args.update_aws_policy = False
            args.expect_connections = None
            with self.assertRaises(host.HostError): installer.install(args)

    def test_new_controller_required_before_transaction(self):
        with installation() as (source, args, dep):
            old = plan(source, args, dep)
            args.commit = 'b' * 40
            with patch.object(installer, 'require_stopped_resources'), self.assertRaises(host.HostError): installer.install(args)
            self.assertEqual((dep.private / 'config/manifest.json').read_bytes(), old)

    def test_write_failure_restores_both_files(self):
        with installation() as (source, args, dep):
            plan(source, args, dep)
            paths = [dep.private / 'config/manifest.json', dep.shared / 'client.json']
            before = [p.read_bytes() for p in paths]
            real = host.atomic
            calls = []
            # Test apply directly so the write ordinal cannot hide behind unrelated staging.
            def fail_client(path, *args):
                if path == paths[1] and not calls:
                    calls.append(1)
                    raise OSError('fixture')
                return real(path, *args)
            with patch('host.atomic', side_effect=fail_client), self.assertRaises(OSError):
                installer.apply_connections(dep, b'new manifest', {'environment': {}})
            self.assertEqual([p.read_bytes() for p in paths], before)
            self.assertFalse((dep.private / 'connection-update.pending').exists())

    def test_incomplete_rollback_blocks_startup_before_engine_or_credentials(self):
        with installation() as (source, args, dep):
            with patch('host.atomic', side_effect=OSError('fixture')), self.assertRaises(OSError):
                installer.apply_connections(dep, b'new manifest', {})
            self.assertTrue((dep.private / 'connection-update.pending').exists())
            with tempfile.TemporaryFile() as lock, patch('host.open_instance_lock', return_value=__import__('os').dup(lock.fileno())), patch('host.engine') as engine, patch('host.read_bootstrap') as bootstrap:
                with self.assertRaisesRegex(host.HostError, 'interrupted'): host.serve(dep)
                engine.assert_not_called()
                bootstrap.assert_not_called()


if __name__ == '__main__': unittest.main()
