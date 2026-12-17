"""Baseline-positive consent/connection-update regressions; disposable copies only."""
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parent
MUTATIONS = [
    ('implicit unused login vault', 'secretstore.py', '    if not enabled_logins and not raw.get("reserve", False):', '    if False:'),
    ('state binding', 'googleconsent.py', 'require(hmac.compare_digest(state, self.server.state),', 'require(True,'),
    ('account binding', 'googleconsent.py', "identity['email'].casefold() == email.casefold()", 'True'),
    ('verified identity', 'googleconsent.py', "identity.get('email_verified') is True and", 'True and'),
    ('scope narrowing', 'googleconsent.py', "scopes <= granted and granted <= scopes | {'profile', 'https://www.googleapis.com/auth/userinfo.profile'}", 'True'),
    ('PKCE binding', 'googleconsent.py', "'code_challenge': challenge", "'code_challenge': 'wrong'"),
    ('fixed token destination', 'googleconsent.py', "require(url in {'https://oauth2.googleapis.com/token', 'https://openidconnect.googleapis.com/v1/userinfo'},", 'require(True,'),
    ('credential pipes', 'googleconsent.py', "require(sys.platform == 'darwin' and stat.S_ISFIFO(os.fstat(sys.stdin.fileno()).st_mode) and stat.S_ISFIFO(os.fstat(sys.stdout.fileno()).st_mode),", "require(sys.platform == 'darwin',"),
    ('stopped-instance guard', 'macos_install.py', '        require_stopped_resources(deployment)', '        pass'),
    ('reviewed previous digest', 'macos_install.py', "if connections_fingerprint(before_manifest, old_client.get('environment', {})) != args.expect_connections:", 'if False:'),
    ('startup interruption guard', 'host.py', '        require_complete_connections(deployment)', '        pass'),
    ('paired rollback', 'macos_install.py', '            replace(path, data, info)\n        marker.unlink()', '            pass\n        marker.unlink()'),
]


def run(path):
    return subprocess.run([sys.executable, '-B', '-m', 'unittest', 'test_googleconsent', 'test_install_connections'], cwd=path, capture_output=True, timeout=45)


def main():
    if run(ROOT).returncode:
        print('Failing baseline; refusing mutation claims.')
        return 1
    for label, filename, old, new in MUTATIONS:
        with tempfile.TemporaryDirectory(prefix='connection-mutation-') as tmp:
            target = Path(tmp)
            for source in ROOT.glob('*.py'): shutil.copy2(source, target / source.name)
            path = target / filename
            original = path.read_text()
            if original.count(old) != 1:
                print('Mutation target not unique: ' + label)
                return 1
            changed = original.replace(old, new)
            compile(changed, filename, 'exec')
            path.write_text(changed)
            result = run(target)
            if result.returncode == 0 or b'FAILED (' not in result.stderr:
                print('Mutation escaped or infrastructure failed: ' + label)
                print(result.stderr.decode())
                return 1
            print('Caught: ' + label)
    return 0


if __name__ == '__main__': sys.exit(main())
