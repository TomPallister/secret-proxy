"""Trusted HOST-only Google desktop consent. No token files, logs or container exchanges.

https://developers.google.com/identity/protocols/oauth2/native-app
An organisation-approved Desktop OAuth client is a prerequisite, not manufactured here.
"""
import base64
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import secrets
import ssl
import time
import urllib.parse
import urllib.request

class Error(Exception):
    """Fixed non-secret consent diagnostics."""


def require(condition, message):
    if not condition:
        raise Error(message)

SCOPES = {
    'gmail': ('https://www.googleapis.com/auth/gmail.readonly', 'https://www.googleapis.com/auth/gmail.modify'),
    'drive': ('https://www.googleapis.com/auth/drive.readonly', 'https://www.googleapis.com/auth/drive'),
    'calendar': ('https://www.googleapis.com/auth/calendar.readonly', 'https://www.googleapis.com/auth/calendar'),
    'docs': ('https://www.googleapis.com/auth/documents.readonly', 'https://www.googleapis.com/auth/documents'),
    'sheets': ('https://www.googleapis.com/auth/spreadsheets.readonly', 'https://www.googleapis.com/auth/spreadsheets'),
    'slides': ('https://www.googleapis.com/auth/presentations.readonly', 'https://www.googleapis.com/auth/presentations'),
}
IDENTITY = {'openid', 'https://www.googleapis.com/auth/userinfo.email'}


def requested_scopes(services, access):
    require(isinstance(services, list) and services and len(services) == len(set(services)) and set(services) <= set(SCOPES), 'Choose valid Google services.')
    require(access in {'read', 'write'}, 'Choose Google read-only or read/write access.')
    return IDENTITY | {SCOPES[s][access == 'write'] for s in services}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def request_json(url, *, form=None, bearer=None, ca=''):
    # Only fixed vendor endpoints. Do not honour ambient proxy routing or redirect credentials.
    require(url in {'https://oauth2.googleapis.com/token', 'https://openidconnect.googleapis.com/v1/userinfo'}, 'Unexpected OAuth endpoint.')
    context = ssl.create_default_context()
    if ca:
        context.load_verify_locations(cafile=ca)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=context), NoRedirect())
    headers = {'Accept': 'application/json'}
    data = urllib.parse.urlencode(form).encode() if form is not None else None
    if data:
        headers['Content-Type'] = 'application/x-www-form-urlencoded'
    if bearer:
        headers['Authorization'] = 'Bearer ' + bearer
    try:
        with opener.open(urllib.request.Request(url, data=data, headers=headers), timeout=30) as response:
            raw = response.read(65537)
        require(len(raw) <= 65536, 'Google returned an oversized response.')
        value = json.loads(raw)
        require(isinstance(value, dict), 'Google returned an invalid response.')
        return value
    except Exception:
        raise Error('Google authentication failed. Check the approved desktop client, API enablement, consent and TLS trust. No provider response was logged.') from None


class CallbackServer(HTTPServer):
    allow_reuse_address = False
    def server_bind(self):
        # HTTPServer's reverse DNS is unnecessary, can block, and leaks no useful identity.
        super(HTTPServer, self).server_bind()
        self.server_name = '127.0.0.1'
        self.server_port = self.server_address[1]
    def get_request(self):
        connection, address = super().get_request()
        connection.settimeout(2)
        return connection, address
    def handle_error(self, *args):
        pass  # HTTP/parser exceptions must not print callback paths/codes.


class Callback(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass
    def reply(self, status):
        body = b'Return to the setup terminal. You may close this tab.'
        self.send_response(status)
        for key, value in {'Content-Type': 'text/plain; charset=utf-8', 'Content-Length': str(len(body)),
                           'Cache-Control': 'no-store', 'Referrer-Policy': 'no-referrer',
                           'Content-Security-Policy': "default-src 'none'", 'Connection': 'close'}.items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)
    def do_GET(self):
        try:
            require(len(self.path) <= 8192 and self.headers.get('Host') == self.server.authority, 'Invalid callback.')
            url = urllib.parse.urlsplit(self.path)
            require(url.path == '/callback' and not url.scheme and not url.netloc and not url.fragment, 'Invalid callback.')
            fields = urllib.parse.parse_qs(url.query, keep_blank_values=True, max_num_fields=16)
            require(all(len(v) == 1 for v in fields.values()), 'Ambiguous callback.')
            state = fields.get('state', [''])[0]
            require(hmac.compare_digest(state, self.server.state), 'Invalid callback state.')
            require(not self.server.result, 'Callback already consumed.')
            if 'error' in fields:
                self.server.result = {'error': 'denied'}
            else:
                code = fields.get('code', [''])[0]
                require(0 < len(code) < 4096, 'Missing callback code.')
                self.server.result = {'code': code}
            self.reply(200)
        except Exception:
            self.reply(400)
    def do_POST(self):
        self.reply(405)


def authorize(client_id, client_secret, email, services, access, open_browser, *, transport=request_json, server_type=CallbackServer, timeout=180, ca=''):
    require(isinstance(client_id, str) and client_id.endswith('.apps.googleusercontent.com') and len(client_id) < 512 and not any(c.isspace() for c in client_id), 'Use an approved Google Desktop OAuth client ID.')
    require(isinstance(client_secret, str) and 0 < len(client_secret) < 4096, 'The Google Desktop client value is required.')
    scopes = requested_scopes(services, access)
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode('ascii')).digest()).rstrip(b'=').decode()
    with server_type(('127.0.0.1', 0), Callback) as server:
        server.state = secrets.token_urlsafe(32)
        server.result = {}
        server.authority = f'127.0.0.1:{server.server_port}'
        server.timeout = 0.5
        redirect = f'http://{server.authority}/callback'
        query = urllib.parse.urlencode({'client_id': client_id, 'redirect_uri': redirect, 'response_type': 'code',
            'scope': ' '.join(sorted(scopes)), 'state': server.state, 'code_challenge': challenge,
            'code_challenge_method': 'S256', 'access_type': 'offline', 'prompt': 'consent select_account', 'login_hint': email})
        open_browser('https://accounts.google.com/o/oauth2/v2/auth?' + query)
        deadline = time.monotonic() + timeout
        while not server.result and time.monotonic() < deadline:
            server.handle_request()
        require(server.result, 'Google sign-in timed out. Retry or skip; nothing was saved.')
        require('code' in server.result, 'Google consent was declined or blocked by an administrator. Nothing was saved.')
        tokens = transport('https://oauth2.googleapis.com/token', form={'code': server.result['code'],
            'code_verifier': verifier, 'client_id': client_id, 'client_secret': client_secret,
            'redirect_uri': redirect, 'grant_type': 'authorization_code'}, ca=ca)
        server.result.clear()
    require(isinstance(tokens.get('refresh_token'), str) and 0 < len(tokens['refresh_token']) <= 16384,
            'Google did not return an offline grant. Check consent/client publishing settings; no login was saved.')
    require(isinstance(tokens.get('access_token'), str) and tokens.get('token_type', '').lower() == 'bearer', 'Google returned an invalid token response.')
    granted = set(tokens.get('scope', '').split())
    granted = {('https://www.googleapis.com/auth/userinfo.email' if s == 'email' else s) for s in granted}
    require(scopes <= granted and granted <= scopes | {'profile', 'https://www.googleapis.com/auth/userinfo.profile'},
            'Google granted different permissions. Nothing was saved; review the existing grant and requested services.')
    identity = transport('https://openidconnect.googleapis.com/v1/userinfo', bearer=tokens['access_token'], ca=ca)
    require(identity.get('email_verified') is True and isinstance(identity.get('email'), str) and identity['email'].casefold() == email.casefold(),
            'You signed in to a different or unverified Google account. Nothing was saved. Retry with the selected account.')
    refresh = tokens['refresh_token']
    tokens.clear()
    return refresh


def main():
    import argparse
    import os
    import subprocess
    import sys
    parser = argparse.ArgumentParser(description='Trusted host-only desktop Google consent broker. Never run in an agent workspace.')
    parser.add_argument('--account', required=True)
    parser.add_argument('--services', required=True, choices=None)
    parser.add_argument('--access', choices=('read', 'write'), required=True)
    parser.add_argument('--ca', default='')
    args = parser.parse_args()
    import stat
    require(sys.platform == 'darwin' and stat.S_ISFIFO(os.fstat(sys.stdin.fileno()).st_mode) and stat.S_ISFIFO(os.fstat(sys.stdout.fileno()).st_mode), 'The desktop broker requires a trusted macOS controller with private input/output pipes.')
    raw = sys.stdin.buffer.read(32769)
    require(len(raw) <= 32768, 'Invalid app credentials input.')
    value = json.loads(raw)
    require(isinstance(value, dict) and set(value) == {'client_id', 'client_secret'}, 'Invalid app credentials input.')
    def browser(url):
        environment = {k: os.environ[k] for k in ('HOME', 'PATH', 'LANG', 'LC_ALL') if k in os.environ}
        result = subprocess.run(['/usr/bin/open', url], env=environment, capture_output=True, timeout=15)
        require(result.returncode == 0, 'Could not open the Google consent browser.')
    refresh = authorize(value['client_id'], value['client_secret'], args.account, args.services.split(','), args.access, browser, ca=args.ca)
    value.clear()
    sys.stdout.write(json.dumps({'refresh_token': refresh}))


if __name__ == '__main__':
    import sys
    try:
        main()
    except (Exception, KeyboardInterrupt) as error:
        prefixes = {'Google consent was declined': 'denied', 'Google sign-in timed out': 'timeout',
                    'Google granted different permissions': 'scopes', 'You signed in': 'account',
                    'Google did not return an offline grant': 'offline', 'Google authentication failed': 'exchange',
                    'Could not open': 'browser', 'Use an approved Google': 'client'}
        code = next((value for prefix, value in prefixes.items() if isinstance(error, Error) and str(error).startswith(prefix)), 'failed')
        # Fixed error codes only; never return raw provider errors, URLs, codes or tokens on failure.
        print(json.dumps({'error': code}))
        print('Google consent did not complete.', file=sys.stderr)
        sys.exit(1)
