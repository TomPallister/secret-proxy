"""Disposable loopback OAuth server/client fixtures only; never contacts Google."""
import base64
import hashlib
import json
import threading
import tempfile
import sys
import unittest
import urllib.error
import urllib.parse
import urllib.request
from unittest.mock import patch

import googleconsent as consent


class GoogleConsentTests(unittest.TestCase):
    def authorize(self, *, email='dev@example.com', granted=None, returned_email=None, verified=True,
                  refresh=True, wrong_state=False, deny=False, duplicate=False, timeout=False):
        calls, browsers, replies, threads = [], [], [], []
        scopes = consent.requested_scopes(['drive'], 'read')
        def transport(url, **kwargs):
            calls.append((url, kwargs))
            if url.endswith('/token'):
                value = {'access_token': 'synthetic-access', 'token_type': 'Bearer', 'scope': ' '.join(scopes if granted is None else granted)}
                if refresh: value['refresh_token'] = 'synthetic-refresh'
                return value
            return {'email': returned_email or email, 'email_verified': verified}
        def browser(url):
            browsers.append(url)
            if timeout: return
            parsed = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
            def submit():
                query = {'state': parsed['state'][0]}
                query.update({'error': 'access_denied'} if deny else {'code': 'synthetic-code'})
                urls = []
                if wrong_state:
                    urls.append(parsed['redirect_uri'][0] + '?' + urllib.parse.urlencode(dict(query, state='wrong')))
                urls.append(parsed['redirect_uri'][0] + '?' + urllib.parse.urlencode(query) + ('&code=duplicate' if duplicate else ''))
                for callback in urls:
                    try:
                        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(callback, timeout=2) as response:
                            replies.append((response.status, response.read(), dict(response.headers)))
                    except urllib.error.HTTPError as error:
                        replies.append((error.code, error.read(), dict(error.headers)))
            thread = threading.Thread(target=submit)
            thread.start(); threads.append(thread)
        try:
            result = consent.authorize('synthetic.apps.googleusercontent.com', 'synthetic-client-value', email, ['drive'], 'read', browser, transport=transport, timeout=0.6)
        finally:
            for thread in threads: thread.join(3)
            self.calls, self.browsers, self.replies = calls, browsers, replies
        return result

    def test_real_loopback_callback_pkce_and_identity(self):
        self.assertEqual(self.authorize(wrong_state=True), 'synthetic-refresh')
        self.assertEqual([r[0] for r in self.replies], [400, 200])
        query = urllib.parse.parse_qs(urllib.parse.urlsplit(self.browsers[0]).query)
        self.assertTrue(query['redirect_uri'][0].startswith('http://127.0.0.1:'))
        self.assertEqual(query['access_type'], ['offline'])
        self.assertEqual(query['code_challenge_method'], ['S256'])
        form = self.calls[0][1]['form']
        challenge = base64.urlsafe_b64encode(hashlib.sha256(form['code_verifier'].encode()).digest()).rstrip(b'=').decode()
        self.assertEqual(query['code_challenge'], [challenge])
        self.assertEqual(form['redirect_uri'], query['redirect_uri'][0])
        self.assertNotIn('synthetic-client-value', self.browsers[0])
        self.assertNotIn(form['code_verifier'], self.browsers[0])
        self.assertEqual(self.calls[1][0], 'https://openidconnect.googleapis.com/v1/userinfo')
        self.assertEqual(self.calls[1][1]['bearer'], 'synthetic-access')
        for _, body, headers in self.replies:
            self.assertNotIn(b'synthetic-code', body)
            self.assertEqual(headers['Cache-Control'], 'no-store')

    def test_denial_never_exchanges_code(self):
        with self.assertRaisesRegex(consent.Error, 'declined'): self.authorize(deny=True)
        self.assertEqual(self.calls, [])

    def test_duplicate_callback_and_timeout_never_exchange(self):
        for kw in ({'duplicate': True}, {'timeout': True}):
            with self.subTest(kw=kw), self.assertRaisesRegex(consent.Error, 'timed out'): self.authorize(**kw)
            self.assertEqual(self.calls, [])

    def test_wrong_account_or_unverified_email_never_returns_grant(self):
        for kw in ({'returned_email': 'wrong@example.com'}, {'verified': False}):
            with self.subTest(kw=kw), self.assertRaisesRegex(consent.Error, 'different or unverified'): self.authorize(**kw)

    def test_missing_refresh_missing_scopes_or_wider_grant_refused(self):
        for kw in ({'refresh': False}, {'granted': {'openid'}}, {'granted': consent.requested_scopes(['drive'], 'read') | {'https://www.googleapis.com/auth/gmail.modify'}}):
            with self.subTest(kw=kw), self.assertRaises(consent.Error): self.authorize(**kw)

    def test_fixed_endpoint_only_and_no_redirects(self):
        with patch('urllib.request.build_opener') as opener:
            with self.assertRaises(consent.Error): consent.request_json('https://unapproved.example/token', form={'synthetic': 'data'})
            opener.assert_not_called()
        self.assertIsNone(consent.NoRedirect().redirect_request(None))

    def test_network_errors_and_bodies_suppressed(self):
        with patch('urllib.request.build_opener') as opener:
            opener.return_value.open.side_effect = ValueError('synthetic-private-provider-body')
            with self.assertRaises(consent.Error) as error: consent.request_json('https://oauth2.googleapis.com/token', form={})
            self.assertNotIn('synthetic-private', str(error.exception))
            handler = opener.call_args.args[0]
            self.assertEqual(handler.proxies, {})

    def test_broker_refuses_regular_files_before_browser_or_exchange(self):
        with tempfile.TemporaryFile(mode='w+') as source, tempfile.TemporaryFile(mode='w+') as destination:
            source.write(json.dumps({'client_id':'synthetic.apps.googleusercontent.com','client_secret':'synthetic'})); source.seek(0)
            with patch.object(sys,'platform','darwin'), patch.object(sys,'argv',['broker','--account','dev@example.com','--services','drive','--access','read']), patch.object(sys,'stdin',source), patch.object(sys,'stdout',destination), patch.object(consent,'authorize',return_value='synthetic-refresh') as auth:
                with self.assertRaisesRegex(consent.Error,'pipes'): consent.main()
                auth.assert_not_called()

    def test_read_write_scopes_are_explicit(self):
        read = consent.requested_scopes(['gmail', 'calendar'], 'read')
        write = consent.requested_scopes(['gmail', 'calendar'], 'write')
        self.assertIn('https://www.googleapis.com/auth/gmail.readonly', read)
        self.assertNotIn('https://www.googleapis.com/auth/gmail.modify', read)
        self.assertIn('https://www.googleapis.com/auth/gmail.modify', write)
        for services, access in [([], 'read'), (['gmail', 'gmail'], 'read'), (['unknown'], 'read'), (['gmail'], 'all')]:
            with self.assertRaises(consent.Error): consent.requested_scopes(services, access)


if __name__ == '__main__': unittest.main()
