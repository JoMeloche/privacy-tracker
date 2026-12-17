/// <reference types="node" />
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { test } from 'node:test';

import {
  base64ToBase64Url,
  bytesToBase64Url,
  normalizeServerUrl,
  parseAuthRedirect,
} from './url.ts';

test('adds https and trims slashes', () => {
  assert.deepEqual(normalizeServerUrl(' pts.example.com/ '), {
    ok: true,
    url: 'https://pts.example.com',
  });
  assert.deepEqual(normalizeServerUrl('https://example.com/pts//'), {
    ok: true,
    url: 'https://example.com/pts',
  });
});

test('http only for home-network addresses', () => {
  assert.equal(normalizeServerUrl('http://192.168.1.20:8000').ok, true);
  assert.equal(normalizeServerUrl('http://nas.local:8000').ok, true);
  assert.equal(normalizeServerUrl('http://10.0.0.5').ok, true);
  assert.equal(normalizeServerUrl('http://pts.example.com').ok, false);
  assert.equal(normalizeServerUrl('http://172.32.0.1').ok, false);
  assert.equal(normalizeServerUrl('ftp://example.com').ok, false);
  assert.equal(normalizeServerUrl('https://user:pw@example.com').ok, false);
  assert.equal(normalizeServerUrl('').ok, false);
});

test('reads the app link', () => {
  assert.deepEqual(parseAuthRedirect('ptscanner://auth?code=abc&state=xyz'), {
    code: 'abc',
    state: 'xyz',
    error: undefined,
  });
  assert.deepEqual(parseAuthRedirect('ptscanner://auth'), {});
});

test('base64url matches node for PKCE', () => {
  for (const len of [1, 2, 3, 31, 32, 33]) {
    const bytes = new Uint8Array(len).map((_, i) => (i * 37 + 11) % 256);
    assert.equal(bytesToBase64Url(bytes), Buffer.from(bytes).toString('base64url'));
  }
  const verifier = 'v'.repeat(64);
  const b64 = createHash('sha256').update(verifier).digest('base64');
  assert.equal(base64ToBase64Url(b64), createHash('sha256').update(verifier).digest('base64url'));
});
