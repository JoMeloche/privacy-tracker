// Server address helpers. No React Native imports, so they run under `node --test`.

const PRIVATE_HOST = [
  /^localhost$/i,
  /^127\./,
  /^10\./,
  /^192\.168\./,
  /^172\.(1[6-9]|2\d|3[01])\./,
  /^169\.254\./,
  /\.local$/i,
  /\.lan$/i,
  /\.home\.arpa$/i,
  /^\[?::1\]?$/,
  /^\[?f[cd][0-9a-f]{2}:/i,
];

export function isPrivateHost(host: string): boolean {
  return PRIVATE_HOST.some((re) => re.test(host));
}

export type ServerCheck = { ok: true; url: string } | { ok: false; error: string };

/**
 * Turn what the person typed into a base URL like `https://pts.example.com`.
 * Plain http is only allowed for home-network addresses, because sign-in
 * tokens and personal data would otherwise travel unencrypted.
 */
export function normalizeServerUrl(input: string): ServerCheck {
  let text = input.trim();
  if (!text) return { ok: false, error: 'Enter your server address.' };
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(text)) text = `https://${text}`;
  let parsed: URL;
  try {
    parsed = new URL(text);
  } catch {
    return { ok: false, error: 'That does not look like a web address.' };
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    return { ok: false, error: 'Use an https:// address.' };
  }
  if (parsed.username || parsed.password) {
    return { ok: false, error: 'Leave the user name and password out of the address.' };
  }
  if (parsed.protocol === 'http:' && !isPrivateHost(parsed.hostname)) {
    return { ok: false, error: 'Use https:// for servers outside your home network.' };
  }
  const path = parsed.pathname.replace(/\/+$/, '');
  return { ok: true, url: `${parsed.protocol}//${parsed.host}${path}` };
}

/** Read `code` and `state` from the ptscanner://auth?code=...&state=... link. */
export function parseAuthRedirect(url: string): { code?: string; state?: string; error?: string } {
  const q = url.indexOf('?');
  if (q < 0) return {};
  const params = new URLSearchParams(url.slice(q + 1).split('#')[0]);
  return {
    code: params.get('code') ?? undefined,
    state: params.get('state') ?? undefined,
    error: params.get('error') ?? undefined,
  };
}

/** base64 (standard) → base64url without padding, as PKCE wants. */
export function base64ToBase64Url(b64: string): string {
  return b64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function bytesToBase64Url(bytes: Uint8Array): string {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
  let out = '';
  for (let i = 0; i < bytes.length; i += 3) {
    const n = (bytes[i] << 16) | ((bytes[i + 1] ?? 0) << 8) | (bytes[i + 2] ?? 0);
    const chars = [(n >> 18) & 63, (n >> 12) & 63, (n >> 6) & 63, n & 63];
    const keep = i + 2 < bytes.length ? 4 : i + 1 < bytes.length ? 3 : 2;
    out += chars
      .slice(0, keep)
      .map((c) => alphabet[c])
      .join('');
  }
  return out;
}
