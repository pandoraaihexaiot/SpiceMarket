import { next } from '@vercel/edge';

const COOKIE_NAME = 'hexa_auth';
const TOKEN_PAYLOAD = 'hexa-food-auth-v1';
const encoder = new TextEncoder();

export const config = {
  matcher: '/(.*)',
};

function lockHeaders() {
  return {
    'Content-Type': 'text/html; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Robots-Tag': 'noindex, nofollow',
  };
}

function lockPage({ error = false } = {}) {
  const errorHtml = error
    ? '<p class="error" role="alert">Incorrect passcode. Please try again.</p>'
    : '';

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <meta name="robots" content="noindex, nofollow" />
  <title>HEXA FOOD - Locked</title>
  <style>
    :root {
      --bg: #fbf6ec;
      --ink: #1f150c;
      --muted: #7a6850;
      --line: #d8c7a6;
      --accent: #b53a1f;
      --accent-dark: #7b3f1d;
    }
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      min-height: 100vh;
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 24px;
      background: linear-gradient(135deg, #fbf6ec 0%, #ede0c2 100%);
      color: var(--ink);
      font-family: Inter, system-ui, sans-serif;
    }
    main {
      width: 100%;
      max-width: 420px;
      background: #fff;
      border-top: 4px solid var(--accent);
      border-radius: 8px;
      box-shadow: 0 24px 64px rgba(180, 58, 31, 0.18);
      padding: 40px 32px 32px;
      text-align: center;
    }
    h1 {
      font-size: 22px;
      letter-spacing: 0.04em;
      color: var(--accent-dark);
      margin-bottom: 10px;
    }
    p { color: var(--muted); font-size: 14px; line-height: 1.5; margin-bottom: 22px; }
    label {
      display: block;
      text-align: left;
      font-size: 12px;
      font-weight: 600;
      letter-spacing: 0.08em;
      text-transform: uppercase;
      color: var(--muted);
      margin-bottom: 8px;
    }
    input[type="password"] {
      width: 100%;
      padding: 14px 16px;
      font-size: 16px;
      border: 2px solid var(--line);
      border-radius: 4px;
      margin-bottom: 14px;
      outline: none;
    }
    input[type="password"]:focus { border-color: var(--accent); }
    button {
      width: 100%;
      padding: 14px;
      font-size: 13px;
      font-weight: 700;
      letter-spacing: 0.1em;
      text-transform: uppercase;
      background: var(--accent);
      color: #fff;
      border: 0;
      border-radius: 4px;
      cursor: pointer;
    }
    button:hover, button:focus { background: #8b2418; outline: none; }
    .error {
      color: var(--accent);
      font-size: 13px;
      font-weight: 600;
      margin: 14px 0 0;
    }
  </style>
</head>
<body>
  <main>
    <h1>HEXA FOOD - Locked</h1>
    <p>This report is restricted. Enter the passcode to continue.</p>
    <form method="POST" action="">
      <label for="passcode">Passcode</label>
      <input id="passcode" name="passcode" type="password" autocomplete="current-password" required autofocus />
      <button type="submit">Unlock</button>
    </form>
    ${errorHtml}
  </main>
</body>
</html>`;
}

function lockedResponse(status, error = false) {
  return new Response(lockPage({ error }), {
    status,
    headers: lockHeaders(),
  });
}

function bytesToHex(bytes) {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('');
}

function timingSafeEqual(a, b) {
  const aBytes = encoder.encode(String(a));
  const bBytes = encoder.encode(String(b));
  const length = Math.max(aBytes.length, bBytes.length);
  let diff = aBytes.length === bBytes.length ? 0 : 1;

  for (let i = 0; i < length; i += 1) {
    const aByte = i < aBytes.length ? aBytes[i] : 0;
    const bByte = i < bBytes.length ? bBytes[i] : 0;
    diff |= aByte ^ bByte;
  }

  return diff === 0;
}

async function hmacSha256Hex(secret, message) {
  const key = await crypto.subtle.importKey(
    'raw',
    encoder.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const signature = await crypto.subtle.sign('HMAC', key, encoder.encode(message));
  return bytesToHex(new Uint8Array(signature));
}

async function digestHex(value) {
  const digest = await crypto.subtle.digest('SHA-256', encoder.encode(value));
  return bytesToHex(new Uint8Array(digest));
}

async function passcodesMatch(submitted, expected) {
  const [submittedDigest, expectedDigest] = await Promise.all([
    digestHex(submitted),
    digestHex(expected),
  ]);
  return timingSafeEqual(submittedDigest, expectedDigest);
}

function readCookie(request, name) {
  const header = request.headers.get('cookie');
  if (!header) return '';

  for (const part of header.split(';')) {
    const trimmed = part.trim();
    const separator = trimmed.indexOf('=');
    if (separator === -1) continue;
    const key = trimmed.slice(0, separator);
    if (key === name) {
      try {
        return decodeURIComponent(trimmed.slice(separator + 1));
      } catch {
        return '';
      }
    }
  }

  return '';
}

async function readSubmittedPasscode(request) {
  const contentType = request.headers.get('content-type') || '';

  try {
    if (contentType.includes('application/x-www-form-urlencoded') || contentType.includes('multipart/form-data')) {
      const form = await request.formData();
      const value = form.get('passcode');
      return typeof value === 'string' ? value : '';
    }

    const body = await request.text();
    return new URLSearchParams(body).get('passcode') || '';
  } catch {
    return '';
  }
}

function redirectPath(url) {
  const path = `${url.pathname}${url.search}`;
  return path.startsWith('/') ? path : `/${path}`;
}

export default async function middleware(request) {
  const expectedPasscode = process.env.PASSCODE;
  const url = new URL(request.url);

  if (!expectedPasscode) {
    return lockedResponse(request.method === 'POST' ? 401 : 200);
  }

  const expectedToken = await hmacSha256Hex(expectedPasscode, TOKEN_PAYLOAD);
  const cookieToken = readCookie(request, COOKIE_NAME);

  if (cookieToken && timingSafeEqual(cookieToken, expectedToken)) {
    return next();
  }

  if (request.method === 'POST') {
    const submitted = await readSubmittedPasscode(request);
    const valid = submitted.length > 0 && (await passcodesMatch(submitted, expectedPasscode));

    if (valid) {
      return new Response(null, {
        status: 303,
        headers: {
          Location: redirectPath(url),
          'Cache-Control': 'no-store',
          'Set-Cookie': `${COOKIE_NAME}=${expectedToken}; HttpOnly; Secure; SameSite=Lax; Path=/`,
        },
      });
    }

    return lockedResponse(401, true);
  }

  return lockedResponse(200);
}
