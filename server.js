import http from 'node:http';
import crypto from 'node:crypto';

const VALID_ID_REGEX = /^[A-Za-z0-9_-]{1,128}$/;
const MAX_BODY_BYTES = 16 * 1024;
const FIREBASE_CERTS_URL =
  'https://www.googleapis.com/robot/v1/metadata/x509/securetoken@system.gserviceaccount.com';

let cachedCerts = null;
let certsExpiresAtMs = 0;

function base64UrlEncode(input) {
  const buf = Buffer.isBuffer(input) ? input : Buffer.from(input, 'utf8');
  return buf.toString('base64url');
}

function decodeJwtPart(segment) {
  return JSON.parse(Buffer.from(segment, 'base64url').toString('utf8'));
}

async function fetchGooglePublicCerts(forceRefresh = false) {
  const now = Date.now();
  if (!forceRefresh && cachedCerts && now < certsExpiresAtMs) {
    return cachedCerts;
  }
  const response = await fetch(FIREBASE_CERTS_URL, {
    headers: { Accept: 'application/json' }
  });
  if (!response.ok) {
    throw new Error('Failed to fetch Firebase public keys');
  }
  const certs = await response.json();
  const cacheControl = response.headers.get('cache-control') || '';
  const maxAgeMatch = cacheControl.match(/max-age=(\d+)/i);
  const maxAgeSeconds = maxAgeMatch ? Number(maxAgeMatch[1]) : 3600;
  cachedCerts = certs;
  certsExpiresAtMs = now + Math.max(60, maxAgeSeconds) * 1000;
  return certs;
}

async function verifyFirebaseIdToken(idToken, projectId) {
  const cleanProjectId = (projectId || '').trim();
  if (!cleanProjectId) throw new Error('FIREBASE_PROJECT_ID missing');
  const parts = String(idToken || '').trim().split('.');
  if (parts.length !== 3 || parts.some((p) => !p)) throw new Error('Malformed JWT');

  const header = decodeJwtPart(parts[0]);
  const payload = decodeJwtPart(parts[1]);
  if (header?.alg !== 'RS256' || typeof header?.kid !== 'string' || !header.kid) {
    throw new Error('Unsupported JWT header');
  }

  let certs = await fetchGooglePublicCerts(false);
  let certPem = certs?.[header.kid];
  if (!certPem) {
    certs = await fetchGooglePublicCerts(true);
    certPem = certs?.[header.kid];
  }
  if (!certPem) throw new Error('Unknown Firebase signing key');

  const verifier = crypto.createVerify('RSA-SHA256');
  verifier.update(`${parts[0]}.${parts[1]}`);
  verifier.end();
  if (!verifier.verify(certPem, Buffer.from(parts[2], 'base64url'))) {
    throw new Error('Invalid token signature');
  }

  const nowSeconds = Math.floor(Date.now() / 1000);
  const expectedIssuer = `https://securetoken.google.com/${cleanProjectId}`;
  if (payload?.aud !== cleanProjectId || payload?.iss !== expectedIssuer) {
    throw new Error('Project mismatch');
  }
  if (typeof payload?.exp !== 'number' || payload.exp <= nowSeconds) {
    throw new Error('Token expired');
  }
  if (typeof payload?.iat !== 'number' || payload.iat > nowSeconds + 300) {
    throw new Error('Invalid iat');
  }
  if (typeof payload?.auth_time !== 'number' || payload.auth_time > nowSeconds + 300) {
    throw new Error('Invalid auth_time');
  }

  const uid = typeof payload?.sub === 'string' ? payload.sub.trim() : '';
  if (!VALID_ID_REGEX.test(uid)) throw new Error('Invalid UID');
  return { uid };
}

function createStreamUserToken(userId, apiSecret, ttlSeconds = 3600) {
  const safeTtl = Math.min(Math.max(Number(ttlSeconds) || 3600, 60), 86400);
  const nowSeconds = Math.floor(Date.now() / 1000);
  const header = base64UrlEncode(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const issuedAt = Math.max(0, nowSeconds - 10);
  const expiresAt = nowSeconds + safeTtl;
  const payload = base64UrlEncode(
    JSON.stringify({ user_id: userId, iat: issuedAt, exp: expiresAt })
  );
  const signingInput = `${header}.${payload}`;
  const signature = crypto
    .createHmac('sha256', apiSecret.trim())
    .update(signingInput)
    .digest('base64url');
  return { token: `${signingInput}.${signature}`, expiresAt };
}

function sendJson(res, statusCode, payload) {
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    Pragma: 'no-cache',
    'X-Content-Type-Options': 'nosniff'
  });
  res.end(JSON.stringify(payload));
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let totalBytes = 0;
    req.on('data', (chunk) => {
      totalBytes += chunk.length;
      if (totalBytes > MAX_BODY_BYTES) {
        reject(new Error('PAYLOAD_TOO_LARGE'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8').trim();
      if (!raw) return resolve({});
      try {
        resolve(JSON.parse(raw));
      } catch {
        reject(new Error('INVALID_JSON'));
      }
    });
    req.on('error', reject);
  });
}

const server = http.createServer(async (req, res) => {
  const urlPath = (req.url || '/').split('?')[0].replace(/\/+$/, '') || '/';
  const apiKey = (process.env.STREAM_API_KEY || '').trim();
  const apiSecret = (process.env.STREAM_SECRET || process.env.STREAM_TOKEN_SECRET || '').trim();
  const firebaseProjectId = (process.env.FIREBASE_PROJECT_ID || 'gen-lang-client-0888976612').trim();
  const region = (process.env.STREAM_REGION || 'london').trim().toLowerCase() || 'london';

  if (req.method === 'GET' && (urlPath === '/' || urlPath === '/health')) {
    return sendJson(res, 200, {
      ok: true,
      region,
      configured: Boolean(apiKey && apiSecret)
    });
  }

  if (req.method === 'POST' && (urlPath === '/api/stream/token' || urlPath === '/')) {
    if (!apiKey || !apiSecret) {
      return sendJson(res, 503, {
        error: 'STREAM_NOT_CONFIGURED',
        message: 'STREAM_API_KEY and STREAM_SECRET must be set on the server.'
      });
    }

    const authHeader = typeof req.headers.authorization === 'string' ? req.headers.authorization.trim() : '';
    if (!authHeader.startsWith('Bearer ')) {
      return sendJson(res, 401, { error: 'UNAUTHORIZED', message: 'Missing Firebase ID token.' });
    }

    let body;
    try {
      body = await readJsonBody(req);
    } catch (err) {
      return sendJson(res, err.message === 'PAYLOAD_TOO_LARGE' ? 413 : 400, {
        error: err.message,
        message: 'Invalid JSON request body.'
      });
    }

    let decoded;
    try {
      decoded = await verifyFirebaseIdToken(authHeader.slice(7).trim(), firebaseProjectId);
    } catch {
      return sendJson(res, 401, { error: 'INVALID_ID_TOKEN', message: 'Invalid or expired Firebase ID token.' });
    }

    const uid = decoded.uid;
    if (body?.userId && String(body.userId).trim() !== uid) {
      return sendJson(res, 403, { error: 'UID_MISMATCH', message: 'UID mismatch.' });
    }
    const callType = typeof body?.callType === 'string' ? body.callType.trim() : 'audio_room';
    if (callType !== 'audio_room') {
      return sendJson(res, 400, { error: 'INVALID_CALL_TYPE', message: 'Only audio_room is permitted.' });
    }
    if (body?.roomId !== undefined && body?.roomId !== null && String(body.roomId).trim() !== '') {
      if (!VALID_ID_REGEX.test(String(body.roomId).trim())) {
        return sendJson(res, 400, { error: 'INVALID_ROOM_ID', message: 'Invalid roomId.' });
      }
    }

    const { token, expiresAt } = createStreamUserToken(uid, apiSecret);
    return sendJson(res, 200, {
      token,
      apiKey,
      userId: uid,
      region,
      callType: 'audio_room',
      expiresAt
    });
  }

  return sendJson(res, 404, { error: 'NOT_FOUND', message: 'Route not found.' });
});

const port = Number(process.env.PORT) || 8080;
server.listen(port, '0.0.0.0', () => {
  console.log(`Stream token server listening on port ${port}`);
});
