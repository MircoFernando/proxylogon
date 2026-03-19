const express = require('express');
const axios = require('axios');
const cookieParser = require('cookie-parser');
const url = require('url');

const app = express();
app.use(express.json());
app.use(cookieParser());

// ── PREVENTION LAYER 1: strict allowlist ─────────────────────────
// Only these exact host:port values are permitted as proxy targets.
// Any other value in X-BEResource is rejected with 403.
const ALLOWED_HOSTS = [
  'exchange-backend:444'
  // In a real system: only known, trusted internal service names
];

// ── PREVENTION LAYER 2: private IP block list ────────────────────
// Reject any attempt to proxy to private/loopback IP ranges.
// This blocks cloud metadata (169.254.x.x), localhost, Docker IPs.
function isPrivateOrLoopback(hostname) {
  const privateRanges = [
    /^127\./,
    /^10\./,
    /^172\.(1[6-9]|2\d|3[01])\./,
    /^192\.168\./,
    /^169\.254\./,
    /^::1$/,
    /^localhost$/i,
    /^0\.0\.0\.0$/
  ];
  return privateRanges.some(r => r.test(hostname));
}

// ── PREVENTION LAYER 3: URL canonicalisation ─────────────────────
// Normalise the cookie value before checking the allowlist.
// Prevents bypass via URL encoding (%65xchange-backend) or
// adding a path component (exchange-backend:444/../../etc/passwd).
function validateAndExtractHost(beResource) {
  if (!beResource || typeof beResource !== 'string') return null;
  if (beResource.length > 253) return null;

  // Must be exactly host:port — no slashes, no @ signs, no schemes
  if (/[\/\\@#?%]/.test(beResource)) return null;

  const parts = beResource.split(':');
  if (parts.length !== 2) return null;

  const hostname = parts[0].toLowerCase().trim();
  const port = parseInt(parts[1], 10);

  if (!hostname || isNaN(port) || port < 1 || port > 65535) return null;
  if (isPrivateOrLoopback(hostname)) return null;

  return `${hostname}:${port}`;
}

// ── Public routes (unchanged) ─────────────────────────────────────
app.get('/owa/login', (req, res) => {
  res.json({ page: 'Outlook Web App Login', version: 'Exchange 2016' });
});
app.get('/healthcheck', (req, res) => {
  res.json({ status: 'ok', server: 'exchange-frontend-PROTECTED' });
});
app.get('/ecp', (req, res) => {
  res.json({ page: 'Exchange Control Panel - login required' });
});
app.get('/api/internal/status', (req, res) => {
  res.json({ internal: true });
});

// ── PROTECTED /ews/ route ─────────────────────────────────────────
app.all(/^\/ews\/(.*)/, async (req, res) => {
  const rawCookie = req.cookies['X-BEResource'];

  // Check cookie exists
  if (!rawCookie) {
    console.log('[PROTECTED] Rejected: missing X-BEResource cookie');
    return res.status(400).json({ error: 'Missing X-BEResource cookie' });
  }

  // Validate and canonicalise the cookie value
  const cleanHost = validateAndExtractHost(rawCookie);
  if (!cleanHost) {
    console.log(`[PROTECTED] Rejected: invalid host format — "${rawCookie}"`);
    return res.status(403).json({
      error: 'Forbidden',
      reason: 'X-BEResource value failed validation'
    });
  }

  // Check against allowlist
  if (!ALLOWED_HOSTS.includes(cleanHost)) {
    console.log(`[PROTECTED] Rejected: "${cleanHost}" not in allowlist`);
    return res.status(403).json({
      error: 'Forbidden',
      reason: `Host "${cleanHost}" is not an authorised backend`
    });
  }

  // Passed all checks — proxy the request
  const targetUrl = `http://${cleanHost}${req.path}`;
  console.log(`[PROTECTED] Allowed proxy to: ${targetUrl}`);

  try {
    const response = await axios({
      method: req.method,
      url: targetUrl,
      data: req.body,
      timeout: 5000
    });
    res.status(response.status).json(response.data);
  } catch (err) {
    res.status(502).json({ error: 'Backend unreachable', detail: err.message });
  }
});

app.listen(8080, '0.0.0.0', () => {
  console.log('[PROTECTED] Hardened Exchange proxy running on port 8080');
});
