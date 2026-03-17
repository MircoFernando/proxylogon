const express = require('express');
const axios = require('axios');
const cookieParser = require('cookie-parser');
const app = express();
app.use(express.json());
app.use(cookieParser());

// ── Public endpoints (normal Exchange-like routes) ──────────────────
app.get('/owa/login', (req, res) => {
  res.json({ page: 'Outlook Web App Login', version: 'Exchange 2016' });
});

app.get('/owa/auth', (req, res) => {
  res.json({ page: 'OWA Auth endpoint' });
});

app.get('/autodiscover/autodiscover.xml', (req, res) => {
  res.json({ service: 'Autodiscover', status: 'active' });
});

app.get('/ecp', (req, res) => {
  res.json({ page: 'Exchange Control Panel - login required' });
});

app.get('/healthcheck', (req, res) => {
  res.json({ status: 'ok', server: 'exchange-frontend' });
});

// ── HIDDEN endpoint — FFUF will discover this ─────────────────────
app.get('/api/internal/status', (req, res) => {
  res.json({ internal: true, note: 'Should not be public-facing' });
});

// ── VULNERABLE ENDPOINT — CVE-2021-26855 SSRF ────────────────────
// Reads X-BEResource cookie and proxies to it WITHOUT any validation.
// This is the architectural flaw mirroring the real Exchange bug.
app.all('/ews/*proxyPath', async (req, res) => {
  const beResource = req.cookies['X-BEResource'];

  if (!beResource) {
    return res.status(400).json({
      error: 'Missing X-BEResource cookie',
      hint: 'This endpoint requires X-BEResource cookie for routing'
    });
  }

  const targetUrl = `http://${beResource}${req.path}`;

  // Server-side log — visible in docker-compose output on Ubuntu
  console.log('\n[FRONTEND] ══════════════════════════════');
  console.log('[FRONTEND] *** SSRF TRIGGERED ***');
  console.log('[FRONTEND] Cookie value : ' + beResource);
  console.log('[FRONTEND] Proxying to  : ' + targetUrl);
  console.log('[FRONTEND] ══════════════════════════════');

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
  console.log('[FRONTEND] Exchange proxy running on 0.0.0.0:8080');
});