const http = require('http');

const server = http.createServer((req, res) => {
  res.setHeader('Content-Type', 'application/json');
  console.log('[BACKEND] Hit:', req.method, req.url);

  if (req.url === '/mapi/nspi' && req.method === 'GET') {
    console.log('[BACKEND] *** SENSITIVE: LegacyDN endpoint accessed ***');
    res.end(JSON.stringify({
      legacyDN: '/o=ExchangeLabs/ou=Exchange/cn=Recipients/cn=administrator',
      note: 'INTERNAL ONLY - not reachable externally without SSRF'
    }));
  } else if (req.url === '/ecp/proxyLogon.ecp' && req.method === 'POST') {
    console.log('[BACKEND] *** CRITICAL: Admin SID endpoint accessed ***');
    res.end(JSON.stringify({
      sid: 'S-1-5-21-1234567890-987654321-500',
      adminEmail: 'administrator@corp.local',
      status: 'AUTHENTICATION BYPASS SUCCESSFUL'
    }));
  } else if (req.url === '/exchange/healthcheck') {
    res.end(JSON.stringify({ status: 'ok', service: 'exchange-backend' }));
  } else {
    res.statusCode = 404;
    res.end(JSON.stringify({ error: 'Not found' }));
  }
});

// IMPORTANT: binds to 127.0.0.1 only — not reachable from network
server.listen(444, '127.0.0.1', () => {
  console.log('[BACKEND] Internal server on 127.0.0.1:444 (localhost only)');
});