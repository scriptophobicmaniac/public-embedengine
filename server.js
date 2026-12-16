const http = require('http');
const https = require('https');
const { URL } = require('url');

const PORT = process.env.PORT || 3000;

function fetchTarget(targetUrl, reqHeaders, callback) {
  const parsedUrl = new URL(targetUrl);
  const client = parsedUrl.protocol === 'https:' ? https : http;

  const options = {
    hostname: parsedUrl.hostname,
    port: parsedUrl.port || (parsedUrl.protocol === 'https:' ? 443 : 80),
    path: parsedUrl.pathname + parsedUrl.search,
    method: 'GET',
    headers: {
      'User-Agent': reqHeaders['user-agent'] || 'Mozilla/5.0',
      'Accept': reqHeaders['accept'] || '*/*',
      'Accept-Encoding': 'identity'
    }
  };

  const proxyReq = client.request(options, (proxyRes) => {
    if (proxyRes.statusCode >= 300 && proxyRes.statusCode < 400 && proxyRes.headers.location) {
      const redirectUrl = new URL(proxyRes.headers.location, targetUrl).href;
      return fetchTarget(redirectUrl, reqHeaders, callback);
    }
    callback(null, proxyRes, targetUrl);
  });

  proxyReq.on('error', (err) => callback(err));
  proxyReq.end();
}

const server = http.createServer((req, res) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', '*');

  if (req.method === 'OPTIONS') {
    res.writeHead(204);
    return res.end();
  }

  const host = req.headers.host;
  const protocol = req.headers['x-forwarded-proto'] || 'http';
  const proxyOrigin = `${protocol}://${host}`;
  const reqUrl = new URL(req.url, proxyOrigin);

  if (reqUrl.pathname !== '/proxy') {
    res.writeHead(200, { 'Content-Type': 'text/plain' });
    return res.end('EmbedEngine proxy server is running.');
  }

  const target = reqUrl.searchParams.get('url');
  if (!target) {
    res.writeHead(400, { 'Content-Type': 'text/plain' });
    return res.end('Missing url parameter');
  }

  fetchTarget(target, req.headers, (err, proxyRes, finalUrl) => {
    if (err) {
      res.writeHead(502, { 'Content-Type': 'text/plain' });
      return res.end('Proxy Error: ' + err.message);
    }

    const headers = { ...proxyRes.headers };
    delete headers['x-frame-options'];
    delete headers['content-security-policy'];
    delete headers['content-security-policy-report-only'];
    delete headers['content-length'];
    headers['Access-Control-Allow-Origin'] = '*';

    const contentType = headers['content-type'] || '';
    const baseUrl = new URL(finalUrl);

    if (contentType.includes('text/html')) {
      let body = '';
      proxyRes.setEncoding('utf8');
      proxyRes.on('data', (chunk) => (body += chunk));
      proxyRes.on('end', () => {
        const injectScript = `
          <script>
            (function() {
              const PROXY = "${proxyOrigin}/proxy?url=";
              const BASE = "${baseUrl.href}";
              function wrap(u) {
                try {
                  if (!u || u.startsWith('data:') || u.startsWith('blob:') || u.startsWith('javascript:') || u.startsWith(PROXY)) return u;
                  return PROXY + encodeURIComponent(new URL(u, BASE).href);
                } catch (e) { return u; }
              }
              const origFetch = window.fetch;
              window.fetch = function(input, init) {
                if (typeof input === 'string') input = wrap(input);
                else if (input && input.url) input = new Request(wrap(input.url), input);
                return origFetch.call(this, input, init);
              };
              const origOpen = XMLHttpRequest.prototype.open;
              XMLHttpRequest.prototype.open = function(method, url) {
                arguments[1] = wrap(url);
                return origOpen.apply(this, arguments);
              };
            })();
          </script>
        `;

        body = body.replace(/(href|src|action)=["']([^"']+)["']/gi, (match, attr, val) => {
          if (val.startsWith('data:') || val.startsWith('javascript:') || val.startsWith('#')) return match;
          try {
            const resolved = new URL(val, baseUrl.href).href;
            return `${attr}="${proxyOrigin}/proxy?url=${encodeURIComponent(resolved)}"`;
          } catch (e) {
            return match;
          }
        });

        body = body.replace(/<head[^>]*>/i, (match) => `${match}\n${injectScript}`);
        res.writeHead(proxyRes.statusCode, headers);
        res.end(body);
      });
    } else if (contentType.includes('text/css')) {
      let css = '';
      proxyRes.setEncoding('utf8');
      proxyRes.on('data', (chunk) => (css += chunk));
      proxyRes.on('end', () => {
        css = css.replace(/url\(["']?([^"')]+)["']?\)/gi, (match, val) => {
          if (val.startsWith('data:')) return match;
          try {
            const resolved = new URL(val, baseUrl.href).href;
            return `url("${proxyOrigin}/proxy?url=${encodeURIComponent(resolved)}")`;
          } catch (e) {
            return match;
          }
        });
        res.writeHead(proxyRes.statusCode, headers);
        res.end(css);
      });
    } else {
      res.writeHead(proxyRes.statusCode, headers);
      proxyRes.pipe(res);
    }
  });
});

server.listen(PORT, () => console.log(`EmbedEngine proxy listening on port ${PORT}`));
