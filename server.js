// EmbedEngine: serves the app (index.html, sw.js) and the proxy from one origin.
//
// Proxied address format:  /p/https/example.com/path?query
//
// Optional environment variables:
//   PORT            port to listen on (Render sets this)
//   ALLOW_WEBRTC=1  turn WebRTC back on. It connects directly, NOT via the proxy.
//   ALLOW_PRIVATE=1 allow private/local addresses (local testing only)

const http = require('http');
const https = require('https');
const fs = require('fs');
const path = require('path');
const net = require('net');
const dns = require('dns');
const zlib = require('zlib');
const crypto = require('crypto');
const { pipeline } = require('stream');
const acorn = require('acorn');

const PORT = process.env.PORT || 3000;
const ALLOW_WEBRTC = process.env.ALLOW_WEBRTC === '1';
const ALLOW_PRIVATE = process.env.ALLOW_PRIVATE === '1';
const MAX_REWRITE = 30 * 1024 * 1024; // larger pages/scripts are refused, not buffered
const MAX_TOKENIZE = 20 * 1024 * 1024; // larger scripts use the quick rewrite

/* ------------------------------------------------------------------ *
 * Addresses
 * ------------------------------------------------------------------ */

function wrapUrl(url, origin) {
  const u = new URL(url);
  return `${origin}/p/${u.protocol.slice(0, -1)}/${u.host}${u.pathname}${u.search}${u.hash}`;
}

function parseProxyPath(raw) {
  const m = /^\/p\/(https?)\/([^/?#@]+)([^#]*)/.exec(raw);
  if (!m) return null;
  try {
    const url = new URL(`${m[1]}://${m[2]}${m[3].startsWith('/') ? '' : '/'}${m[3]}`);
    return { url, needsSlash: !m[3].startsWith('/') };
  } catch { return null; }
}

function unwrapReferer(value) {
  try {
    const u = new URL(value);
    const parsed = parseProxyPath(u.pathname + u.search);
    return parsed ? parsed.url : null;
  } catch { return null; }
}

function originOf(req) {
  const proto = String(req.headers['x-forwarded-proto'] || 'http').split(',')[0].trim();
  return `${proto === 'https' ? 'https' : 'http'}://${req.headers.host}`;
}

/* ------------------------------------------------------------------ *
 * Keep the proxy away from private networks
 * ------------------------------------------------------------------ */

const blocked = new net.BlockList();
[['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16],
 ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.168.0.0', 16], ['198.18.0.0', 15], ['224.0.0.0', 3]]
  .forEach(([a, n]) => blocked.addSubnet(a, n, 'ipv4'));
[['::', 127], ['64:ff9b::', 96], ['fc00::', 7], ['fe80::', 10], ['ff00::', 8]]
  .forEach(([a, n]) => blocked.addSubnet(a, n, 'ipv6'));

function isPrivate(ip) {
  if (ALLOW_PRIVATE) return false;
  return blocked.check(ip, net.isIP(ip) === 6 ? 'ipv6' : 'ipv4');
}

function safeLookup(hostname, options, callback) {
  dns.lookup(hostname, { ...options, all: true }, (err, list) => {
    if (err) return callback(err);
    const ok = list.filter((a) => !isPrivate(a.address));
    if (!ok.length) return callback(new Error('That address is not allowed'));
    if (options.all) callback(null, ok);
    else callback(null, ok[0].address, ok[0].family);
  });
}

const agentOptions = { keepAlive: true, maxSockets: 64, maxFreeSockets: 16 };
const agents = { 'http:': new http.Agent(agentOptions), 'https:': new https.Agent(agentOptions) };

function openRequest(url, method, headers, upgrade) {
  const hostname = url.hostname.replace(/^\[|\]$/g, '');
  if (net.isIP(hostname) && isPrivate(hostname)) throw new Error('That address is not allowed');
  return (url.protocol === 'https:' ? https : http).request({
    hostname,
    port: url.port || (url.protocol === 'https:' ? 443 : 80),
    path: url.pathname + url.search,
    method,
    headers,
    lookup: safeLookup,
    agent: upgrade ? false : agents[url.protocol]
  });
}

/* ------------------------------------------------------------------ *
 * Headers and cookies
 * ------------------------------------------------------------------ */

const DROP_REQUEST = /^(host|connection|keep-alive|proxy-.*|te|trailer|transfer-encoding|upgrade|origin|referer|cookie|accept-encoding|priority|forwarded|via|x-real-ip|x-request-start|true-client-ip|cdn-loop|service-worker.*|x-ee-.*|x-forwarded-.*|cf-.*|render-.*|rndr-.*|sec-fetch-.*)$/;

const DROP_RESPONSE = new Set([
  'connection', 'keep-alive', 'transfer-encoding', 'set-cookie', 'location', 'refresh', 'link', 'alt-svc',
  'content-security-policy', 'content-security-policy-report-only', 'x-frame-options', 'x-xss-protection',
  'strict-transport-security', 'public-key-pins', 'clear-site-data', 'permissions-policy', 'feature-policy',
  'document-policy', 'cross-origin-opener-policy', 'cross-origin-opener-policy-report-only',
  'cross-origin-embedder-policy', 'cross-origin-embedder-policy-report-only', 'cross-origin-resource-policy',
  'origin-agent-cluster', 'referrer-policy', 'service-worker-allowed', 'report-to', 'reporting-endpoints', 'nel',
  'sourcemap', 'x-sourcemap'
]);

// Cookies live in the visitor's browser, limited to /p/<scheme>/<host>/ so one
// site never receives another site's cookies.
function rewriteSetCookie(line, target, secure) {
  const parts = line.split(';').map((s) => s.trim());
  const out = [parts.shift().replace(/^__Host-/, 'eeH-').replace(/^__Secure-/, 'eeS-')];
  let cookiePath = '/';
  for (const part of parts) {
    const [key, ...rest] = part.split('=');
    const name = key.toLowerCase();
    if (name === 'path') { if (rest.join('=').startsWith('/')) cookiePath = rest.join('='); }
    else if (!['domain', 'samesite', 'secure', 'partitioned'].includes(name)) out.push(part);
  }
  out.push(`Path=/p/${target.protocol.slice(0, -1)}/${target.host}${cookiePath}`);
  if (secure) out.push('SameSite=None', 'Secure', 'Partitioned');
  return out.join('; ');
}

function buildRequestHeaders(req, target) {
  const headers = {};
  for (const [k, v] of Object.entries(req.headers)) if (!DROP_REQUEST.test(k)) headers[k] = v;
  headers.host = target.host;

  const enc = String(req.headers['accept-encoding'] || '').split(',')
    .map((s) => s.trim()).filter((s) => /^(gzip|deflate|br)\b/.test(s));
  headers['accept-encoding'] = enc.join(', ') || 'identity';

  if (req.headers.cookie) {
    headers.cookie = req.headers.cookie.replace(/(^|;\s*)eeH-/g, '$1__Host-').replace(/(^|;\s*)eeS-/g, '$1__Secure-');
  }

  let ref = null;
  try { ref = new URL(req.headers['x-ee-ref']); } catch { ref = unwrapReferer(req.headers.referer); }
  if (ref) {
    headers.referer = ref.origin === target.origin ? ref.origin + ref.pathname + ref.search : ref.origin + '/';
    const cors = req.headers['x-ee-mode'] === 'cors' && ref.origin !== target.origin;
    if (cors || !['GET', 'HEAD'].includes(req.method)) headers.origin = ref.origin;
  }
  return headers;
}

// The browser enforces this: whatever slips past the rewriting is blocked
// instead of connecting directly.
function pageCsp(origin) {
  const ws = origin.replace(/^http/, 'ws');
  return [
    `connect-src 'self' https: http: data: blob: ${ws}`,
    "frame-src 'self' blob: data:",
    "object-src 'self' blob: data:",
    "worker-src 'self' blob:",
    "form-action 'self'",
    origin.startsWith('https:') ? 'upgrade-insecure-requests' : ''
  ].filter(Boolean).join('; ');
}

/* ------------------------------------------------------------------ *
 * JavaScript rewriting
 *
 * Sites read window.location to decide what to load, or to check that they
 * run on their own domain. Their code is adjusted to see the real address:
 *   x.location        -> x.__eeLoc
 *   location.href     -> __eeB(location).href
 *   x.postMessage(..) -> x.postMessage(...__eeA(..))
 * ------------------------------------------------------------------ */

const NEEDS_REWRITE = /\blocation\b|\bpostMessage\b|\btop\b/;
const GLOBAL_NAMES = new Set(['window', 'self', 'globalThis']);
const BEFORE_VALUE = new Set(['=', 'return', '&&', '||', '??', '==', '!=', '===', '!==', '?']);
const MEMBER_NEXT = new Set(['.', '?.', '[']);
const COMPARE = new Set(['==', '!=', '===', '!==']);

// Used only if the page's own helpers are missing (e.g. inside a blank iframe).
const JS_PROLOGUE = 'self.__eeB||(self.__eeB=function(x){return x},self.__eeA=function(){return[].slice.call(arguments)},' +
  'Object.defineProperty(self,"__eeTop",{get:function(){return self.top},configurable:true}),' +
  'Object.defineProperty(Object.prototype,"__eeLoc",{get:function(){return this.location},set:function(v){this.location=v},configurable:true}));';

function rewriteJs(code, prologue) {
  if (!NEEDS_REWRITE.test(code)) return code;
  let out;
  try {
    if (code.length > MAX_TOKENIZE) throw new Error('too large');
    out = rewriteTokens(code);
  } catch {
    out = code.replace(/\b(window|document|self|globalThis)\.location\b/g, '$1.__eeLoc');
  }
  if (!prologue || out === code) return out;
  const strict = /^(?:\s|\/\*[\s\S]*?\*\/|\/\/[^\n]*\n)*(["'])use strict\1/.test(code);
  return (strict ? '"use strict";' : '') + JS_PROLOGUE + out;
}

function rewriteTokens(code) {
  const tokens = acorn.tokenizer(code, {
    ecmaVersion: 'latest', sourceType: 'script', allowHashBang: true, allowReturnOutsideFunction: true
  });
  const EMPTY = { text: '', start: 0, end: 0 };
  const read = () => {
    const t = tokens.getToken();
    if (t.type === acorn.tokTypes.eof) return null;
    // Strings and templates never match the names below.
    const plain = t.type !== acorn.tokTypes.string && t.type !== acorn.tokTypes.template && t.type !== acorn.tokTypes.regexp;
    return { text: plain && t.end - t.start < 16 ? code.slice(t.start, t.end) : '', start: t.start, end: t.end };
  };

  let out = '', last = 0;
  const put = (from, to, text) => { out += code.slice(last, from) + text; last = to; };
  const parens = [];
  let wrapNext = false;
  let before = EMPTY, prev = EMPTY, cur = read();

  while (cur) {
    const next = read() || EMPTY;
    const t = cur.text;
    const member = prev.text === '.' || prev.text === '?.';

    if (t === '(') {
      parens.push(wrapNext);
      if (wrapNext) put(cur.end, cur.end, '...__eeA(');
      wrapNext = false;
    } else if (t === ')') {
      if (parens.pop()) put(cur.start, cur.start, ')');
    } else if (t === 'location') {
      if (member) put(cur.start, cur.end, '__eeLoc');
      else if (MEMBER_NEXT.has(next.text) ||
        (BEFORE_VALUE.has(prev.text) && next.text !== '=' && next.text !== '=>')) {
        put(cur.start, cur.end, '__eeB(location)');
      }
    } else if (t === 'top') {
      if (member) { if (GLOBAL_NAMES.has(before.text)) put(cur.start, cur.end, '__eeTop'); }
      else if (MEMBER_NEXT.has(next.text) || COMPARE.has(next.text) || COMPARE.has(prev.text)) {
        put(cur.start, cur.end, '__eeB(top)');
      }
    } else if (t === 'postMessage' && member && next.text === '(') {
      wrapNext = true;
    }
    before = prev; prev = cur; cur = next === EMPTY ? null : next;
  }
  return out + code.slice(last);
}

// Rewriting a big game script is slow on a small server, so keep the results.
const jsCache = new Map();
let jsCacheSize = 0;
function rewriteJsCached(code) {
  if (code.length < 20000) return rewriteJs(code, true);
  const key = crypto.createHash('sha1').update(code).digest('base64');
  let result = jsCache.get(key);
  if (result !== undefined) { jsCache.delete(key); jsCache.set(key, result); return result; }
  result = rewriteJs(code, true);
  jsCache.set(key, result);
  jsCacheSize += result.length;
  for (const [k, v] of jsCache) {
    if (jsCacheSize <= 40e6) break;
    jsCache.delete(k); jsCacheSize -= v.length;
  }
  return result;
}

/* ------------------------------------------------------------------ *
 * HTML rewriting
 * ------------------------------------------------------------------ */

const CLIENT_TAG = '<script src="/__ee/client.js"></script>';
const attrPattern = (name) => new RegExp(`(\\s${name}\\s*=\\s*)(?:"([^"]*)"|'([^']*)'|([^\\s"'>]+))`, 'i');
const ATTR = Object.fromEntries(['src', 'href', 'action', 'type', 'http-equiv', 'content', 'srcdoc'].map((n) => [n, attrPattern(n)]));

function getAttr(tag, name) {
  const m = ATTR[name].exec(tag);
  return m ? (m[2] ?? m[3] ?? m[4] ?? '').replace(/&amp;/g, '&') : null;
}
function setAttr(tag, name, value) {
  return tag.replace(ATTR[name], (m, lead) => `${lead}"${value.replace(/&/g, '&amp;').replace(/"/g, '&quot;')}"`);
}

function rewriteHtml(html, pageUrl, origin) {
  let base = pageUrl;
  let injected = false;
  const wrap = (value) => {
    try {
      const u = new URL(value.trim(), base);
      return /^https?:$/.test(u.protocol) && u.origin !== origin ? wrapUrl(u.href, origin) : value;
    } catch { return value; }
  };
  const wrapAttr = (tag, name) => {
    const v = getAttr(tag, name);
    return v ? setAttr(tag, name, wrap(v)) : tag;
  };

  const pattern = /<!--[\s\S]*?-->|(<script\b(?:[^>"']|"[^"]*"|'[^']*')*>)([\s\S]*?)(<\/script\s*>)|<style\b[^>]*>[\s\S]*?<\/style\s*>|<([a-z][\w:-]*)(?:[^>"']|"[^"]*"|'[^']*')*>/gi;

  const out = html.replace(pattern, (all, open, code, close, tagName) => {
    if (all.startsWith('<!--')) return all;
    const name = (tagName || '').toLowerCase();
    if (name === 'html') return all;
    if (name === 'head' && !injected) { injected = true; return all + CLIENT_TAG; }

    let result = all;
    if (open) {
      const type = (getAttr(open, 'type') || '').trim().toLowerCase();
      const isJs = !type || type === 'module' || /^(text|application)\/(x-)?(java|ecma)script/.test(type);
      result = open.replace(/\sintegrity\s*=\s*("[^"]*"|'[^']*'|[^\s>]+)/i, '') +
        (isJs && code.trim() ? rewriteJs(code, false) : code) + close;
    } else if (name === 'base') {
      const href = getAttr(all, 'href');
      if (href) { try { base = new URL(href, pageUrl).href; } catch {} result = setAttr(all, 'href', wrapUrl(base, origin)); }
    } else if (name === 'link') {
      result = all.replace(/\sintegrity\s*=\s*("[^"]*"|'[^']*'|[^\s>]+)/i, '');
    } else if (name === 'iframe' || name === 'frame') {
      result = wrapAttr(all, 'src');
      const doc = getAttr(all, 'srcdoc');
      if (doc) result = result.replace(ATTR.srcdoc, (m, lead) => m.replace(lead, '').replace(/^["']?/, (q) => `${lead}${q}${CLIENT_TAG.replace(/"/g, '&quot;')}`));
    } else if (name === 'form') {
      result = wrapAttr(all, 'action');
    } else if (name === 'meta') {
      const equiv = (getAttr(all, 'http-equiv') || '').toLowerCase();
      if (equiv.startsWith('content-security-policy')) result = '';
      else if (equiv === 'refresh') {
        const content = getAttr(all, 'content') || '';
        result = setAttr(all, 'content', content.replace(/(url\s*=\s*)["']?([^"']+)["']?/i, (m, a, u) => a + wrap(u)));
      }
    }
    if (!injected) { injected = true; result = CLIENT_TAG + result; }
    return result;
  });
  return injected ? out : CLIENT_TAG + out;
}

/* ------------------------------------------------------------------ *
 * Code that runs inside every proxied page, frame and worker.
 * It is sent to the browser with toString(), so it can only use cfg.
 * ------------------------------------------------------------------ */

function eeClient(cfg) {
  const G = self;
  if (G.__ee) { if (G.__ee.attach) G.__ee.attach(); return; }
  const PO = G.origin;
  if (!PO || PO === 'null') return;

  const isPage = typeof document !== 'undefined';
  const realLoc = G.location;
  const realParent = isPage ? G.parent : null;
  const def = (obj, key, desc) => { try { Object.defineProperty(obj, key, { configurable: true, ...desc }); } catch (e) {} };
  const getter = (proto, key) => { const d = proto && Object.getOwnPropertyDescriptor(proto, key); return d && d.get; };
  const baseUriGet = isPage ? getter(Node.prototype, 'baseURI') : null;

  let parentEe = null;
  if (isPage && realParent !== G) { try { parentEe = realParent.__ee || null; } catch (e) {} }

  /* ---- addresses ---- */
  const dec = (href) => {
    if (!href.startsWith(PO + '/p/')) return '';
    const m = /^(https?)\/([^/?#]+)([\s\S]*)$/.exec(href.slice(PO.length + 3));
    return m ? m[1] + '://' + m[2] + (m[3][0] === '/' ? '' : '/') + m[3] : '';
  };
  const base = () => dec(realLoc.href) || G.__eeBase || (parentEe ? parentEe.base() : '') || 'about:blank';
  // Absolute address as the browser sees it -> the website's real address.
  const real = (u) => {
    if (u !== PO && !u.startsWith(PO + '/')) return u;
    return dec(u) || new URL(u.slice(PO.length) || '/', base()).href;
  };
  const enc = (u) => {
    const x = new URL(u);
    if ((x.protocol !== 'https:' && x.protocol !== 'http:') || x.origin === PO) return u;
    return PO + '/p/' + x.protocol.slice(0, -1) + '/' + x.host + x.pathname + x.search + x.hash;
  };
  const wrap = (u) => {
    try {
      const s = String(u);
      if (/^\s*(javascript|data|blob|about|mailto|tel):/i.test(s)) return s;
      return enc(real(new URL(s, isPage ? baseUriGet.call(document) : base()).href));
    } catch (e) { return u; }
  };
  const siteOrigin = () => { try { return new URL(base()).origin; } catch (e) { return PO; } };
  const navigate = (u, replace) => realLoc[replace ? 'replace' : 'assign'](wrap(u));

  /* ---- a location object showing the real address ---- */
  const loc = Object.create(typeof Location !== 'undefined' ? Location.prototype : Object.prototype);
  ['protocol', 'host', 'hostname', 'port', 'pathname', 'search', 'hash', 'origin'].forEach((key) => {
    def(loc, key, {
      enumerable: true,
      get: () => new URL(base())[key],
      set: key === 'origin' ? undefined : (v) => {
        if (key === 'hash') { realLoc.hash = v; return; }
        const u = new URL(base()); u[key] = v; navigate(u.href);
      }
    });
  });
  def(loc, 'href', { enumerable: true, get: base, set: (v) => navigate(v) });
  def(loc, 'assign', { value: (v) => navigate(v) });
  def(loc, 'replace', { value: (v) => navigate(v, true) });
  def(loc, 'reload', { value: () => realLoc.reload() });
  def(loc, 'toString', { value: base });
  def(loc, 'ancestorOrigins', { value: { length: 0, item: () => null, contains: () => false } });
  def(loc, Symbol.toPrimitive, { value: base });

  const ee = { base, wrap, navigate, loc, origin: siteOrigin };
  ee.top = parentEe ? parentEe.top : G;
  ee.send = parentEe ? parentEe.send : (msg) => { if (realParent && realParent !== G) realParent.postMessage(msg, '*'); };
  ee.inApp = parentEe ? parentEe.inApp : Boolean(realParent && realParent !== G);
  def(G, '__ee', { value: ee });

  const spoof = () => isPage || Boolean(dec(realLoc.href));
  const realTop = isPage ? G.top : null;
  def(G, '__eeB', { value: (x) => (x === realLoc && spoof() ? loc : x === realTop && isPage ? ee.top : x) });
  def(G, '__eeA', {
    value: (...args) => {
      if (typeof args[1] === 'string' && /^https?:/i.test(args[1])) args[1] = '*';
      else if (args[1] && typeof args[1].targetOrigin === 'string' && args[1].targetOrigin !== '/') args[1] = { ...args[1], targetOrigin: '*' };
      return args;
    }
  });
  def(G, '__eeTop', { get: () => ee.top });
  def(Object.prototype, '__eeLoc', {
    get() { 'use strict'; return (this === G || (isPage && this === document)) && spoof() ? loc : this.location; },
    set(v) {
      'use strict';
      if ((this === G || (isPage && this === document)) && spoof()) navigate(v); else this.location = v;
    }
  });
  def(G, 'origin', { get: siteOrigin, set: (v) => def(G, 'origin', { value: v, writable: true }) });

  /* ---- WebSockets go through the proxy too ---- */
  if (G.WebSocket) {
    const NativeWS = G.WebSocket;
    const wsWrap = (u) => {
      const a = new URL(String(u), base().replace(/^http/, 'ws'));
      a.protocol = a.protocol.replace('http', 'ws');
      if (a.host === new URL(PO).host) a.host = new URL(base()).host;
      a.hash = '';
      return PO.replace(/^http/, 'ws') + '/p/' + (a.protocol === 'wss:' ? 'https' : 'http') + '/' + a.host + a.pathname +
        a.search + (a.search ? '&' : '?') + '__eeo=' + encodeURIComponent(siteOrigin());
    };
    const urlGet = getter(NativeWS.prototype, 'url');
    def(NativeWS.prototype, 'url', {
      get() {
        const u = urlGet.call(this);
        return (dec(u.replace(/^ws/, 'http')) || u).replace(/^http/, 'ws').replace(/[?&]__eeo=[^&]*$/, '');
      }
    });
    const ProxyWS = new Proxy(NativeWS, {
      construct: (T, args, nt) => Reflect.construct(T, [wsWrap(args[0]), ...args.slice(1)], nt === ProxyWS ? T : nt)
    });
    def(NativeWS.prototype, 'constructor', { value: ProxyWS, writable: true });
    def(G, 'WebSocket', { value: ProxyWS, writable: true });
  }

  // These cannot be tunnelled, so they are removed and games use WebSockets.
  def(G, 'WebTransport', { value: undefined, writable: true });
  if (!cfg.webrtc) ['RTCPeerConnection', 'webkitRTCPeerConnection'].forEach((k) => { if (k in G) def(G, k, { value: undefined, writable: true }); });

  /* ---- workers ---- */
  const blobs = new Map();
  if (G.Blob && URL.createObjectURL) {
    const create = URL.createObjectURL, revoke = URL.revokeObjectURL;
    URL.createObjectURL = function (b) {
      const u = create.call(URL, b);
      if (b instanceof Blob && (!b.type || /script/i.test(b.type))) blobs.set(u, b);
      return u;
    };
    URL.revokeObjectURL = function (u) { blobs.delete(String(u)); return revoke.call(URL, u); };
    ['Worker', 'SharedWorker'].forEach((name) => {
      const Native = G[name];
      if (!Native) return;
      const P = new Proxy(Native, {
        construct(T, args, nt) {
          let u = String(args[0]);
          if (blobs.has(u)) {
            const client = JSON.stringify(PO + '/__ee/client.js?base=' + encodeURIComponent(base()));
            const isModule = args[1] && args[1].type === 'module';
            const pre = isModule
              ? 'import ' + client + ';\n'
              : 'try{importScripts(' + client + ')}catch(e){}\n';
            u = create.call(URL, new Blob([pre, blobs.get(u)], { type: 'text/javascript' }));
          } else u = wrap(u);
          return Reflect.construct(T, [u, ...args.slice(1)], nt === P ? T : nt);
        }
      });
      def(G, name, { value: P, writable: true });
    });
  }

  /* ---- addresses reported back to the site ---- */
  const unwrapGetter = (Ctor, key) => {
    const get = Ctor && getter(Ctor.prototype, key);
    if (!get) return;
    const d = Object.getOwnPropertyDescriptor(Ctor.prototype, key);
    def(Ctor.prototype, key, { ...d, get() { const u = get.call(this); try { return u ? real(u) : u; } catch (e) { return u; } } });
  };
  unwrapGetter(G.Response, 'url');
  unwrapGetter(G.Request, 'url');
  unwrapGetter(G.XMLHttpRequest, 'responseURL');

  const originGet = G.MessageEvent && getter(MessageEvent.prototype, 'origin');
  if (originGet) def(MessageEvent.prototype, 'origin', {
    get() {
      const o = originGet.call(this);
      if (o !== PO) return o;
      try { if (this.source && this.source.__ee) return this.source.__ee.origin(); } catch (e) {}
      return siteOrigin();
    }
  });

  /* ---- storage is kept separate for each site ---- */
  if (G.IDBFactory) {
    const P = IDBFactory.prototype, open = P.open, del = P.deleteDatabase, list = P.databases;
    const pre = () => siteOrigin() + '|';
    P.open = function (name, ...rest) { return open.call(this, pre() + name, ...rest); };
    P.deleteDatabase = function (name) { return del.call(this, pre() + name); };
    if (list) P.databases = async function () {
      const p = pre();
      return (await list.call(this)).filter((d) => d.name.startsWith(p)).map((d) => ({ ...d, name: d.name.slice(p.length) }));
    };
  }
  if (!isPage) return;

  ['localStorage', 'sessionStorage'].forEach((name) => {
    let store;
    try { store = G[name]; } catch (e) { return; }
    const pre = () => 'ee|' + siteOrigin() + '|';
    const keys = () => { const p = pre(); return Object.keys(store).filter((k) => k.startsWith(p)).map((k) => k.slice(p.length)); };
    const api = {
      getItem: (k) => store.getItem(pre() + k),
      setItem: (k, v) => store.setItem(pre() + k, v),
      removeItem: (k) => store.removeItem(pre() + k),
      key: (i) => { const k = keys()[i]; return k === undefined ? null : k; },
      clear: () => keys().forEach((k) => store.removeItem(pre() + k))
    };
    const proxy = new Proxy(Object.create(Storage.prototype), {
      get: (t, k) => {
        if (k === 'length') return keys().length;
        if (typeof k === 'symbol') return t[k];
        if (Object.prototype.hasOwnProperty.call(api, k)) return api[k];
        const v = api.getItem(k);
        return v === null ? Object.prototype[k] : v;
      },
      set: (t, k, v) => { api.setItem(k, v); return true; },
      deleteProperty: (t, k) => { api.removeItem(k); return true; },
      has: (t, k) => typeof k !== 'symbol' && (k in api || api.getItem(k) !== null),
      ownKeys: keys,
      getOwnPropertyDescriptor: (t, k) => {
        const v = typeof k === 'symbol' ? null : api.getItem(k);
        return v === null ? undefined : { value: v, writable: true, enumerable: true, configurable: true };
      }
    });
    def(G, name, { get: () => proxy });
  });

  /* ---- document ---- */
  const cookie = Object.getOwnPropertyDescriptor(Document.prototype, 'cookie');
  def(Document.prototype, 'cookie', {
    get() { return cookie.get.call(this).replace(/(^|;\s*)eeH-/g, '$1__Host-').replace(/(^|;\s*)eeS-/g, '$1__Secure-'); },
    set(v) {
      const parts = String(v).split(';').map((s) => s.trim());
      const out = [parts.shift().replace(/^__Host-/, 'eeH-').replace(/^__Secure-/, 'eeS-')];
      parts.forEach((p) => {
        const name = p.split('=')[0].toLowerCase();
        if (name === 'path') {
          const s = new URL(base()), path = p.slice(p.indexOf('=') + 1);
          out.push('Path=/p/' + s.protocol.slice(0, -1) + '/' + s.host + (path[0] === '/' ? path : '/'));
        } else if (!['domain', 'samesite', 'secure', 'partitioned'].includes(name)) out.push(p);
      });
      if (PO.startsWith('https:')) out.push('SameSite=None', 'Secure', 'Partitioned');
      cookie.set.call(this, out.join('; '));
    }
  });
  const referrerGet = getter(Document.prototype, 'referrer');
  def(Document.prototype, 'URL', { get: base });
  def(Document.prototype, 'documentURI', { get: base });
  def(Document.prototype, 'domain', { get: () => new URL(base()).hostname, set() {} });
  def(Document.prototype, 'referrer', { get() { return dec(referrerGet.call(this)); } });
  def(Node.prototype, 'baseURI', { get() { const u = baseUriGet.call(this); return u && u.startsWith(PO) ? real(u) : u; } });

  ['HTMLScriptElement', 'HTMLImageElement', 'HTMLIFrameElement'].forEach((c) => unwrapGetter(G[c], 'src'));
  [G.HTMLAnchorElement, G.HTMLAreaElement].forEach((Ctor) => {
    const hrefGet = getter(Ctor.prototype, 'href');
    const read = (el) => { const u = hrefGet.call(el); try { return u ? real(u) : u; } catch (e) { return u; } };
    ['href', 'origin', 'protocol', 'host', 'hostname', 'port', 'pathname', 'search', 'hash'].forEach((key) => {
      const d = Object.getOwnPropertyDescriptor(Ctor.prototype, key);
      if (d) def(Ctor.prototype, key, { ...d, get() {
        const u = read(this);
        if (key === 'href' || !u) return key === 'href' ? u : d.get.call(this);
        try { return new URL(u)[key]; } catch (e) { return d.get.call(this); }
      } });
    });
    def(Ctor.prototype, 'toString', { value() { return read(this); }, writable: true });
  });

  /* ---- frames ---- */
  const prepare = (w) => {
    try { if (w && !w.__ee && w.document) w.eval('(' + eeClient + ')(' + JSON.stringify(cfg) + ')'); } catch (e) {}
    return w;
  };
  const FP = HTMLIFrameElement.prototype;
  const frameSrc = Object.getOwnPropertyDescriptor(FP, 'src');
  def(FP, 'src', { ...frameSrc, set(v) { frameSrc.set.call(this, wrap(v)); } });
  const srcdoc = Object.getOwnPropertyDescriptor(FP, 'srcdoc');
  const clientTag = '<script src="' + PO + '/__ee/client.js"></' + 'script>';
  if (srcdoc) def(FP, 'srcdoc', { ...srcdoc, set(v) { srcdoc.set.call(this, clientTag + v); } });
  const winGet = getter(FP, 'contentWindow'), docGet = getter(FP, 'contentDocument');
  def(FP, 'contentWindow', { get() { return prepare(winGet.call(this)); } });
  def(FP, 'contentDocument', { get() { prepare(winGet.call(this)); return docGet.call(this); } });

  const setAttribute = Element.prototype.setAttribute;
  Element.prototype.setAttribute = function (name, value) {
    const n = String(name).toLowerCase();
    if (n === 'src' && this instanceof HTMLIFrameElement) value = wrap(value);
    else if (n === 'srcdoc' && this instanceof HTMLIFrameElement) value = clientTag + value;
    // Scripts are adjusted on the way through, so their checksums no longer match.
    else if (n === 'integrity') return;
    return setAttribute.call(this, name, value);
  };
  [G.HTMLScriptElement, G.HTMLLinkElement].forEach((C) => def(C.prototype, 'integrity', { get: () => '', set() {} }));

  if (!parentEe) {
    def(G, 'parent', { get: () => G, set: (v) => def(G, 'parent', { value: v, writable: true }) });
    try { def(realParent, '__eeLoc', { get: () => loc, set: (v) => navigate(v) }); } catch (e) {}
  }
  def(G, 'frameElement', { get: () => {
    try { return parentEe ? [...realParent.document.querySelectorAll('iframe')].find((f) => f.contentWindow === G) || null : null; } catch (e) { return null; }
  } });

  /* ---- navigation ---- */
  ['pushState', 'replaceState'].forEach((name) => {
    const fn = History.prototype[name];
    History.prototype[name] = function (state, title, url) {
      return url === undefined || url === null ? fn.call(this, state, title) : fn.call(this, state, title, wrap(url));
    };
  });

  const nativeOpen = G.open;
  G.open = function (url, target, features) {
    if (!url || /^\s*(about|blob|data|javascript):/i.test(url)) return nativeOpen.call(G, url, target, features);
    if (target === '_self') { navigate(url); return G; }
    if (target === '_top' || target === '_parent') { ee.top.__ee.navigate(wrap(url)); return ee.top; }
    if (!ee.inApp) return nativeOpen.call(G, wrap(url), target, features);
    ee.send({ __ee: 'open', url: dec(wrap(url)) });
    return null;
  };

  const fixForm = (form, button) => {
    const action = form.getAttribute('action');
    if (action) setAttribute.call(form, 'action', wrap(action));
    if (button && button.getAttribute && button.getAttribute('formaction')) setAttribute.call(button, 'formaction', wrap(button.getAttribute('formaction')));
    if (ee.inApp && /^_(blank|top)$/.test(form.getAttribute('target') || '')) setAttribute.call(form, 'target', '_self');
  };
  const submit = HTMLFormElement.prototype.submit;
  HTMLFormElement.prototype.submit = function () { fixForm(this); return submit.call(this); };

  const ctl = navigator.serviceWorker;
  const controlled = !ctl || Boolean(ctl.controller);
  if (ctl) {
    // Sites may not install, or remove, service workers on this origin.
    const S = ServiceWorkerContainer.prototype;
    S.register = () => Promise.reject(new DOMException('Service workers are disabled', 'SecurityError'));
    S.getRegistration = () => Promise.resolve(undefined);
    S.getRegistrations = () => Promise.resolve([]);
    def(S, 'controller', { get: () => null });
    def(S, 'ready', { get: () => new Promise(() => {}) });
  }

  const linkOf = (e) => e.composedPath().find((n) => n instanceof HTMLAnchorElement || n instanceof HTMLAreaElement);
  const onClick = (e) => {
    const a = linkOf(e);
    if (!a || e.defaultPrevented || !a.getAttribute('href')) return;
    const url = wrap(a.getAttribute('href'));
    const site = dec(url);
    if (!site) return;
    const target = (a.getAttribute('target') || '').toLowerCase();
    if (a.hasAttribute('download')) { setAttribute.call(a, 'href', url); return; }
    const newTab = target === '_blank' || e.button === 1 || e.ctrlKey || e.metaKey;
    if (newTab && ee.inApp) { e.preventDefault(); ee.send({ __ee: 'open', url: site }); }
    else if (target === '_top' || target === '_parent') { e.preventDefault(); ee.top.__ee.navigate(url); }
    else setAttribute.call(a, 'href', url);
  };

  if (G.navigation && navigation.addEventListener) {
    // Safety net for anything else that tries to leave the proxy.
    navigation.addEventListener('navigate', (e) => {
      const url = e.destination.url;
      if (!/^https?:/.test(url) || url.startsWith(PO + '/p/') || url.startsWith(PO + '/__ee/')) return;
      if (!e.cancelable || e.navigationType === 'traverse' || e.formData) return;
      e.preventDefault();
      setTimeout(() => navigate(url, e.navigationType === 'replace'), 0);
    });
  }

  ee.attach = () => {
    const doc = document;
    if (doc.__eeDone) return;
    def(doc, '__eeDone', { value: true });
    if (doc.currentScript && doc.currentScript.src.includes('/__ee/')) doc.currentScript.remove();
    G.addEventListener('click', onClick);
    G.addEventListener('auxclick', onClick);
    G.addEventListener('submit', (e) => { if (!e.defaultPrevented) fixForm(e.target, e.submitter); });
    const fixFrame = (f) => {
      const s = f.getAttribute('src');
      if (s) { const w = wrap(s); if (w !== s && /^https?:/.test(w)) setAttribute.call(f, 'src', w); }
    };
    new MutationObserver((list) => {
      for (const m of list) for (const n of m.addedNodes) {
        if (n.nodeType !== 1) continue;
        if (n.tagName === 'IFRAME') fixFrame(n);
        else if (n.firstElementChild) n.querySelectorAll('iframe[src]').forEach(fixFrame);
      }
    }).observe(doc, { childList: true, subtree: true });
  };
  ee.attach();

  // Without the service worker (e.g. after Shift+Reload) requests would skip
  // the proxy, so go back through the start page.
  if (!controlled && dec(realLoc.href)) {
    G.stop();
    realLoc.replace(PO + '/__ee/go#' + encodeURIComponent(base()));
    return;
  }

  if (!parentEe && ee.inApp) {
    let lastUrl = '', lastTitle = '';
    const report = () => {
      const url = base(), title = document.title;
      if (url === lastUrl && title === lastTitle) return;
      lastUrl = url; lastTitle = title;
      ee.send({ __ee: 'nav', url, title });
    };
    report();
    setInterval(report, 700);
  }
}

const CLIENT_JS = `(${eeClient})(${JSON.stringify({ webrtc: ALLOW_WEBRTC })});\n`;

/* ------------------------------------------------------------------ *
 * EmbedEngine's own pages
 * ------------------------------------------------------------------ */

const PAGE_STYLE = `<style>body{margin:0;height:100vh;display:grid;place-items:center;background:#0d0f14;color:#f1f5f9;font:15px/1.5 system-ui,sans-serif;text-align:center}
div{max-width:460px;padding:24px}h1{font-size:20px;margin:0 0 8px}p{color:#94a3b8;margin:0;overflow-wrap:anywhere}</style>`;

const GO_PAGE = `<!DOCTYPE html><meta charset="utf-8"><title>Loading...</title><meta name="viewport" content="width=device-width">${PAGE_STYLE}
<div><h1 id="h">Connecting...</h1><p id="p"></p></div>
<script>
(async function () {
  function fail(title, text) { document.getElementById('h').textContent = title; document.getElementById('p').textContent = text; }
  try {
    var u = new URL(decodeURIComponent(location.hash.slice(1)));
    if (!/^https?:$/.test(u.protocol)) throw new Error('Only http and https addresses work.');
    if (!('serviceWorker' in navigator)) return fail('This browser is not supported', 'EmbedEngine needs service workers. They are off in some private windows and on pages without https.');
    await navigator.serviceWorker.register('/sw.js', { scope: '/', updateViaCache: 'none' });
    await navigator.serviceWorker.ready;
    location.replace('/p/' + u.protocol.slice(0, -1) + '/' + u.host + u.pathname + u.search + u.hash);
  } catch (e) { fail('Could not open that page', e.message); }
})();
</script>`;

function errorPage(title, text) {
  const esc = (s) => String(s).replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
  return `<!DOCTYPE html><meta charset="utf-8"><title>${esc(title)}</title><meta name="viewport" content="width=device-width">${PAGE_STYLE}<div><h1>${esc(title)}</h1><p>${esc(text)}</p></div>`;
}

function sendBody(req, res, status, headers, body) {
  const accepts = /\bgzip\b/.test(req.headers['accept-encoding'] || '');
  const buffer = Buffer.from(body);
  const finish = (data, encoded) => {
    if (res.destroyed) return;
    const h = { ...headers, 'content-length': data.length };
    if (encoded) h['content-encoding'] = 'gzip';
    h.vary = 'accept-encoding';
    res.writeHead(status, h);
    res.end(req.method === 'HEAD' ? undefined : data);
  };
  if (!accepts || buffer.length < 1024) return finish(buffer, false);
  zlib.gzip(buffer, { level: 4 }, (err, zipped) => finish(err ? buffer : zipped, !err));
}

function sendFile(req, res, name, type, edit) {
  fs.readFile(path.join(__dirname, name), 'utf8', (err, text) => {
    if (err) return sendBody(req, res, 404, { 'content-type': 'text/plain' }, `${name} is missing next to server.js`);
    sendBody(req, res, 200, { 'content-type': type, 'cache-control': 'no-cache' }, edit ? edit(text) : text);
  });
}

/* ------------------------------------------------------------------ *
 * The proxy
 * ------------------------------------------------------------------ */

function proxy(req, res, target) {
  const origin = originOf(req);
  const secure = origin.startsWith('https:');
  const dest = String(req.headers['x-ee-dest'] || req.headers['sec-fetch-dest'] || '');
  const isDocument = dest ? /^(document|iframe|frame|embed|object)$/.test(dest) : /text\/html/.test(req.headers.accept || '');

  const fail = (status, title, text) => {
    if (res.headersSent) return res.destroy();
    if (isDocument) sendBody(req, res, status, { 'content-type': 'text/html; charset=utf-8' }, errorPage(title, text));
    else sendBody(req, res, status, { 'content-type': 'text/plain; charset=utf-8' }, `${title}: ${text}`);
  };
  if (target.host === req.headers.host) return fail(400, 'Nothing to load', 'EmbedEngine cannot proxy itself.');

  let up;
  try { up = openRequest(target, req.method, buildRequestHeaders(req, target)); }
  catch (e) { return fail(400, 'Could not open that page', e.message); }

  up.setTimeout(60000, () => { if (!res.headersSent) up.destroy(new Error('The site took too long to answer')); });
  up.on('error', (e) => fail(502, `Could not reach ${target.hostname}`, e.message));
  res.on('close', () => { if (!res.writableFinished) up.destroy(); });

  up.on('response', (r) => {
    const headers = {};
    for (const [k, v] of Object.entries(r.headers)) if (!DROP_RESPONSE.has(k)) headers[k] = v;
    for (const k of Object.keys(headers)) if (k.startsWith('access-control-')) delete headers[k];
    headers['referrer-policy'] = 'same-origin';
    if (r.headers['set-cookie']) headers['set-cookie'] = r.headers['set-cookie'].map((c) => rewriteSetCookie(c, target, secure));
    if (r.headers.location) {
      try {
        const to = new URL(r.headers.location, target);
        headers.location = /^https?:$/.test(to.protocol) ? wrapUrl(to.href, origin) : to.href;
      } catch {}
    }

    const type = String(r.headers['content-type'] || '').toLowerCase();
    const isWorker = /worker$/.test(dest);
    const isScript = dest === 'script' || isWorker || /(java|ecma)script/.test(type);
    const isHtml = isDocument && (/text\/html|application\/xhtml/.test(type) || !type);

    if (isDocument) headers['content-security-policy'] = pageCsp(origin);
    if (isDocument && r.headers['cf-mitigated'] === 'challenge') {
      r.resume();
      return fail(403, `${target.hostname} blocked the proxy`, 'This site is running a bot check that only passes on a direct connection.');
    }

    const noBody = req.method === 'HEAD' || r.statusCode === 204 || r.statusCode === 304;
    if (noBody || (!isHtml && !isScript) || r.statusCode === 206) {
      res.writeHead(r.statusCode, headers);
      return pipeline(r, res, () => {});
    }

    readBody(r, (err, buffer) => {
      if (err) return fail(502, `Could not load ${target.hostname}`, err.message);
      const text = decodeText(buffer, type, isHtml);
      let body;
      if (isHtml) body = rewriteHtml(text, target.href, origin);
      else body = (isWorker ? CLIENT_JS : '') + rewriteJsCached(text);
      delete headers['content-length'];
      delete headers['content-encoding'];
      delete headers['accept-ranges'];
      headers['content-type'] = `${type.split(';')[0] || 'text/html'}; charset=utf-8`;
      sendBody(req, res, r.statusCode, headers, body);
    });
  });
  pipeline(req, up, () => {});
}

function readBody(r, callback) {
  const encoding = String(r.headers['content-encoding'] || '').trim().toLowerCase();
  let stream = r;
  const done = (e, b) => { const cb = callback; callback = () => {}; cb(e, b); };
  if (encoding === 'br') stream = r.pipe(zlib.createBrotliDecompress());
  else if (encoding === 'gzip' || encoding === 'x-gzip') stream = r.pipe(zlib.createGunzip());
  else if (encoding === 'deflate') stream = r.pipe(zlib.createInflate());
  const chunks = [];
  let size = 0;
  stream.on('data', (c) => {
    size += c.length;
    if (size > MAX_REWRITE) { r.destroy(); return done(new Error('The file is too large')); }
    chunks.push(c);
  });
  stream.on('end', () => done(null, Buffer.concat(chunks)));
  stream.on('error', done);
  r.on('error', done);
  r.on('aborted', () => done(new Error('The connection was cut off')));
}

function decodeText(buffer, type, isHtml) {
  let charset = (/charset=["']?([\w-]+)/.exec(type) || [])[1];
  if (!charset && isHtml) charset = (/<meta[^>]+charset=["']?([\w-]+)/i.exec(buffer.toString('latin1', 0, 2048)) || [])[1];
  try { return new TextDecoder(charset || 'utf-8').decode(buffer); } catch { return buffer.toString('utf8'); }
}

const server = http.createServer((req, res) => {
  let pathname;
  try { pathname = new URL(req.url, 'http://x').pathname; } catch { res.writeHead(400); return res.end(); }

  if (pathname.startsWith('/p/')) {
    const parsed = parseProxyPath(req.url);
    if (!parsed) return sendBody(req, res, 400, { 'content-type': 'text/plain' }, 'Bad address');
    if (parsed.needsSlash) { res.writeHead(307, { location: wrapUrl(parsed.url.href, originOf(req)) }); return res.end(); }
    return proxy(req, res, parsed.url);
  }
  if (pathname === '/__ee/client.js') {
    // Workers made from a blob have no address, so they are told their site's.
    const base = new URL(req.url, 'http://x').searchParams.get('base');
    return sendBody(req, res, 200, { 'content-type': 'text/javascript; charset=utf-8', 'cache-control': 'no-cache' },
      (base ? `self.__eeBase=${JSON.stringify(base)};` : '') + CLIENT_JS);
  }
  if (pathname === '/__ee/go') return sendBody(req, res, 200, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-cache' }, GO_PAGE);
  if (pathname === '/sw.js' && req.headers['service-worker'] === 'script') return sendFile(req, res, 'sw.js', 'text/javascript; charset=utf-8');

  // "/something" requested by a proxied page belongs to that page's site.
  const from = unwrapReferer(req.headers.referer);
  if (from) { res.writeHead(307, { location: wrapUrl(new URL(req.url, from).href, originOf(req)) }); return res.end(); }

  if (pathname === '/' || pathname === '/index.html') {
    // Served from here, the app uses this server as its backend.
    return sendFile(req, res, 'index.html', 'text/html; charset=utf-8',
      (html) => html.replace(/(<meta name="ee-backend" content=")[^"]*/, '$1'));
  }
  if (pathname === '/sw.js') return sendFile(req, res, 'sw.js', 'text/javascript; charset=utf-8');
  if (pathname === '/proxy') { // links from the old version
    try {
      const to = new URL(new URL(req.url, 'http://x').searchParams.get('url'));
      res.writeHead(302, { location: '/__ee/go#' + encodeURIComponent(to.href) });
      return res.end();
    } catch {}
  }
  sendBody(req, res, 404, { 'content-type': 'text/plain' }, 'Not found');
});

/* ---- WebSocket tunnel (multiplayer) ---- */
server.on('upgrade', (req, socket, head) => {
  socket.on('error', () => socket.destroy());
  const refuse = (status) => socket.end(`HTTP/1.1 ${status}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n`);

  const m = /[?&]__eeo=([^&]*)$/.exec(req.url);
  const parsed = parseProxyPath(m ? req.url.slice(0, m.index) : req.url);
  if (!parsed || parsed.url.host === req.headers.host) return refuse('400 Bad Request');

  const headers = buildRequestHeaders(req, parsed.url);
  delete headers.referer;
  delete headers['accept-encoding'];
  headers.connection = 'Upgrade';
  headers.upgrade = 'websocket';
  try { headers.origin = new URL(decodeURIComponent(m[1])).origin; } catch { headers.origin = parsed.url.origin; }

  let up;
  try { up = openRequest(parsed.url, 'GET', headers, true); } catch { return refuse('403 Forbidden'); }
  up.setTimeout(30000, () => up.destroy(new Error('timeout')));
  up.on('error', () => (socket.writable ? refuse('502 Bad Gateway') : socket.destroy()));
  up.on('response', (r) => { r.resume(); refuse(`${r.statusCode} ${r.statusMessage || 'Error'}`); });
  socket.on('close', () => up.destroy());

  up.on('upgrade', (r, remote, remoteHead) => {
    let text = 'HTTP/1.1 101 Switching Protocols\r\n';
    for (let i = 0; i < r.rawHeaders.length; i += 2) {
      if (!/^set-cookie$/i.test(r.rawHeaders[i])) text += `${r.rawHeaders[i]}: ${r.rawHeaders[i + 1]}\r\n`;
    }
    socket.write(text + '\r\n');
    if (remoteHead.length) socket.write(remoteHead);
    if (head.length) remote.write(head);
    for (const s of [socket, remote]) { s.setNoDelay(true); s.setTimeout(0); s.setKeepAlive(true, 30000); }
    remote.on('error', () => socket.destroy());
    remote.on('close', () => socket.destroy());
    socket.on('close', () => remote.destroy());
    socket.pipe(remote).pipe(socket);
  });
  up.end();
});

server.on('clientError', (err, socket) => socket.destroy());
server.keepAliveTimeout = 65000;
server.listen(PORT, () => console.log(`EmbedEngine listening on port ${PORT}`));
