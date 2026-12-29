const fs = require('node:fs');
const path = require('node:path');
const http = require('node:http');
const https = require('node:https');
const dns = require('node:dns').promises;
const net = require('node:net');
const { timingSafeEqual } = require('node:crypto');

const ROOT = __dirname;
const ENV_PATH = path.join(ROOT, '.env');
const ALLOWLIST_PATH = path.join(ROOT, 'allowlist.json');

function loadEnvFile() {
  if (!fs.existsSync(ENV_PATH)) return;

  const contents = fs.readFileSync(ENV_PATH, 'utf8');
  for (const line of contents.split(/\r?\n/)) {
    const match = line.match(/^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$/);
    if (!match || Object.hasOwn(process.env, match[1])) continue;

    let value = match[2];
    if (
      (value.startsWith('"') && value.endsWith('"')) ||
      (value.startsWith("'") && value.endsWith("'"))
    ) {
      value = value.slice(1, -1);
    } else {
      value = value.replace(/\s+#.*$/, '').trim();
    }

    process.env[match[1]] = value;
  }
}

function readAllowlist() {
  const config = JSON.parse(fs.readFileSync(ALLOWLIST_PATH, 'utf8'));
  if (!config || !Array.isArray(config.domains)) {
    throw new Error('allowlist.json must contain a "domains" array.');
  }

  return new Set(
    config.domains.map((domain) => {
      if (typeof domain !== 'string' || domain.length === 0 || domain.includes('*')) {
        throw new Error('Each allowlisted domain must be a non-empty exact hostname.');
      }

      const hostname = domain.toLowerCase().replace(/\.$/, '');
      if (
        net.isIP(hostname) ||
        !hostname.includes('.') ||
        hostname.length > 253 ||
        hostname.split('.').some((label) =>
          !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(label),
        )
      ) {
        throw new Error(`Invalid allowlisted domain: ${domain}`);
      }
      return hostname;
    }),
  );
}

const blockedIPv4 = new net.BlockList();
for (const [subnet, prefix] of [
  ['0.0.0.0', 8],
  ['10.0.0.0', 8],
  ['100.64.0.0', 10],
  ['127.0.0.0', 8],
  ['169.254.0.0', 16],
  ['172.16.0.0', 12],
  ['192.0.0.0', 24],
  ['192.0.2.0', 24],
  ['192.88.99.0', 24],
  ['192.168.0.0', 16],
  ['198.18.0.0', 15],
  ['198.51.100.0', 24],
  ['203.0.113.0', 24],
  ['224.0.0.0', 4],
  ['240.0.0.0', 4],
]) {
  blockedIPv4.addSubnet(subnet, prefix, 'ipv4');
}

const globalIPv6 = new net.BlockList();
globalIPv6.addSubnet('2000::', 3, 'ipv6');
const blockedIPv6 = new net.BlockList();
for (const [subnet, prefix] of [
  ['2001::', 23],
  ['2001:db8::', 32],
  ['2002::', 16],
]) {
  blockedIPv6.addSubnet(subnet, prefix, 'ipv6');
}

function isPublicAddress(address) {
  const family = net.isIP(address);
  if (family === 4) return !blockedIPv4.check(address, 'ipv4');
  if (family === 6) {
    return globalIPv6.check(address, 'ipv6') && !blockedIPv6.check(address, 'ipv6');
  }
  return false;
}

function sendError(response, statusCode, message) {
  response.writeHead(statusCode, { 'content-type': 'application/json; charset=utf-8' });
  response.end(JSON.stringify({ error: message }));
}

function isAuthorized(request, apiKey) {
  const supplied = request.headers['x-api-key'];
  if (typeof supplied !== 'string') return false;

  const expectedBuffer = Buffer.from(apiKey);
  const suppliedBuffer = Buffer.from(supplied);
  return (
    expectedBuffer.length === suppliedBuffer.length &&
    timingSafeEqual(expectedBuffer, suppliedBuffer)
  );
}

function getForwardedHeaders(headers) {
  const hopByHopHeaders = new Set([
    'connection',
    'keep-alive',
    'proxy-authenticate',
    'proxy-authorization',
    'te',
    'trailer',
    'transfer-encoding',
    'upgrade',
    'host',
    'content-length',
    'expect',
    'x-api-key',
  ]);
  const connectionHeader = headers.connection;
  if (typeof connectionHeader === 'string') {
    for (const name of connectionHeader.split(',')) {
      hopByHopHeaders.add(name.trim().toLowerCase());
    }
  }

  return Object.fromEntries(
    Object.entries(headers).filter(([name]) => !hopByHopHeaders.has(name.toLowerCase())),
  );
}

async function handleProxyRequest(request, response, apiKey, allowedDomains) {
  if (request.method === 'GET' && request.url === '/health') {
    response.writeHead(200, { 'content-type': 'application/json; charset=utf-8' });
    response.end(JSON.stringify({ status: 'ok' }));
    return;
  }

  if (!isAuthorized(request, apiKey)) {
    sendError(response, 401, 'Unauthorized');
    return;
  }

  const requestUrl = new URL(request.url, 'http://localhost');
  if (requestUrl.pathname !== '/proxy') {
    sendError(response, 404, 'Not found');
    return;
  }

  const targetValue = requestUrl.searchParams.get('url');
  if (!targetValue) {
    sendError(response, 400, 'Missing url query parameter');
    return;
  }

  let target;
  try {
    target = new URL(targetValue);
  } catch {
    sendError(response, 400, 'Invalid target URL');
    return;
  }

  const hostname = target.hostname.toLowerCase().replace(/\.$/, '');
  if (
    target.protocol !== 'https:' ||
    target.username ||
    target.password ||
    target.hash ||
    (target.port && target.port !== '443')
  ) {
    sendError(response, 400, 'Target must be an HTTPS URL on port 443 without credentials or a fragment');
    return;
  }
  if (!allowedDomains.has(hostname)) {
    sendError(response, 403, 'Target domain is not allowlisted');
    return;
  }

  const addresses = await dns.lookup(hostname, { all: true, verbatim: true });
  if (addresses.length === 0 || addresses.some(({ address }) => !isPublicAddress(address))) {
    sendError(response, 403, 'Target domain resolves to a non-public IP address');
    return;
  }
  const pinnedAddress = addresses[0];

  const agent = new https.Agent({
    keepAlive: false,
    lookup(_hostname, options, callback) {
      if (options && options.all) {
        callback(null, [pinnedAddress]);
      } else {
        callback(null, pinnedAddress.address, pinnedAddress.family);
      }
    },
  });

  const upstreamRequest = https.request(
    target,
    {
      agent,
      method: request.method,
      headers: getForwardedHeaders(request.headers),
    },
    (upstreamResponse) => {
      const responseHeaders = { ...upstreamResponse.headers };
      for (const name of [
        'connection',
        'keep-alive',
        'proxy-authenticate',
        'proxy-authorization',
        'te',
        'trailer',
        'transfer-encoding',
        'upgrade',
      ]) {
        delete responseHeaders[name];
      }
      if (typeof upstreamResponse.headers.connection === 'string') {
        for (const name of upstreamResponse.headers.connection.split(',')) {
          delete responseHeaders[name.trim().toLowerCase()];
        }
      }

      response.writeHead(upstreamResponse.statusCode || 502, responseHeaders);
      upstreamResponse.pipe(response);
    },
  );

  upstreamRequest.setTimeout(30_000, () => {
    upstreamRequest.destroy(new Error('Upstream request timed out'));
  });
  upstreamRequest.on('error', (error) => {
    agent.destroy();
    console.error('Upstream request failed:', error.message);
    if (!response.headersSent) {
      sendError(response, error.message === 'Upstream request timed out' ? 504 : 502, 'Upstream request failed');
    } else {
      response.destroy(error);
    }
  });
  response.on('close', () => {
    if (!response.writableEnded) upstreamRequest.destroy();
    agent.destroy();
  });

  request.pipe(upstreamRequest);
}

function startServer() {
  loadEnvFile();
  const apiKey = process.env.PROXY_API_KEY;
  if (!apiKey || apiKey.length < 32) {
    throw new Error('Set PROXY_API_KEY to a secret of at least 32 characters in .env.');
  }

  const allowedDomains = readAllowlist();
  const port = Number(process.env.PORT || 3000);
  const host = process.env.HOST || '127.0.0.1';
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error('PORT must be an integer between 1 and 65535.');
  }

  const server = http.createServer((request, response) => {
    handleProxyRequest(request, response, apiKey, allowedDomains).catch((error) => {
      console.error('Request failed:', error);
      if (!response.headersSent) sendError(response, 502, 'Unable to reach target');
      else response.destroy(error);
    });
  });

  server.listen(port, host, () => {
    console.log(`Proxy listening on http://${host}:${port}`);
  });
}

try {
  startServer();
} catch (error) {
  console.error(error.message);
  process.exitCode = 1;
}
