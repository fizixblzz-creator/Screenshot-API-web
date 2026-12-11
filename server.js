const express = require('express');
const { chromium } = require('playwright');
const dns = require('dns').promises;
const net = require('net');
const path = require('path');

const PORT = process.env.PORT || 3000;
const API_KEY = process.env.API_KEY || ''; // empty = no auth
const MAX_CONCURRENT = parseInt(process.env.MAX_CONCURRENT || '3', 10);
const NAV_TIMEOUT = 30000;

const DEVICES = {
  android: {
    viewport: { width: 412, height: 915 }, deviceScaleFactor: 2.625, isMobile: true, hasTouch: true,
    userAgent: 'Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Mobile Safari/537.36'
  },
  iphone: {
    viewport: { width: 393, height: 852 }, deviceScaleFactor: 3, isMobile: true, hasTouch: true,
    userAgent: 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Mobile/15E148 Safari/604.1'
  },
  ipad: {
    viewport: { width: 820, height: 1180 }, deviceScaleFactor: 2, isMobile: true, hasTouch: true,
    userAgent: 'Mozilla/5.0 (iPad; CPU OS 17_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Mobile/15E148 Safari/604.1'
  },
  mac: {
    viewport: { width: 1440, height: 900 }, deviceScaleFactor: 2, isMobile: false, hasTouch: false,
    userAgent: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15'
  },
  desktop: {
    viewport: { width: 1920, height: 1080 }, deviceScaleFactor: 1, isMobile: false, hasTouch: false,
    userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36'
  }
};

// ---------- SSRF protection ----------
function isPrivateIp(ip) {
  if (net.isIPv4(ip)) {
    const [a, b] = ip.split('.').map(Number);
    return a === 0 || a === 10 || a === 127 ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      (a === 100 && b >= 64 && b <= 127) ||
      a >= 224;
  }
  if (net.isIPv6(ip)) {
    const l = ip.toLowerCase();
    if (l === '::1' || l === '::') return true;
    if (l.startsWith('fc') || l.startsWith('fd') || l.startsWith('fe80')) return true;
    if (l.startsWith('::ffff:')) return isPrivateIp(l.slice(7));
    return false;
  }
  return true;
}

async function assertPublicUrl(raw) {
  let u;
  try { u = new URL(raw); } catch { throw new Error('Invalid URL'); }
  if (!['http:', 'https:'].includes(u.protocol)) throw new Error('Only http/https allowed');
  const host = u.hostname.replace(/^\[|\]$/g, '');
  if (net.isIP(host)) {
    if (isPrivateIp(host)) throw new Error('Private address blocked');
    return u;
  }
  const addrs = await dns.lookup(host, { all: true });
  if (!addrs.length || addrs.some(a => isPrivateIp(a.address))) throw new Error('Private address blocked');
  return u;
}

// ---------- Browser + concurrency ----------
let browser = null;
async function getBrowser() {
  if (browser && browser.isConnected()) return browser;
  browser = await chromium.launch({
    headless: true,
    args: ['--no-sandbox', '--disable-setuid-sandbox', '--disable-dev-shm-usage']
  });
  browser.on('disconnected', () => { browser = null; });
  return browser;
}

let active = 0;
const queue = [];
function acquire() {
  return new Promise(resolve => {
    if (active < MAX_CONCURRENT) { active++; resolve(); }
    else queue.push(resolve);
  });
}
function release() {
  const next = queue.shift();
  if (next) next(); else active--;
}

async function autoScroll(page) {
  await page.evaluate(async () => {
    await new Promise(resolve => {
      let y = 0;
      const step = 600;
      const timer = setInterval(() => {
        window.scrollBy(0, step);
        y += step;
        if (y >= document.documentElement.scrollHeight || y > 30000) {
          clearInterval(timer);
          window.scrollTo(0, 0);
          resolve();
        }
      }, 120);
    });
  });
}

const bool = (v, d) => (v === undefined ? d : ['1', 'true', 'yes', 'on'].includes(String(v).toLowerCase()));
const clamp = (n, min, max, d) => { n = parseInt(n, 10); return Number.isFinite(n) ? Math.min(max, Math.max(min, n)) : d; };

// ---------- App ----------
const app = express();

app.use(express.static(path.join(__dirname, 'public')));

app.get('/api', (req, res) => {
  res.json({
    name: 'screenshot-api',
    usage: '/screenshot?url=https://example.com&device=iphone&full=true&format=png',
    params: {
      url: 'required',
      device: Object.keys(DEVICES).join(' | ') + ' (default desktop)',
      width: '320-3840 (override viewport)',
      height: '320-3840 (override viewport)',
      scale: '1-3 (device scale factor)',
      full: 'true/false - full page (default false)',
      format: 'png | jpeg (default png)',
      quality: '1-100 (jpeg only)',
      delay: 'ms to wait after load (0-15000)',
      wait: 'load | domcontentloaded | networkidle (default load)',
      dark: 'true/false - dark color scheme',
      download: 'true/false - force file download',
      key: 'API key (or x-api-key header) if API_KEY set'
    }
  });
});

app.get('/health', (req, res) => res.json({ ok: true, active, queued: queue.length }));

app.get('/screenshot', async (req, res) => {
  if (API_KEY) {
    const k = req.get('x-api-key') || req.query.key;
    if (k !== API_KEY) return res.status(401).json({ error: 'Invalid API key' });
  }

  const q = req.query;
  if (!q.url) return res.status(400).json({ error: 'url is required' });

  let target;
  try { target = await assertPublicUrl(String(q.url)); }
  catch (e) { return res.status(400).json({ error: e.message }); }

  const deviceName = String(q.device || 'desktop').toLowerCase();
  const preset = DEVICES[deviceName];
  if (!preset) return res.status(400).json({ error: 'Unknown device. Use: ' + Object.keys(DEVICES).join(', ') });

  const viewport = {
    width: clamp(q.width, 320, 3840, preset.viewport.width),
    height: clamp(q.height, 320, 3840, preset.viewport.height)
  };
  const scale = clamp(q.scale, 1, 3, preset.deviceScaleFactor);
  const full = bool(q.full, false);
  const format = String(q.format || 'png').toLowerCase() === 'jpeg' || String(q.format).toLowerCase() === 'jpg' ? 'jpeg' : 'png';
  const quality = clamp(q.quality, 1, 100, 85);
  const delay = clamp(q.delay, 0, 15000, 0);
  const waitUntil = ['load', 'domcontentloaded', 'networkidle'].includes(q.wait) ? q.wait : 'load';
  const dark = bool(q.dark, false);

  await acquire();
  let context;
  try {
    const b = await getBrowser();
    context = await b.newContext({
      viewport,
      deviceScaleFactor: scale,
      isMobile: preset.isMobile,
      hasTouch: preset.hasTouch,
      userAgent: preset.userAgent,
      colorScheme: dark ? 'dark' : 'light',
      ignoreHTTPSErrors: true
    });

    // block redirects / navigations to private networks
    await context.route('**/*', async route => {
      const r = route.request();
      if (r.isNavigationRequest()) {
        try { await assertPublicUrl(r.url()); }
        catch { return route.abort('blockedbyclient'); }
      }
      return route.continue();
    });

    const page = await context.newPage();
    page.setDefaultNavigationTimeout(NAV_TIMEOUT);
    await page.goto(target.href, { waitUntil });

    if (full) {
      await autoScroll(page);
      await page.waitForTimeout(400);
    }
    if (delay) await page.waitForTimeout(delay);

    const opts = { type: format, fullPage: full, timeout: 45000 };
    if (format === 'jpeg') opts.quality = quality;
    const buf = await page.screenshot(opts);

    res.set('Content-Type', format === 'jpeg' ? 'image/jpeg' : 'image/png');
    res.set('Cache-Control', 'public, max-age=300');
    if (bool(q.download, false)) {
      res.set('Content-Disposition', `attachment; filename="screenshot-${deviceName}.${format === 'jpeg' ? 'jpg' : 'png'}"`);
    }
    res.send(buf);
  } catch (e) {
    res.status(500).json({ error: 'Screenshot failed', detail: String(e.message || e).split('\n')[0] });
  } finally {
    if (context) { try { await context.close(); } catch {} }
    release();
  }
});

app.listen(PORT, () => console.log(`Screenshot API running on :${PORT}`));

process.on('SIGINT', async () => { if (browser) await browser.close(); process.exit(0); });
process.on('SIGTERM', async () => { if (browser) await browser.close(); process.exit(0); });
