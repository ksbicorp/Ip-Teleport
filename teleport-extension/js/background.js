/**
 * IP-Teleport // Background badge worker
 *
 * Resolves the active tab host (A, then AAAA) and paints CF/OK on the action
 * badge. DNS answers are cached honouring their TTL (bounded, with timeouts),
 * and per-tab generation counters stop a slow lookup for a previous URL from
 * overwriting the badge of the current one.
 */

let TeleportCore = null;
try {
  importScripts('core.js');
  TeleportCore = globalThis.TeleportCore || null;
} catch {
  TeleportCore = null;
}

// Fallbacks keep the badge working even if core.js fails to load.
const FALLBACK_CF_CIDRS = ['104.16.0.0/13', '104.24.0.0/14', '172.64.0.0/13', '173.245.48.0/20', '162.158.0.0/15'];
const CF_CIDRS = (TeleportCore && TeleportCore.CLOUDFLARE_CIDRS) || FALLBACK_CF_CIDRS;
const MAX_CACHE_ENTRIES = 500;
const DEFAULT_TTL_MS = 300000;

const cache = new Map(); // hostname -> { ip, expiresAt }
const tabGenerations = new Map(); // tabId -> latest generation number

function fallbackIpToInt(ip) {
  return String(ip).split('.').reduce((acc, oct) => (acc << 8) + parseInt(oct, 10), 0) >>> 0;
}

function fallbackMatchCidr(ip, cidr) {
  try {
    const [range, bitsRaw = '32'] = String(cidr).split('/');
    const bits = parseInt(bitsRaw, 10);
    if (Number.isNaN(bits) || bits < 0 || bits > 32) return false;
    if (bits === 0) return true;
    const mask = bits === 32 ? 0xffffffff : (~((2 ** (32 - bits)) - 1)) >>> 0;
    return (fallbackIpToInt(ip) & mask) === (fallbackIpToInt(range) & mask);
  } catch {
    return false;
  }
}

function matchCidr(ip, cidr) {
  return TeleportCore && TeleportCore.matchCidr ? TeleportCore.matchCidr(ip, cidr) : fallbackMatchCidr(ip, cidr);
}

function isCloudflareIp(ip) {
  if (!ip) return false;
  if (typeof ip === 'string' && ip.includes(':')) {
    if (TeleportCore && TeleportCore.isCloudflareIp) return TeleportCore.isCloudflareIp(ip);
    const lower = ip.toLowerCase();
    return lower.startsWith('2606:4700:') || lower.startsWith('2a06:98c1:') || lower.startsWith('2400:cb00:');
  }
  return CF_CIDRS.some(cidr => matchCidr(ip, cidr));
}

function extractHostname(url) {
  try {
    const parsed = new URL(url);
    if (!['http:', 'https:'].includes(parsed.protocol)) {
      return null;
    }
    return parsed.hostname;
  } catch {
    return null;
  }
}

function cacheSet(hostname, ip, ttlSeconds) {
  const ttlMs = Number.isFinite(ttlSeconds)
    ? Math.max(60000, Math.min(3600000, ttlSeconds * 1000))
    : DEFAULT_TTL_MS;
  if (cache.size >= MAX_CACHE_ENTRIES) {
    const oldest = cache.keys().next().value;
    if (oldest !== undefined) cache.delete(oldest);
  }
  cache.set(hostname, { ip, expiresAt: Date.now() + ttlMs });
}

async function queryDoH(hostname, type) {
  const res = await fetch(
    `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(hostname)}&type=${type}`,
    {
      headers: { 'Accept': 'application/dns-json' },
      signal: AbortSignal.timeout(3500)
    }
  );
  if (!res.ok) throw new Error(`DoH HTTP ${res.status}`);
  const data = await res.json();
  return Array.isArray(data.Answer) ? data.Answer : [];
}

async function resolveHostIp(hostname) {
  const cached = cache.get(hostname);
  if (cached && cached.expiresAt > Date.now()) {
    return cached.ip;
  }
  if (cached) cache.delete(hostname);

  for (const [type, recordType] of [['A', 1], ['AAAA', 28]]) {
    try {
      const answers = await queryDoH(hostname, type);
      const record = answers.find(rec => rec.type === recordType && rec.data);
      if (record) {
        cacheSet(hostname, record.data, Number(record.TTL));
        return record.data;
      }
    } catch {}
  }

  try {
    const res = await fetch(`https://geonet.shodan.io/api/dns/${encodeURIComponent(hostname)}`, {
      signal: AbortSignal.timeout(3500)
    });
    if (res.ok) {
      const data = await res.json();
      if (data.answers && data.answers.length > 0 && data.answers[0].value) {
        cacheSet(hostname, data.answers[0].value, undefined);
        return data.answers[0].value;
      }
    }
  } catch {}

  return null;
}

async function updateTabBadge(tabId, url) {
  const generation = (tabGenerations.get(tabId) || 0) + 1;
  tabGenerations.set(tabId, generation);
  const isLatest = () => tabGenerations.get(tabId) === generation;

  const hostname = extractHostname(url);
  if (!hostname) {
    if (isLatest()) chrome.action.setBadgeText({ tabId, text: '' });
    return;
  }

  const ip = await resolveHostIp(hostname);
  if (!isLatest()) return; // a newer navigation already owns this badge
  if (ip && isCloudflareIp(ip)) {
    chrome.action.setBadgeText({ tabId, text: 'CF' });
    chrome.action.setBadgeBackgroundColor({ tabId, color: '#f38020' });
  } else if (ip) {
    chrome.action.setBadgeText({ tabId, text: 'OK' });
    chrome.action.setBadgeBackgroundColor({ tabId, color: '#00d26a' });
  } else {
    chrome.action.setBadgeText({ tabId, text: '' });
  }
}

chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  if (changeInfo.status === 'complete' && tab.url) {
    updateTabBadge(tabId, tab.url);
  }
});

chrome.tabs.onActivated.addListener(async (activeInfo) => {
  try {
    const tab = await chrome.tabs.get(activeInfo.tabId);
    if (tab && tab.url) {
      updateTabBadge(activeInfo.tabId, tab.url);
    }
  } catch {}
});

chrome.tabs.onRemoved.addListener((tabId) => {
  tabGenerations.delete(tabId);
});
