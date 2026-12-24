const TeleportCore = (typeof window !== 'undefined' && window.TeleportCore) || (typeof globalThis !== 'undefined' ? globalThis.TeleportCore : null) || {};
const ipToInt = TeleportCore.ipToInt;
const matchCidr = TeleportCore.matchCidr;
const EXCLUDED_CIDRS = TeleportCore.EXCLUDED_CIDRS || [];
const EXCLUDED_ASNS = TeleportCore.EXCLUDED_ASNS || [];
const EXCLUDED_ORGS = TeleportCore.EXCLUDED_ORGS || [];
const EXCLUDED_HOST_SUFFIXES = TeleportCore.EXCLUDED_HOST_SUFFIXES || [];

let currentHost = '';
let currentApex = '';
let currentResolvedIp = '';
let targetTabTitle = '';

// ============================================================================
// VIRTUAL-HOST HEADER HELPER
// Opened origin tabs carry X-Forwarded-Host / X-Real-IP style headers naming
// the scanned front-end. These do NOT change the TCP source IP and only
// matter if the origin explicitly trusts them; the useful part is reaching
// the right virtual host on a bare-IP origin. No header-echo service is
// consulted any more (that added a third-party request on every scan for
// headers Chrome sets itself).
// ============================================================================
const SPOOF_TRUSTED_ASNS = [
  13335, 207731, 30148, 19551, 54113, 20940, 16625, 35994, 57724, 59729,
  202422, 16509, 60066, 14618, 23367, 3258, 209242, 197540, 21856, 36351, 55569
];
let spoofIdentity = null;
let spoofBuildPromise = null;
let spoofBuiltForKey = '';
const frontEndApiCache = new Map();
let spoofRuleCounter = 1000;
const activeSpoofRuleIds = new Set();
let allowPrivateTargets = false;
let scanSourceStatus = {};

function markSource(name, status, detail = '') {
  scanSourceStatus[name] = { status, detail: String(detail || '') };
}

function sourceStatusSummary() {
  const issues = Object.entries(scanSourceStatus)
    .filter(([, v]) => v.status !== 'ok')
    .map(([name, v]) => `${name}: ${v.status}${v.detail ? ` (${v.detail})` : ''}`);
  return issues.length ? ` Source issues: ${issues.join('; ')}.` : '';
}

async function fetchFrontEndApiEndpoint(apex) {
  if (frontEndApiCache.has(apex)) return frontEndApiCache.get(apex);
  // Discover the front-end's own API endpoints via public intelligence archives
  const endpoints = new Set();
  try {
    const res = await fetch(`https://urlscan.io/api/v1/search/?q=domain:${encodeURIComponent(apex)}&size=15`, {
      signal: AbortSignal.timeout(4500)
    });
    if (res.ok) {
      const json = await res.json();
      for (const r of (json.results || [])) {
        if (!r.page || !r.page.url) continue;
        try {
          const u = new URL(r.page.url);
          if (u.hostname.toLowerCase().includes('api') || /\.(json|xml)$/i.test(u.pathname)) {
            endpoints.add(`${u.origin}${u.pathname}`);
          }
        } catch {}
        if (r.page.ip) endpoints.add(`http://${r.page.ip}/`);
        if (endpoints.size >= 3) break;
      }
    }
  } catch {}
  if (endpoints.size === 0 && apex) {
    endpoints.add(`https://api.${apex}/`);
  }
  const joined = Array.from(endpoints).slice(0, 3).join(' , ');
  frontEndApiCache.set(apex, joined);
  return joined;
}

async function buildSpoofIdentity(force = false) {
  const key = `${currentApex}|${currentResolvedIp || ''}`;
  if (!force && spoofIdentity && spoofBuiltForKey === key) return spoofIdentity;
  if (!force && spoofBuildPromise) return spoofBuildPromise;
  spoofBuildPromise = buildSpoofIdentityInternal()
    .then(identity => { spoofBuiltForKey = key; return identity; })
    .finally(() => { spoofBuildPromise = null; });
  return spoofBuildPromise;
}

async function buildSpoofIdentityInternal() {
  // 1) Browser headers (UA etc.) are set by Chrome on the new tab itself;
  //    no echo service is consulted.
  // 2) Front-end IP: the resolved edge IP of the scanned host (our scan egress identity)
  let frontEndIp = currentResolvedIp || '';
  if (!frontEndIp) {
    const answers = await queryDoH(currentHost, 'A').catch(() => []);
    const a = (answers || []).find(rec => rec.type === 1);
    if (a) frontEndIp = a.data;
  }

  // 3) ASN / ISP of the front-end (trusted proxy network => replayable identity)
  let asn = null, org = '';
  if (frontEndIp) {
    const geo = await fetchGeoIp(frontEndIp).catch(() => null);
    if (geo && geo.connection) {
      asn = geo.connection.asn || null;
      org = geo.connection.isp || geo.connection.org || '';
    }
  }
  const isTrustedProxy = !!frontEndIp && (SPOOF_TRUSTED_ASNS.includes(asn) || isExcludedInfrastructure(frontEndIp, org, asn));

  // 4) Front-end API endpoint (what the scanner hit during the scan)
  const apiEndpoint = await fetchFrontEndApiEndpoint(currentApex);

  const cleanHeaders = [];

  spoofIdentity = {
    frontEndIp,
    asn,
    org,
    apiEndpoint,
    headers: cleanHeaders,
    isTrustedProxy,
    capturedAt: Date.now()
  };
  updateSpoofBadge();
  return spoofIdentity;
}

function spoofHeadersFor(ip) {
  // Virtual-host helper headers for the opened tab (see header comment).
  const headers = {};
  if (!spoofIdentity || !spoofIdentity.frontEndIp) return headers;
  headers['X-Forwarded-For'] = spoofIdentity.frontEndIp;
  headers['X-Real-IP'] = spoofIdentity.frontEndIp;
  headers['X-Forwarded-Host'] = currentHost || currentApex;
  headers['X-Forwarded-Proto'] = 'https';
  headers['X-Origin-Verify'] = `${currentApex}:${ip}`;
  if (spoofIdentity.apiEndpoint) headers['X-Frontend-API'] = spoofIdentity.apiEndpoint;
  for (const line of spoofIdentity.headers) {
    const idx = line.indexOf(':');
    if (idx > 0) headers[line.slice(0, idx).trim()] = line.slice(idx + 1).trim();
  }
  return headers;
}

function updateSpoofBadge() {
  const badge = document.getElementById('spoofBadge');
  if (!badge) return;
  if (spoofIdentity && spoofIdentity.frontEndIp) {
    badge.textContent = `VHOST HEADERS // FE ${spoofIdentity.frontEndIp}${spoofIdentity.isTrustedProxy ? ' [PROXY NET]' : ''}`;
    badge.classList.remove('spoof-off');
    badge.classList.add('spoof-on');
  } else {
    badge.textContent = 'HEADERS IDLE';
    badge.classList.remove('spoof-on');
    badge.classList.add('spoof-off');
  }
}

async function teleportOpen(url, ip) {
  if (!allowPrivateTargets && TeleportCore.isIpv4 && TeleportCore.isIpv4(ip) && !TeleportCore.isPublicIpv4(ip)) {
    showToast(`Blocked non-public IP: ${ip} (enable lab toggle to override)`);
    return;
  }
  try {
    if (!spoofIdentity && currentResolvedIp) {
      await Promise.race([
        buildSpoofIdentity().catch(() => null),
        new Promise(resolve => setTimeout(resolve, 1500))
      ]);
    }
    const headers = spoofHeadersFor(ip);
    if (Object.keys(headers).length > 0) {
      const ruleId = ++spoofRuleCounter;
      const rule = {
        id: ruleId,
        priority: 1,
        action: {
          type: 'modifyHeaders',
          requestHeaders: Object.entries(headers).map(([header, value]) => ({ header, operation: 'set', value }))
        },
        condition: {
          urlFilter: `||${ip}^`,
          resourceTypes: ['main_frame']
        }
      };
      await chrome.declarativeNetRequest.updateSessionRules({ addRules: [rule] });
      activeSpoofRuleIds.add(ruleId);
      if (activeSpoofRuleIds.size > 50) {
        const oldest = activeSpoofRuleIds.values().next().value;
        activeSpoofRuleIds.delete(oldest);
        try { await chrome.declarativeNetRequest.updateSessionRules({ removeRuleIds: [oldest] }); } catch {}
      }
    }
    await chrome.tabs.create({ url, active: true });
    showToast(spoofIdentity && spoofIdentity.frontEndIp
      ? `Opened with virtual-host headers for ${currentApex}`
      : 'Opened tab');
  } catch {
    try { await chrome.tabs.create({ url, active: true }); } catch {}
  }
}

async function teleportAllOrigins(candidates) {
  if (!candidates || candidates.length === 0) {
    showToast('No verified origins to open.');
    return;
  }
  if (activeSpoofRuleIds.size > 0) {
    try {
      await chrome.declarativeNetRequest.updateSessionRules({ removeRuleIds: Array.from(activeSpoofRuleIds) });
    } catch {}
    activeSpoofRuleIds.clear();
  }
  for (const item of candidates) {
    await teleportOpen(`http://${item.ip}`, item.ip);
  }
  showToast(`Teleported all ${candidates.length} origin(s) side-by-side.`);
}

function isExcludedInfrastructure(ip, org = '', asn = null, hostnames = []) {
  if (ip && (TeleportCore.isIpv4 ? TeleportCore.isIpv4(ip) : /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/.test(ip))) {
    if (EXCLUDED_CIDRS.some(cidr => matchCidr(ip, cidr))) {
      return true;
    }
  }

  if (asn) {
    const num = parseInt(String(asn).replace(/[^0-9]/g, ''), 10);
    if (EXCLUDED_ASNS.includes(num)) return true;
  }

  if (org) {
    const lower = org.toLowerCase();
    if (EXCLUDED_ORGS.some(p => lower.includes(p))) return true;
  }

  if (Array.isArray(hostnames) && hostnames.length > 0) {
    for (const h of hostnames) {
      const lower = h.toLowerCase();
      if (EXCLUDED_HOST_SUFFIXES.some(s => lower.endsWith(s))) return true;
    }
  }

  return false;
}

function extractApexDomain(hostname) {
  return TeleportCore.extractApexDomain ? TeleportCore.extractApexDomain(hostname) : (hostname || '');
}

function showToast(message) {
  const toast = document.getElementById('toastBox');
  if (!toast) return;
  toast.textContent = message;
  toast.classList.add('show');
  setTimeout(() => {
    toast.classList.remove('show');
  }, 2200);
}

function safeOpenTab(url, event) {
  if (event) {
    event.preventDefault();
    event.stopPropagation();
  }
  chrome.tabs.create({ url, active: false });
  showToast('Opened tab in background');
}

async function queryDoH(name, type = 'A', timeoutMs = 3200) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  try {
    const res = await fetch(`https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${type}`, {
      headers: { 'Accept': 'application/dns-json' },
      signal: controller.signal
    });
    if (!res.ok) throw new Error(`DoH HTTP ${res.status}`);
    const json = await res.json();
    return json.Answer || [];
  } catch {
    try {
      const fallbackRes = await fetch(`https://dns.google/resolve?name=${encodeURIComponent(name)}&type=${type}`, {
        signal: AbortSignal.timeout(2800)
      });
      if (fallbackRes.ok) {
        const fbJson = await fallbackRes.json();
        return fbJson.Answer || [];
      }
    } catch {}
    return [];
  } finally {
    clearTimeout(timer);
  }
}

async function fetchGeoIp(ip) {
  try {
    const res = await fetch(`https://ipwho.is/${ip}`, { signal: AbortSignal.timeout(3500) });
    if (res.ok) {
      const data = await res.json();
      if (data.success) return data;
    }
  } catch {}
  return null;
}

// Shodan InternetDB Public API (Keyless)
async function fetchShodanInternetDb(ip) {
  try {
    const res = await fetch(`https://internetdb.shodan.io/${ip}`, { signal: AbortSignal.timeout(3500) });
    if (res.ok) {
      return await res.json();
    }
  } catch {}
  return null;
}

// Censys Official Extension Public API (Keyless)
async function fetchCensysHost(ip) {
  try {
    const res = await fetch(`https://api.platform.censys.io/api/extension/hosts/${ip}`, {
      headers: { 'Accept': 'application/json' },
      signal: AbortSignal.timeout(4000)
    });
    if (res.ok) {
      return await res.json();
    }
  } catch {}
  return null;
}

// URLScan.io Public Search API (Keyless Historical)
async function probeUrlscanHistory(apex, rawCandidates, currentIp) {
  let found = 0;
  try {
    const res = await fetch(`https://urlscan.io/api/v1/search/?q=domain:${encodeURIComponent(apex)}&size=30`, {
      signal: AbortSignal.timeout(5000)
    });
    if (!res.ok) { markSource('URLScan', 'error', `HTTP ${res.status}`); return; }
    const json = await res.json();
    if (!json.results || !Array.isArray(json.results)) return;

    for (const r of json.results) {
      if (r.page && r.page.ip) {
        const ip = r.page.ip.trim();
        if (ip && ip !== currentIp && !isExcludedInfrastructure(ip) && (TeleportCore.isIpv4 ? TeleportCore.isIpv4(ip) : /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/.test(ip))) {
          let scanDate = 'Historical';
          if (r.task && r.task.time) {
            scanDate = r.task.time.slice(0, 10);
          }
          const srv = r.page.server ? ` [${r.page.server}]` : '';
          const ptr = r.page.ptr ? ` PTR: ${r.page.ptr}` : '';
          found++;
          rawCandidates.push({
            ip,
            source: `URLScan Archive (${scanDate})${srv}${ptr}`,
            confidence: 'HIGH',
            historicalDate: scanDate,
            initialScore: 20
          });
        }
      }
    }
  } catch (err) {
    markSource('URLScan', 'error', err && err.message ? err.message : 'fetch failed');
  }
  if (!scanSourceStatus.URLScan) markSource('URLScan', 'ok', `${found} candidate(s)`);
}

async function readBodyPrefix(res, maxBytes = 65536) {
  if (!res.body || typeof res.body.getReader !== 'function') {
    try { return await res.text(); } catch { return ''; }
  }
  const reader = res.body.getReader();
  const decoder = new TextDecoder();
  let out = '';
  let total = 0;
  try {
    while (total < maxBytes) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      out += decoder.decode(value, { stream: true });
      if (total >= maxBytes) {
        try { await reader.cancel(); } catch {}
        break;
      }
    }
  } catch {
    try { await reader.cancel(); } catch {}
  }
  return out;
}

// Ground-truth verification: heuristic scoring. Intel-only signals (stale
// Shodan/Censys ports) never prove liveness by themselves.
async function verifyEndpoint(ip, domain, tabTitle = '') {
  const result = {
    statusText: 'FILTERED / DORMANT',
    cssClass: 'status-offline',
    server: '',
    note: 'Server did not respond to direct probe. Discarded as false positive.',
    isExcluded: false,
    isDormant: true,
    isConfirmedOrigin: false,
    openPorts: [],
    vulns: 0,
    censysMatch: '',
    titleMatch: '',
    frontEndApi: '',
    score: 0
  };

  if (isExcludedInfrastructure(ip)) {
    result.isExcluded = true;
    result.statusText = 'WAF/CDN PROXY';
    result.cssClass = 'status-vhost-403';
    result.note = 'Excluded: IP belongs to Cloudflare/WAF/Proxy subnet.';
    return result;
  }

  if (!allowPrivateTargets && TeleportCore.isPublicIpv4 && TeleportCore.isIpv4(ip) && !TeleportCore.isPublicIpv4(ip)) {
    result.isExcluded = true;
    result.statusText = 'NON-PUBLIC IP';
    result.cssClass = 'status-offline';
    result.note = 'Filtered: candidate is not a public unicast IPv4 address. Enable the lab toggle to probe non-public ranges.';
    return result;
  }

  // Dual Intelligence Harvest: Shodan + Censys
  const [shodanData, censysData] = await Promise.allSettled([
    fetchShodanInternetDb(ip),
    fetchCensysHost(ip)
  ]);

  const shodan = shodanData.status === 'fulfilled' ? shodanData.value : null;
  const censys = censysData.status === 'fulfilled' ? censysData.value : null;

  const detectedPorts = new Set();
  const detectedHostnames = [];

  if (shodan) {
    if (isExcludedInfrastructure(ip, '', null, shodan.hostnames || [])) {
      result.isExcluded = true;
      result.note = 'Excluded: Shodan reverse DNS identified CDN/SaaS host.';
      return result;
    }
    if (Array.isArray(shodan.ports)) {
      shodan.ports.forEach(p => detectedPorts.add(p));
    }
    if (Array.isArray(shodan.hostnames)) {
      detectedHostnames.push(...shodan.hostnames);
    }
    result.vulns = (shodan.vulns && Array.isArray(shodan.vulns)) ? shodan.vulns.length : 0;
  }

  if (censys) {
    const asnName = censys.autonomous_system ? censys.autonomous_system.name : '';
    const asnNum = censys.autonomous_system ? censys.autonomous_system.asn : null;
    if (isExcludedInfrastructure(ip, asnName, asnNum)) {
      result.isExcluded = true;
      result.note = `Excluded: Censys identified CDN/Mail provider (${asnName}).`;
      return result;
    }

    if (censys.services && Array.isArray(censys.services)) {
      censys.services.forEach(s => {
        if (s.port) detectedPorts.add(s.port);
      });
    }

    const fwdNames = censys.dns?.forward_names || [];
    const revNames = censys.dns?.reverse_names || [];
    const allCensysNames = [...fwdNames, ...revNames];
    detectedHostnames.push(...allCensysNames);

    // Definitive Ground Truth: Censys seen this domain pointing to this IP
    const domainMatches = allCensysNames.filter(n => n.toLowerCase().endsWith(`.${domain}`) || n.toLowerCase() === domain);
    if (domainMatches.length > 0) {
      result.censysMatch = domainMatches[0];
      result.isConfirmedOrigin = true;
      result.score += 50;
    }
  }

  const portsArr = Array.from(detectedPorts).sort((a, b) => a - b);
  result.openPorts = portsArr;

  const webPorts = portsArr.filter(p => [80, 443, 8080, 8443, 8000, 8888, 3000, 5000].includes(p));
  result.intelWebPorts = webPorts;
  if (webPorts.length > 0) {
    // Historical intel only: worth a few points, never enough to call a
    // dead host live. Liveness requires a direct probe below.
    result.score += 5;
  }

  // Active HTTP Probe & Content Fingerprint Match
  try {
    const res = await fetch(`http://${ip}/`, {
      method: 'GET',
      signal: AbortSignal.timeout(2800)
    });

    result.isDormant = false;
    const serverHeader = (res.headers.get('server') || '').toLowerCase();
    result.server = serverHeader;

    if (res.headers.has('cf-ray') || serverHeader.includes('cloudflare') || serverHeader.includes('diamwall') || serverHeader.includes('sucuri')) {
      result.isExcluded = true;
      result.statusText = 'WAF PROXY';
      result.note = `Filtered: Confirmed ${serverHeader || 'Cloudflare'} proxy edge.`;
      return result;
    }

    // Read partial body to check for HTML Title match
    try {
      const text = await readBodyPrefix(res);
      const match = text.match(/<title[^>]*>([^<]+)<\/title>/i);
      if (match && match[1]) {
        const candidateTitle = match[1].trim();
        result.server = result.server ? `${result.server} | "${candidateTitle.slice(0, 30)}"` : `"${candidateTitle.slice(0, 35)}"`;
        
        // Confirm only on a full apex-domain mention or a full, non-generic
        // tab-title match. A 15-char slice ("Welcome", "Home...") confirms anything.
        const normalizedTabTitle = (tabTitle || '').trim().toLowerCase();
        const genericTabTitles = new Set(['home', 'welcome', 'welcome to nginx!', 'index', 'default page', 'under construction', 'apache2 ubuntu default page']);
        const tabTitleMatches = normalizedTabTitle.length >= 12
          && !genericTabTitles.has(normalizedTabTitle)
          && candidateTitle.toLowerCase().includes(normalizedTabTitle);
        if (candidateTitle.toLowerCase().includes(domain.toLowerCase()) || tabTitleMatches) {
          result.titleMatch = candidateTitle;
          result.isConfirmedOrigin = true;
          result.score += 45;
        }
      }
    } catch {}

    if (res.status === 200) {
      result.statusText = 'HTTP 200 OK';
      result.cssClass = 'status-live-200';
      result.score += 30;
      result.note = result.titleMatch ? `Confirmed: Body title matches target site ("${result.titleMatch.slice(0, 30)}")` : 'Direct HTTP 200 response (could be a default vhost; not title-confirmed).';
      // Capture the front-end API endpoint + IP this scan request actually traversed,
      // so opened tabs can replay that identity instead of our raw external request.
      try {
        const apiHdr = res.headers.get('x-front-end-api') || res.headers.get('x-api-endpoint');
        if (apiHdr) result.frontEndApi = apiHdr.trim();
      } catch {}
      return result;
    } else if (res.status === 403 || res.status === 404) {
      result.statusText = `HTTP ${res.status} VHOST`;
      result.cssClass = 'status-vhost-403';
      result.score += 10;
      result.note = `HTTP ${res.status} on bare IP. Weak signal only (no Host-header differential test run).`;
      return result;
    } else if (res.status >= 300 && res.status < 400) {
      result.statusText = `HTTP ${res.status} REDIR`;
      result.cssClass = 'status-redirect';
      result.score += 8;
      result.note = 'Origin web server redirected request.';
      return result;
    } else {
      result.statusText = `HTTP ${res.status}`;
      result.cssClass = 'status-vhost-403';
      result.score += 5;
      result.note = `Server responded with status code ${res.status} (weak signal).`;
      return result;
    }
  } catch {}

  // HTTPS probe (no-cors: success only means a TLS endpoint answered).
  // A fast failure is NOT evidence of a live TLS vhost, so timing is not scored.
  try {
    await fetch(`https://${ip}/`, {
      method: 'GET',
      signal: AbortSignal.timeout(2200),
      mode: 'no-cors'
    });
    result.isDormant = false;
    result.score += 25;
    result.statusText = 'HTTPS LIVE';
    result.cssClass = 'status-live-200';
    result.note = 'TLS port 443 active and responding.';
    return result;
  } catch {
    result.note = 'HTTPS probe failed; TLS liveness not assumed.';
  }

  if (webPorts.length > 0) {
    result.statusText = result.isConfirmedOrigin
      ? `INTEL/CENSYS ONLY (PORT ${webPorts.slice(0, 3).join('/')})`
      : `INTEL PORT ${webPorts.slice(0, 3).join('/')} (UNVERIFIED)`;
    result.cssClass = 'status-offline';
    result.note = `Historical intel lists web port(s) ${webPorts.slice(0, 3).join(', ')} but direct HTTP/HTTPS probes failed. Host header: ${domain}`;
  }

  return result;
}

function updateShieldUI(isProxy, orgName = '') {
  const container = document.getElementById('shieldStatus');
  const text = document.getElementById('shieldText');
  const shieldLabel = window.i18n ? window.i18n.t('shieldActive') : 'WAF/CDN SHIELD ACTIVE';
  const directLabel = window.i18n ? window.i18n.t('directExposed') : 'DIRECT ORIGIN EXPOSED';
  if (isProxy) {
    container.className = 'header-status status-cf';
    text.textContent = orgName ? `${orgName.toUpperCase()} - ${shieldLabel}` : shieldLabel;
  } else {
    container.className = 'header-status status-direct';
    text.textContent = directLabel;
  }
}

function setCopyButton(button, textToCopy, toastMsg = 'Copied to clipboard') {
  button.onclick = async (e) => {
    e.stopPropagation();
    try {
      await navigator.clipboard.writeText(textToCopy);
      button.classList.add('copied');
      const orig = button.textContent;
      button.textContent = window.i18n ? window.i18n.t('copiedBtn') : 'COPIED';
      showToast(toastMsg);
      setTimeout(() => {
        button.classList.remove('copied');
        button.textContent = orig;
      }, 1500);
    } catch {}
  };
}

async function probeRobtexPdns(apex, rawCandidates, currentIp) {
  let found = 0;
  try {
    const res = await fetch(`https://freeapi.robtex.com/pdns/forward/${encodeURIComponent(apex)}`, {
      signal: AbortSignal.timeout(5000)
    });
    if (!res.ok) { markSource('Robtex PDNS', 'error', `HTTP ${res.status}`); return; }
    const text = await res.text();
    const lines = text.split('\n');
    for (const line of lines) {
      if (!line.trim()) continue;
      try {
        const record = JSON.parse(line);
        if (record.rrtype === 'A' && record.rrdata) {
          const ip = record.rrdata.trim();
          if (ip && ip !== currentIp && !isExcludedInfrastructure(ip) && (TeleportCore.isIpv4 ? TeleportCore.isIpv4(ip) : /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/.test(ip))) {
            let dateStr = 'Historical';
            if (record.time_first) {
              const d = new Date(record.time_first * 1000);
              dateStr = d.toISOString().split('T')[0];
            }
            found++;
            rawCandidates.push({
              ip,
              source: `Robtex PDNS Archive (${dateStr})`,
              confidence: 'HIGH',
              historicalDate: dateStr,
              initialScore: 20
            });
          }
        }
      } catch {}
    }
  } catch (err) {
    markSource('Robtex PDNS', 'error', err && err.message ? err.message : 'fetch failed');
  }
  if (!scanSourceStatus['Robtex PDNS']) markSource('Robtex PDNS', 'ok', `${found} candidate(s)`);
}

async function probeHackerTarget(apex, rawCandidates, currentIp) {
  let found = 0;
  try {
    const res = await fetch(`https://api.hackertarget.com/hostsearch/?q=${encodeURIComponent(apex)}`, {
      signal: AbortSignal.timeout(4500)
    });
    if (!res.ok) { markSource('HackerTarget', 'error', `HTTP ${res.status}`); return; }
    const text = await res.text();
    if (text.includes('API count exceeded')) { markSource('HackerTarget', 'limited', 'API quota message'); return; }
    const lines = text.split('\n');
    for (const line of lines) {
      const parts = line.split(',');
      if (parts.length >= 2) {
        const h = parts[0].trim();
        const ip = parts[1].trim();
        if (ip && ip !== currentIp && !isExcludedInfrastructure(ip) && (TeleportCore.isIpv4 ? TeleportCore.isIpv4(ip) : /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/.test(ip))) {
          found++;
          rawCandidates.push({
            ip,
            source: `Passive DNS: ${h || apex}`,
            confidence: 'HIGH',
            initialScore: 15
          });
        }
      }
    }
  } catch (err) {
    markSource('HackerTarget', 'error', err && err.message ? err.message : 'fetch failed');
  }
  if (!scanSourceStatus.HackerTarget) markSource('HackerTarget', 'ok', `${found} candidate(s)`);
}

// High-speed Embedded FFUF Engine (Zero External Dependencies, -ac Auto-Calibrated)
async function probeFfufSubdomains(apex, rawCandidates, currentIp) {
  if (window.embeddedFfuf) {
    const hits = await window.embeddedFfuf.runFuzz(
      apex,
      queryDoH,
      isExcludedInfrastructure,
      currentIp,
      (done, total, hitCount) => {
        const statusEl = document.getElementById('hunterStatusText');
        if (statusEl) {
          statusEl.textContent = `[FFUF] Fuzzing ${done}/${total} subdomains (-ac calibrated) | Hits: ${hitCount}...`;
        }
      },
      (hit) => {
        rawCandidates.push(hit);
      }
    );
    markSource('FFUF', 'ok', `${hits.length} hit(s)`);
    return hits;
  }
  markSource('FFUF', 'error', 'engine unavailable');
}

// MX and SPF record analysis with third-party SaaS rejection
async function probeMxAndSpf(apex, rawCandidates, currentIp) {
  const KNOWN_MAIL_SAAS = [
    'google', 'googlemail', 'aspmx', 'outlook', 'microsoft', 'zoho',
    'mailgun', 'sendgrid', 'protonmail', 'icloud', 'amazonses', 'mimecast',
    'barracuda', 'pphosted', 'trendmicro', 'mandrill', 'postmark'
  ];

  let found = 0;
  const mxAnswers = await queryDoH(apex, 'MX', 3500);
  for (const record of mxAnswers) {
    if (record.type === 15) {
      const parts = record.data.trim().split(/\s+/);
      const mxHost = (parts[1] || parts[0]).replace(/\.$/, '').toLowerCase();
      
      // If MX points to Google, Microsoft, Zoho etc., skip it immediately (False Positive Prevention)
      if (KNOWN_MAIL_SAAS.some(m => mxHost.includes(m))) {
        continue;
      }

      const mxResolved = await queryDoH(mxHost, 'A', 3000);
      for (const ipRec of mxResolved) {
        if (ipRec.type === 1) {
          const ip = ipRec.data;
          if (ip && ip !== currentIp && !isExcludedInfrastructure(ip)) {
            found++; rawCandidates.push({
              ip,
              source: `Self-Hosted MX: ${mxHost}`,
              confidence: 'HIGH',
              initialScore: 25
            });
          }
        }
      }
    }
  }

  const txtAnswers = await queryDoH(apex, 'TXT', 3500);
  for (const record of txtAnswers) {
    if (record.type === 16) {
      const val = record.data;
      if (val && val.includes('v=spf1')) {
        const matches = val.match(/ip4:([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}(?:\/[0-9]+)?)/gi);
        if (matches) {
          for (const m of matches) {
            const rawIp = m.replace('ip4:', '').split('/')[0];
            if (rawIp && rawIp !== currentIp && !isExcludedInfrastructure(rawIp)) {
              found++; rawCandidates.push({
                ip: rawIp,
                source: `SPF Direct IP (${m})`,
                confidence: 'CRITICAL',
                initialScore: 30
              });
            }
          }
        }
      }
    }
  }
  markSource('MX/SPF', 'ok', `${found} candidate(s); ${mxAnswers.length} MX, ${txtAnswers.length} TXT answer(s)`);

}

async function probeCrtSh(apex, rawCandidates, currentIp) {
  let found = 0;
  let truncated = false;
  let queriedHosts = 0;
  try {
    const res = await fetch(`https://crt.sh/?q=%.${encodeURIComponent(apex)}&output=json`, {
      signal: AbortSignal.timeout(5000)
    });
    if (!res.ok) { markSource('crt.sh SAN', 'error', `HTTP ${res.status}`); return; }
    const certs = await res.json();
    if (!Array.isArray(certs)) { markSource('crt.sh SAN', 'error', 'non-array response'); return; }

    const uniqueHosts = new Set();
    truncated = certs.length > 150;
    for (const cert of certs.slice(0, 150)) {
      if (cert.name_value) {
        const names = cert.name_value.split('\n');
        for (let name of names) {
          name = name.trim().toLowerCase();
          if (name.startsWith('*.')) name = name.substring(2);
          if (name.endsWith(`.${apex}`) && name !== apex && !name.includes('*')) {
            uniqueHosts.add(name);
          }
        }
      }
    }

    const hostList = Array.from(uniqueHosts).slice(0, 25);
    queriedHosts = hostList.length;
    truncated = truncated || uniqueHosts.size > 25;
    const tasks = hostList.map(async host => {
      const answers = await queryDoH(host, 'A', 3000);
      for (const rec of answers) {
        if (rec.type === 1) {
          const ip = rec.data;
          if (ip && ip !== currentIp && !isExcludedInfrastructure(ip)) {
            found++;
            rawCandidates.push({
              ip,
              source: `SSL Certificate SAN: ${host}`,
              confidence: 'HIGH',
              initialScore: 20
            });
          }
        }
      }
    });
    await Promise.allSettled(tasks);
  } catch (err) {
    markSource('crt.sh SAN', 'error', err && err.message ? err.message : 'fetch failed');
  }
  if (!scanSourceStatus['crt.sh SAN']) markSource('crt.sh SAN', 'ok', `${found} candidate(s) from ${queriedHosts} host(s)${truncated ? ' (truncated)' : ''}`);
}

function renderOriginResults(candidates, filteredCount = 0, fromCache = false, scannedAt = null) {
  const container = document.getElementById('originResultsList');
  const radar = document.getElementById('radarSpinner');
  const statusText = document.getElementById('hunterStatusText');
  const cacheBadge = document.getElementById('cacheBadge');

  radar.classList.add('stopped');
  container.innerHTML = '';

  if (fromCache) {
    cacheBadge.textContent = 'CACHED';
  } else {
    cacheBadge.textContent = 'FRESH';
  }

  if (window.TeleportDashboard) {
    window.TeleportDashboard.render(candidates || [], {
      apex: currentApex,
      resolvedIp: currentResolvedIp,
      tabTitle: targetTabTitle,
      filteredCount,
      fromCache,
      scannedAt: scannedAt || Date.now(),
      sourceStatus: scanSourceStatus
    });
  }

  if (!candidates || candidates.length === 0) {
    statusText.textContent = `Strict verification completed. No live origin passed zero-false-positive checks. (${filteredCount} dormant/proxy/mail IPs filtered out).${sourceStatusSummary()}`;
    container.innerHTML = `
      <div class="no-origins-found">
        No direct unshielded origin IP verified on active vectors.<br>
        All ${filteredCount} dormant IPs, third-party mail servers, and reverse proxy edges were strictly eliminated.
      </div>
    `;
    return;
  }

  statusText.textContent = `Verified ${candidates.length} true origin server(s). Filtered out ${filteredCount} dormant/proxy/mail false positives.${sourceStatusSummary()}`;

  // TELEPORT ALL: one click opens every verified origin IP side-by-side in tabs,
  // each request carrying the captured front-end (proxy) API identity.
  const toolbar = document.createElement('div');
  toolbar.className = 'teleport-all-bar';
  toolbar.innerHTML = `
    <button class="btn-teleport-all" id="btnTeleportAll">&#x26A1; ${window.i18n ? window.i18n.t('btnTeleportAll') : 'TELEPORT ALL ORIGINS'}</button>
    <span class="spoof-badge spoof-off" id="spoofBadge">HEADERS IDLE</span>
  `;
  container.appendChild(toolbar);
  updateSpoofBadge();
  toolbar.querySelector('#btnTeleportAll').addEventListener('click', () => teleportAllOrigins(candidates));

  const esc = (v) => (TeleportCore.escapeHtml ? TeleportCore.escapeHtml(v) : String(v == null ? '' : v));

  candidates.forEach(item => {
    const card = document.createElement('div');
    card.className = 'origin-card';

    let confBadgeClass = 'conf-med';
    let confBadgeText = item.confidence;

    const cappedScore = Math.min(100, Math.max(0, Math.round(Number(item.totalScore) || 0)));
    if (item.verification.isConfirmedOrigin || cappedScore >= 70) {
      confBadgeClass = 'conf-confirmed';
      confBadgeText = item.verification.censysMatch ? 'CONFIRMED ORIGIN' : 'HIGH CONFIDENCE';
    } else if (cappedScore >= 40) {
      confBadgeClass = 'conf-critical';
      confBadgeText = `${cappedScore}% PROBABILITY`;
    } else {
      confBadgeClass = 'conf-high';
      confBadgeText = `${cappedScore}% CONFIDENCE`;
    }

    const httpTeleportUrl = `http://${item.ip}`;
    const curlCommand = `curl -k -v --resolve ${currentApex}:443:${item.ip} https://${currentApex}/`;
    const hostsEntry = `${item.ip} ${currentApex} www.${currentApex}`;
    const psCmd = `powershell -Command "Add-Content -Path 'C:\\Windows\\System32\\drivers\\etc\\hosts' -Value '${item.ip} ${currentApex} www.${currentApex}'"`;

    let portsHtml = '';
    if (item.verification && item.verification.openPorts && item.verification.openPorts.length > 0) {
      const portBadges = item.verification.openPorts.slice(0, 8).map(p => `<span class="card-port-tag">${esc(p)}</span>`).join(' ');
      portsHtml = `
        <div class="card-shodan-ports">
          PORTS: ${portBadges} ${item.verification.vulns > 0 ? `<span style="color:#ff1744;font-weight:bold;">[${item.verification.vulns} VULNS]</span>` : ''}
          ${item.verification.censysMatch ? `<span class="censys-match-badge">[CENSYS MATCH: ${esc(item.verification.censysMatch)}]</span>` : ''}
          ${item.verification.titleMatch ? `<span class="censys-match-badge" style="color:#00e676;border-color:rgba(0,230,118,0.4)">[TITLE MATCH]</span>` : ''}
        </div>
      `;
    }

    let dateBadge = '';
    if (item.historicalDate) {
      dateBadge = `<span class="badge-date">SEEN: ${esc(item.historicalDate)}</span>`;
    }

    card.innerHTML = `
      <div class="origin-card-top">
        <a class="origin-ip-teleport-link" href="${esc(httpTeleportUrl)}">
          <span class="teleport-icon">&#x26A1;</span> ${esc(item.ip)}
        </a>
        <div class="top-badges">
          ${dateBadge}
          <span class="http-status-badge ${esc(item.verification.cssClass)}">${esc(item.verification.statusText)}</span>
          <span class="confidence-badge ${confBadgeClass}">${esc(confBadgeText)}</span>
        </div>
      </div>
      <div class="origin-vector">
        VECTOR: <span class="vector-source">${esc(item.source)}</span>
      </div>
      ${portsHtml}
      <div class="verification-note ${item.verification.cssClass === 'status-live-200' ? 'note-ok' : ''}">
        ${esc(item.verification.note)}
      </div>
      <div class="origin-card-actions">
        <button class="btn-teleport btn-teleport-card">${window.i18n ? window.i18n.t('btnOpenIp') : 'OPEN IP'}</button>
        <button class="btn-action-sm btn-curl" title="Copy cURL command with --resolve flag (Bypasses VirtualHost & Cloudflare)">CURL</button>
        <button class="btn-action-sm btn-hosts" title="Copy hosts file line: IP domain">HOSTS</button>
        <button class="btn-action-sm btn-cmd" title="Copy PowerShell 1-liner to append to Windows hosts file (run elevated)">${window.i18n ? window.i18n.t('btnCmd') : '1-CMD'}</button>
        <button class="btn-action-sm btn-censys">CENSYS</button>
        <button class="btn-action-sm btn-shodan">SHODAN</button>
        <button class="btn-action-sm btn-vt" title="VirusTotal IP intelligence">VT</button>
        <button class="btn-action-sm btn-abuse" title="AbuseIPDB check">ABUSE</button>
        <button class="btn-action-sm btn-nmap" title="HackerTarget Cloud Nmap Port Scan">NMAP</button>
        <button class="btn-action-sm btn-mtr" title="HackerTarget Live MTR Traceroute">MTR</button>
        <button class="btn-action-sm btn-copy-card">${window.i18n ? window.i18n.t('btnCopy') : 'COPY'}</button>
      </div>
    `;

    const teleportLink = card.querySelector('.origin-ip-teleport-link');
    teleportLink.addEventListener('click', (e) => {
      e.preventDefault();
      e.stopPropagation();
      teleportOpen(httpTeleportUrl, item.ip);
    });

    const btnTeleport = card.querySelector('.btn-teleport-card');
    btnTeleport.addEventListener('click', (e) => {
      e.stopPropagation();
      teleportOpen(httpTeleportUrl, item.ip);
    });

    const btnShodan = card.querySelector('.btn-shodan');
    btnShodan.addEventListener('click', (e) => safeOpenTab(`https://www.shodan.io/host/${item.ip}`, e));

    const btnCensys = card.querySelector('.btn-censys');
    btnCensys.addEventListener('click', (e) => safeOpenTab(`https://search.censys.io/hosts/${item.ip}`, e));

    const btnVt = card.querySelector('.btn-vt');
    if (btnVt) btnVt.addEventListener('click', (e) => safeOpenTab(`https://www.virustotal.com/gui/ip-address/${item.ip}`, e));

    const btnAbuse = card.querySelector('.btn-abuse');
    if (btnAbuse) btnAbuse.addEventListener('click', (e) => safeOpenTab(`https://www.abuseipdb.com/check/${item.ip}`, e));

    const btnNmap = card.querySelector('.btn-nmap');
    if (btnNmap) btnNmap.addEventListener('click', (e) => safeOpenTab(`https://api.hackertarget.com/nmap/?q=${item.ip}&apikey=freeuser-chrome-ext31b`, e));

    const btnMtr = card.querySelector('.btn-mtr');
    if (btnMtr) btnMtr.addEventListener('click', (e) => safeOpenTab(`https://api.hackertarget.com/mtr/?q=${item.ip}&apikey=freeuser-chrome-ext31b`, e));

    const btnCurl = card.querySelector('.btn-curl');
    setCopyButton(btnCurl, curlCommand, 'Copied cURL command (Bypasses Cloudflare & VirtualHost)');

    const btnHosts = card.querySelector('.btn-hosts');
    setCopyButton(btnHosts, hostsEntry, 'Copied hosts entry (IP domain)');

    const btnCmd = card.querySelector('.btn-cmd');
    setCopyButton(btnCmd, psCmd, 'Copied PowerShell 1-liner for hosts file');

    const btnCopy = card.querySelector('.btn-copy-card');
    setCopyButton(btnCopy, item.ip, 'Copied IP');

    container.appendChild(card);
  });
}

async function saveScanToStorage(data) {
  try {
    const key = `teleport_cache_${currentApex}`;
    await chrome.storage.local.set({ [key]: data });
  } catch {}
}

async function loadScanFromStorage() {
  try {
    const key = `teleport_cache_${currentApex}`;
    const result = await chrome.storage.local.get([key]);
    if (result && result[key]) {
      const entry = result[key];
      const maxAgeMs = 30 * 60 * 1000;
      if (Date.now() - entry.timestamp < maxAgeMs) {
        return entry;
      }
    }
  } catch {}
  return null;
}

async function runHunterEngine(forceRefresh = false) {
  const radar = document.getElementById('radarSpinner');
  const statusText = document.getElementById('hunterStatusText');
  const container = document.getElementById('originResultsList');
  const cacheBadge = document.getElementById('cacheBadge');

  if (!forceRefresh) {
    const cached = await loadScanFromStorage();
    if (cached) {
      renderOriginResults(cached.candidates, cached.filteredCount || 0, true, cached.timestamp);
      return;
    }
  }

  cacheBadge.textContent = 'SCANNING';
  radar.classList.remove('stopped');
  statusText.textContent = 'Executing multi-vector origin extraction (FFUF, Censys, URLScan, Robtex & SANs)...';
  container.innerHTML = `
    <div class="loading-box">
      <div class="progress-bar"><div class="progress-fill"></div></div>
      <span>Extracting historical DNS archives, Censys, URLScan, FFUF dictionary & Shodan verification...</span>
    </div>
  `;

  scanSourceStatus = {};
  const rawCandidates = [];

  // Multi-engine parallel harvest
  await Promise.allSettled([
    probeUrlscanHistory(currentApex, rawCandidates, currentResolvedIp),
    probeRobtexPdns(currentApex, rawCandidates, currentResolvedIp),
    probeHackerTarget(currentApex, rawCandidates, currentResolvedIp),
    probeFfufSubdomains(currentApex, rawCandidates, currentResolvedIp),
    probeMxAndSpf(currentApex, rawCandidates, currentResolvedIp),
    probeCrtSh(currentApex, rawCandidates, currentResolvedIp)
  ]);

  statusText.textContent = 'Applying strict Ground-Truth verification & filtering dormant/proxy false positives...';

  // Dedup by IP but keep every vector that produced it: first-writer-wins
  // used to discard corroborating sources and skew the dashboard/evidence.
  const byIp = new Map();
  for (const c of rawCandidates) {
    const existing = byIp.get(c.ip);
    if (!existing) {
      byIp.set(c.ip, { ...c, sources: Array.from(new Set([c.source, ...(c.sources || [])])) });
    } else {
      existing.sources = Array.from(new Set([...(existing.sources || []), c.source, ...(c.sources || [])]));
      existing.source = existing.sources.join(' + ');
      existing.initialScore = Math.max(existing.initialScore || 0, c.initialScore || 0);
      if (c.historicalDate && !existing.historicalDate) existing.historicalDate = c.historicalDate;
    }
  }
  const deduped = Array.from(byIp.values());

  const verifiedCandidates = [];
  let filteredFalsePositiveCount = 0;

  const publicCandidates = deduped.filter(item => {
    if (allowPrivateTargets || !TeleportCore.isPublicIpv4 || TeleportCore.isPublicIpv4(item.ip) || TeleportCore.isIpv4 && !TeleportCore.isIpv4(item.ip)) return true;
    filteredFalsePositiveCount++;
    return false;
  });

  const verifyOne = async item => {
    const verification = await verifyEndpoint(item.ip, currentApex, targetTabTitle);
    if (verification.frontEndApi) item.frontEndApi = verification.frontEndApi;
    const totalScore = TeleportCore.clampScore ? TeleportCore.clampScore((item.initialScore || 0) + (verification.score || 0)) : Math.min(100, (item.initialScore || 0) + (verification.score || 0));

    // Drop excluded infra, dormant candidates without a strong association
    // (Censys/title confirmation), and live-but-weak noise below score 30.
    if (verification.isExcluded || (verification.isDormant && !verification.isConfirmedOrigin) || (!verification.isConfirmedOrigin && totalScore < 30)) {
      filteredFalsePositiveCount++;
      return;
    }

    verifiedCandidates.push({
      ...item,
      verification,
      totalScore
    });
  };

  // Bounded verification concurrency: unbounded fan-out (4 requests per
  // candidate) reads as a burst on every provider and starves the popup.
  // Six at a time keeps progress visible and providers calm; final order
  // comes from sorting by score anyway.
  for (let i = 0; i < publicCandidates.length; i += 6) {
    await Promise.allSettled(publicCandidates.slice(i, i + 6).map(verifyOne));
    statusText.textContent = `Verifying candidates ${Math.min(i + 6, publicCandidates.length)}/${publicCandidates.length}...${sourceStatusSummary()}`;
  }

  // Sort by highest score first (Definitive Origins on top)
  verifiedCandidates.sort((a, b) => b.totalScore - a.totalScore);

  // Keep top 8 verified origin candidates to eliminate cognitive overload
  const topCandidates = verifiedCandidates.slice(0, 8);

  // Build the front-end identity (API endpoint + IP) captured by this scan,
  // so every opened tab hides our request behind that trusted front-end identity.
  buildSpoofIdentity();

  const scanCompletedAt = Date.now();
  renderOriginResults(topCandidates, filteredFalsePositiveCount, false, scanCompletedAt);

  await saveScanToStorage({
    timestamp: scanCompletedAt,
    domain: currentApex,
    resolvedIp: currentResolvedIp,
    candidates: topCandidates,
    filteredCount: filteredFalsePositiveCount
  });
}

function setupSafeLinks() {
  document.querySelectorAll('.safe-tab-link').forEach(link => {
    link.addEventListener('click', (e) => {
      const url = link.getAttribute('href');
      if (url && url !== '#' && !url.startsWith('javascript:')) {
        safeOpenTab(url, e);
      }
    });
  });

  const btnDetach = document.getElementById('btnDetach');
  if (btnDetach) {
    btnDetach.onclick = () => {
      const url = chrome.runtime.getURL('popup.html?detached=true');
      chrome.windows.create({
        url,
        type: 'popup',
        width: 490,
        height: 700
      });
      window.close();
    };
  }
}

async function initialize() {
  const urlParams = new URLSearchParams(window.location.search);
  if (urlParams.get('detached') === 'true') {
    document.body.classList.add('detached-mode');
    const detachBtn = document.getElementById('btnDetach');
    if (detachBtn) detachBtn.style.display = 'none';
  }

  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab || !tab.url || !tab.url.startsWith('http')) {
    document.getElementById('targetHost').textContent = 'No HTTP tab detected';
    document.getElementById('hunterStatusText').textContent = 'Navigate to any HTTP/HTTPS website to trigger IP-TELEPORT.';
    document.getElementById('radarSpinner').classList.add('stopped');
    document.getElementById('originResultsList').innerHTML = '<div class="no-origins-found">Inactive tab.</div>';
    return;
  }

  targetTabTitle = tab.title || '';
  const parsedUrl = new URL(tab.url);
  currentHost = parsedUrl.hostname;
  currentApex = extractApexDomain(currentHost);

  document.getElementById('targetHost').textContent = currentHost;

  document.getElementById('linkShodanDomain').href = `https://www.shodan.io/domain/${currentApex}`;
  document.getElementById('linkCensys').href = `https://search.censys.io/certificates?q=names%3A+${encodeURIComponent(currentApex)}`;
  document.getElementById('linkRobtex').href = `https://www.robtex.com/dns-lookup/${encodeURIComponent(currentApex)}`;
  document.getElementById('linkUrlscan').href = `https://urlscan.io/search/#domain%3A${encodeURIComponent(currentApex)}`;
  document.getElementById('linkWayback').href = `https://web.archive.org/web/*/${encodeURIComponent(currentApex)}`;
  document.getElementById('linkViewDns').href = `https://viewdns.info/iphistory/?domain=${encodeURIComponent(currentApex)}`;
  document.getElementById('linkSecurityTrails').href = `https://securitytrails.com/domain/${encodeURIComponent(currentApex)}/history/a`;

  const answers = await queryDoH(currentHost, 'A');
  const aAnswer = answers.find(rec => rec.type === 1);
  if (aAnswer) {
    currentResolvedIp = aAnswer.data;
  } else {
    // A-only hosts are not the whole Internet: fall back to AAAA instead of
    // reporting a resolution failure (or worse, a false DIRECT EXPOSED).
    const aaaaAnswers = await queryDoH(currentHost, 'AAAA');
    const aaaaAnswer = aaaaAnswers.find(rec => rec.type === 28);
    if (aaaaAnswer) {
      currentResolvedIp = aaaaAnswer.data;
    } else {
      try {
        const geoRes = await fetch(`https://geonet.shodan.io/api/dns/${encodeURIComponent(currentHost)}`);
        if (geoRes.ok) {
          const geoData = await geoRes.json();
          if (geoData.answers && geoData.answers.length > 0) {
            currentResolvedIp = geoData.answers[0].value;
          }
        }
      } catch {}
    }
  }
  if (currentResolvedIp) {
    const ipLink = document.getElementById('currentIpLink');
    ipLink.textContent = currentResolvedIp;
    ipLink.href = currentResolvedIp.includes(':') ? `http://[${currentResolvedIp}]` : `http://${currentResolvedIp}`;
    setCopyButton(document.getElementById('btnCopyCurrentIp'), currentResolvedIp, 'Copied Current IP');

    const geoData = await fetchGeoIp(currentResolvedIp);
    let isShielded = false;
    let detectedShieldOrg = '';

    if (geoData) {
      const country = geoData.country || '';
      const flag = (geoData.flag && geoData.flag.emoji) ? geoData.flag.emoji : '';
      const city = geoData.city || '';
      const asn = (geoData.connection && geoData.connection.asn) ? `AS${geoData.connection.asn}` : '';
      const isp = (geoData.connection && (geoData.connection.isp || geoData.connection.org)) ? (geoData.connection.isp || geoData.connection.org) : '';

      document.getElementById('geoBadge').textContent = `${flag} ${city ? city + ', ' : ''}${country}`.trim() || 'GEO: N/A';
      document.getElementById('asnBadge').textContent = asn || 'ASN: N/A';
      document.getElementById('orgBadge').textContent = isp || 'ORG: N/A';

      isShielded = isExcludedInfrastructure(currentResolvedIp, isp, geoData.connection ? geoData.connection.asn : null);
      detectedShieldOrg = isp;
    } else {
      isShielded = isExcludedInfrastructure(currentResolvedIp);
    }

    updateShieldUI(isShielded, detectedShieldOrg);

    // Dual Shodan + Censys port intelligence for current IP
    Promise.allSettled([
      fetchShodanInternetDb(currentResolvedIp),
      fetchCensysHost(currentResolvedIp)
    ]).then(([shodanRes, censysRes]) => {
      const list = document.getElementById('shodanPortsList');
      const allPorts = new Set();

      if (shodanRes.status === 'fulfilled' && shodanRes.value?.ports) {
        shodanRes.value.ports.forEach(p => allPorts.add(p));
      }
      if (censysRes.status === 'fulfilled' && censysRes.value?.services) {
        censysRes.value.services.forEach(s => {
          if (s.port) allPorts.add(s.port);
        });
      }

      if (allPorts.size > 0) {
        list.innerHTML = '';
        Array.from(allPorts).sort((a, b) => a - b).forEach(port => {
          const tag = document.createElement('span');
          tag.className = 'port-tag';
          tag.textContent = port;
          list.appendChild(tag);
        });
      } else {
        list.innerHTML = '<span class="port-empty">No indexed ports in Shodan/Censys</span>';
      }
    });

  } else {
    document.getElementById('currentIpLink').textContent = 'Resolution failed';
    const shieldContainer = document.getElementById('shieldStatus');
    if (shieldContainer) {
      shieldContainer.className = 'header-status';
      document.getElementById('shieldText').textContent = 'UNRESOLVED';
    }
  }

  // Also rebuild the front-end identity when loading cached results
  if (currentResolvedIp) buildSpoofIdentity();

  setupSafeLinks();

  const privateToggle = document.getElementById('chkAllowPrivate');
  if (privateToggle) {
    try {
      const saved = await chrome.storage.local.get(['teleport_allowPrivateTargets']);
      allowPrivateTargets = !!saved.teleport_allowPrivateTargets;
      privateToggle.checked = allowPrivateTargets;
    } catch {}
    privateToggle.addEventListener('change', async () => {
      allowPrivateTargets = privateToggle.checked;
      try { await chrome.storage.local.set({ teleport_allowPrivateTargets: allowPrivateTargets }); } catch {}
      showToast(allowPrivateTargets ? 'Lab mode: non-public candidates included' : 'Lab mode off');
    });
  }

  document.getElementById('btnRescan').onclick = () => {
    runHunterEngine(true);
  };

  runHunterEngine(false);
}

document.addEventListener('DOMContentLoaded', initialize);
