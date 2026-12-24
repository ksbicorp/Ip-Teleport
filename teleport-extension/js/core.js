/**
 * IP-Teleport // Shared core logic
 *
 * Single source of truth for pure helpers used by popup.js, background.js
 * (service worker via importScripts) and the Node test suite. No DOM, no
 * chrome.* APIs, no network: this file must stay loadable everywhere.
 */
(function (global) {
  'use strict';

  function ipToInt(ip) {
    return String(ip).split('.').reduce((acc, oct) => (acc << 8) + parseInt(oct, 10), 0) >>> 0;
  }

  function isIpv4(ip) {
    if (typeof ip !== 'string') return false;
    const parts = ip.split('.');
    if (parts.length !== 4) return false;
    return parts.every(part => /^(0|[1-9][0-9]*)$/.test(part) && Number(part) <= 255);
  }

  function matchCidr(ip, cidr) {
    try {
      const [range, bitsRaw = '32'] = String(cidr).split('/');
      const bits = parseInt(bitsRaw, 10);
      if (!isIpv4(ip) || !isIpv4(range) || Number.isNaN(bits) || bits < 0 || bits > 32) {
        return false;
      }
      if (bits === 0) return true;
      const mask = bits === 32 ? 0xffffffff : (~((2 ** (32 - bits)) - 1)) >>> 0;
      return (ipToInt(ip) & mask) === (ipToInt(range) & mask);
    } catch {
      return false;
    }
  }

  // Official reverse proxy / CDN subnets (IPv4)
  const CLOUDFLARE_CIDRS = [
    '173.245.48.0/20', '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22',
    '141.101.64.0/18', '108.162.192.0/18', '190.93.240.0/20', '188.114.96.0/20',
    '197.234.240.0/22', '198.41.128.0/17', '162.158.0.0/15', '104.16.0.0/13',
    '104.24.0.0/14', '172.64.0.0/13', '131.0.72.0/22'
  ];

  const EXCLUDED_CIDRS = [
    ...CLOUDFLARE_CIDRS,
    // DiamWall
    '216.146.31.0/24',
    // Sucuri
    '192.124.249.0/24', '185.93.228.0/22',
    // Incapsula/Imperva
    '199.83.128.0/21', '107.154.0.0/16', '149.126.72.0/21', '45.60.0.0/16', '45.64.64.0/22',
    // DDoS-Guard
    '186.2.160.0/24', '190.115.16.0/20'
  ];

  // Cloudflare IPv6 prefixes (for badge / shield heuristics only)
  const CLOUDFLARE_IPV6_PREFIXES = ['2606:4700:', '2a06:98c1:', '2400:cb00:'];

  // CDNs, WAFs, and Third-Party Mail/SaaS ASNs that are NOT origin web servers
  const EXCLUDED_ASNS = [
    // CDNs & WAFs
    13335,  // Cloudflare
    207731, // DiamWall
    30148,  // Sucuri
    19551,  // Incapsula/Imperva
    54113,  // Fastly
    20940, 16625, 35994, // Akamai
    57724,  // DDoS-Guard
    59729,  // StormWall
    202422, // ArvanCloud
    16509,  // Amazon CloudFront
    60066,  // BunnyCDN
    // Third-Party Mail & Cloud SaaS Providers (False Positive Sources)
    15169, 396982, // Google LLC (Gmail, Google Workspace, G Suite)
    8075, 8068, 8074, 8070, // Microsoft Corporation (Outlook, Office 365, Azure Front Door)
    26496,  // GoDaddy Mail Services
    32787,  // ProtonMail
    26002,  // Zoho Corporation
    13535,  // SendGrid / Twilio
    14782,  // Mailgun Technologies
    36459,  // GitHub Pages
    133165, // Vercel
    394161, // Shopify
    13324   // Zendesk
  ];

  const EXCLUDED_ORGS = [
    'cloudflare', 'diamwall', 'sucuri', 'incapsula', 'imperva',
    'fastly', 'akamai', 'ddos-guard', 'stormwall', 'blazingfast',
    'qrator', 'variti', 'deflect', 'ovh anti-ddos', 'arvancloud',
    'cloudfront', 'bunnycdn', 'keycdn', 'cachefly',
    'google llc', 'google workspace', 'google mail', 'gmail',
    'microsoft corporation', 'outlook', 'office 365', 'zoho mail',
    'sendgrid', 'mailgun', 'shopify', 'zendesk', 'github, inc', 'vercel'
  ];

  const EXCLUDED_HOST_SUFFIXES = [
    'cloudflare.net', 'cloudflare.com', 'diamwall.com', 'sucuridns.com',
    'incapdns.net', 'fastly.net', 'akamaitechnologies.com', 'ddos-guard.net',
    'google.com', 'googlemail.com', '1e100.net', 'outlook.com', 'microsoft.com',
    'zoho.com', 'mailgun.org', 'sendgrid.net', 'shopify.com', 'github.io',
    'vercel.app', 'netlify.app', 'zendesk.com', 'statuspage.io', 'hubspot.com',
    'cloudfront.net', 'b-cdn.net'
  ];

  // Private / reserved / documentation ranges. Candidates in these ranges are
  // filtered by default; the popup exposes an explicit lab opt-in toggle.
  const NON_PUBLIC_CIDRS = [
    '0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8',
    '169.254.0.0/16', '172.16.0.0/12', '192.0.0.0/24', '192.0.2.0/24',
    '192.88.99.0/24', '192.168.0.0/16', '198.18.0.0/15', '198.51.100.0/24',
    '203.0.113.0/24', '224.0.0.0/4', '240.0.0.0/4'
  ];

  function isPublicIpv4(ip) {
    if (!isIpv4(ip)) return false;
    return !NON_PUBLIC_CIDRS.some(cidr => matchCidr(ip, cidr));
  }

  function isCloudflareIp(ip) {
    if (!ip || typeof ip !== 'string') return false;
    if (ip.includes(':')) {
      const lower = ip.toLowerCase();
      return CLOUDFLARE_IPV6_PREFIXES.some(p => lower.startsWith(p));
    }
    return CLOUDFLARE_CIDRS.some(cidr => matchCidr(ip, cidr));
  }

  // Common second-level suffixes (a pragmatic subset of the Public Suffix
  // List — two-label suffixes that must be kept with the registrable name).
  const TWO_LABEL_SUFFIXES = new Set([
    'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'me.uk', 'net.uk', 'plc.uk', 'sch.uk',
    'com.au', 'net.au', 'org.au', 'edu.au', 'gov.au', 'co.nz', 'com.br', 'com.cn',
    'com.tw', 'co.jp', 'co.kr', 'co.in', 'com.mx', 'co.za', 'com.ar', 'com.co',
    'com.my', 'com.ph', 'com.vn', 'com.pk', 'com.bd', 'com.np', 'com.lk', 'com.eg',
    'com.ng', 'com.tr', 'org.tr', 'gov.tr', 'edu.tr', 'net.tr', 'com.sg', 'com.hk',
    'co.id', 'com.pl', 'com.ru', 'com.ua', 'co.il', 'com.sa', 'com.qa', 'com.kw'
  ]);

  // Shared-hosting public suffixes: the registrable unit is one label below
  // these, and wildcard probing of the suffix itself is meaningless.
  const SHARED_HOSTING_SUFFIXES = new Set([
    'github.io', 'gitlab.io', 'vercel.app', 'netlify.app', 'pages.dev',
    'workers.dev', 'web.app', 'firebaseapp.com', 'herokuapp.com', 'appspot.com',
    'azurewebsites.net', 'cloudfront.net', 'onrender.com', 'fly.dev', 'deno.dev',
    'glitch.me', 'streamlit.app', 'hf.space', 'myshopify.com', 'wordpress.com',
    'blogspot.com', 's3.amazonaws.com'
  ]);

  function normalizedHost(hostname) {
    return String(hostname || '').trim().toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
  }

  function suffixLabelCount(host) {
    const parts = host.split('.');
    if (parts.length < 2) return 0;
    const lastTwo = parts.slice(-2).join('.');
    const lastThree = parts.length >= 3 ? parts.slice(-3).join('.') : '';
    if (SHARED_HOSTING_SUFFIXES.has(lastThree)) return 3;
    if (TWO_LABEL_SUFFIXES.has(lastTwo) || SHARED_HOSTING_SUFFIXES.has(lastTwo)) return 2;
    return 1;
  }

  function extractApexDomain(hostname) {
    const host = normalizedHost(hostname);
    if (!host) return '';
    if (host.includes(':') || isIpv4(host)) return host;
    const parts = host.split('.');
    if (parts.length <= 2) return host;
    const suffixLen = suffixLabelCount(host);
    if (parts.length <= suffixLen) return host;
    return parts.slice(-(suffixLen + 1)).join('.');
  }

  function isPublicSuffixHost(hostname) {
    const host = normalizedHost(hostname);
    if (!host || host.includes(':') || isIpv4(host)) return false;
    const parts = host.split('.');
    const suffixLen = suffixLabelCount(host);
    return suffixLen > 0 && parts.length === suffixLen;
  }

  function isSharedHostingHost(hostname) {
    const host = normalizedHost(hostname);
    if (!host) return false;
    return Array.from(SHARED_HOSTING_SUFFIXES).some(suffix => host === suffix || host.endsWith(`.${suffix}`));
  }

  function escapeHtml(value) {
    return String(value == null ? '' : value)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function escapeMarkdownCell(value) {
    return String(value == null ? '' : value)
      .replace(/\\/g, '\\\\')
      .replace(/\|/g, '\\|')
      .replace(/\s+/g, ' ')
      .trim();
  }

  function escapeMarkdownText(value) {
    return String(value == null ? '' : value)
      .replace(/\r\n|\r|\n/g, ' ')
      .replace(/`/g, '\\`')
      .trim();
  }

  function clampScore(score) {
    return Math.max(0, Math.min(100, Math.round(Number(score) || 0)));
  }

  function classifyCandidate(candidate) {
    const verification = (candidate && candidate.verification) || {};
    const score = clampScore(candidate && candidate.totalScore);
    if (verification.isConfirmedOrigin || score >= 70) return 'confirmed';
    if (score >= 40) return 'probable';
    return 'weak';
  }

  const api = {
    ipToInt,
    isIpv4,
    matchCidr,
    isPublicIpv4,
    isCloudflareIp,
    CLOUDFLARE_CIDRS,
    CLOUDFLARE_IPV6_PREFIXES,
    EXCLUDED_CIDRS,
    EXCLUDED_ASNS,
    EXCLUDED_ORGS,
    EXCLUDED_HOST_SUFFIXES,
    NON_PUBLIC_CIDRS,
    TWO_LABEL_SUFFIXES,
    SHARED_HOSTING_SUFFIXES,
    extractApexDomain,
    isPublicSuffixHost,
    isSharedHostingHost,
    escapeHtml,
    escapeMarkdownCell,
    escapeMarkdownText,
    clampScore,
    classifyCandidate
  };

  if (typeof module !== 'undefined' && module.exports) {
    module.exports = api;
  }
  global.TeleportCore = api;
})(typeof globalThis !== 'undefined' ? globalThis : this);
