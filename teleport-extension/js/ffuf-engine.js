/**
 * IP-TELEPORT // Embedded In-Browser FFUF Engine (Zero-Install / Self-Contained)
 * Implements:
 * 1. Chunked concurrency pool (25 DoH queries in flight)
 * 2. Wildcard DNS Auto-Calibration (-ac mode) to filter wildcard false positives
 * 3. 255-entry curated origin/backend wordlist (this.wordlist below)
 * 4. Hits feed the downstream ground-truth verifier in popup.js
 */

class FfufEngine {
  constructor() {
    this.concurrency = 25;
    this.wildcardIps = new Set();
    this.hasWildcard = false;

    // Curated high-yield wordlist (255 entries; guarded by tests/ffuf.test.js)
    this.wordlist = [
      // Direct Origin Bypasses
      'origin', 'origin-www', 'origin-app', 'origin-prod', 'origin-staging', 'origin-api',
      'direct', 'direct-connect', 'direct-origin', 'direct-ip', 'real', 'real-ip', 'naked',
      'unproxied', 'unshielded', 'backend', 'backend-api', 'backend-prod', 'backend-web',
      'cpanel', 'whm', 'webmail', 'mail', 'autodiscover', 'autoconfig', 'sip', 'vpn',
      
      // Development & Staging
      'dev', 'dev-api', 'dev-app', 'dev-origin', 'staging', 'staging-api', 'staging-app',
      'stg', 'stage', 'uat', 'test', 'beta', 'alpha', 'sandbox', 'preview', 'demo', 'qa',
      'qa1', 'qa2', 'preprod', 'canary', 'old', 'new', 'legacy', 'v1', 'v2', 'v3',

      // Administration & Infrastructure
      'admin', 'portal', 'control', 'panel', 'manager', 'mgmt', 'dashboard', 'console',
      'edge', 'node', 'node1', 'node2', 'node3', 'node4', 'cluster', 'cluster1',
      'gw', 'gateway', 'gateway1', 'gateway2', 'router', 'fw', 'firewall', 'bastion', 'jump',
      'corp', 'internal', 'intra', 'int', 'ext', 'local', 'office', 'lan', 'priv', 'dmz',
      'server', 'server1', 'server2', 'host', 'host1', 'host2', 'master', 'worker', 'pool',

      // Data, Auth & Storage
      'db', 'database', 'mysql', 'sql', 'pgsql', 'mongo', 'mongodb', 'redis', 'memcached',
      'elastic', 'elasticsearch', 'kibana', 'grafana', 'prometheus', 'zabbix', 'nagios',
      'status', 'monitor', 'health', 'metrics', 'logs', 'syslog', 'audit', 'telemetry',
      'auth', 'sso', 'idp', 'login', 'keycloak', 'identity', 'ldap', 'radius', 'ad',
      'registry', 'docker', 'k8s', 'git', 'gitlab', 'github', 'jenkins', 'ci', 'cd',
      'nas', 'storage', 's3', 'minio', 'backup', 'files', 'upload', 'download', 'archive',

      // Web, Mobile & Media
      'web', 'www2', 'www1', 'www3', 'web1', 'web2', 'm', 'mobile', 'static', 'assets',
      'img', 'images', 'media', 'cdn-origin', 'static-origin', 'media-origin', 'assets-origin',
      'cache', 'proxy', 'lb', 'loadbalancer', 'ingress', 'traefik', 'nginx', 'apache', 'haproxy',
      'api', 'api-origin', 'api-prod', 'api-dev', 'api-v1', 'api-v2', 'rest', 'graphql',
      'ws', 'websocket', 'stream', 'live', 'video', 'voice', 'sip1', 'sip2', 'relay',
      'hub', 'core', 'main', 'vip', 'vip1', 'vip2', 'front', 'frontend', 'app', 'app1', 'app2',

      // Commerce & Operations
      'pay', 'payment', 'checkout', 'billing', 'shop', 'store', 'cart', 'secure-pay',
      'client', 'clients', 'customer', 'crm', 'erp', 'helpdesk', 'support', 'service',
      'remote', 'access', 'dialin', 'connect', 'tunnel', 'sslvpn', 'openvpn', 'anyconnect',
      'sec', 'secure', 'ssl', 'ssh', 'ftp', 'sftp', 'ftps', 'tftp', 'samba', 'share',
      
      // Numbers & Clustered Subdomains
      'app01', 'app02', 'web01', 'web02', 'srv01', 'srv02', 'node01', 'node02',
      'dc1', 'dc2', 'ns1', 'ns2', 'ns3', 'dns', 'mx', 'smtp', 'pop', 'imap'
    ];
  }

  /**
   * Auto-Calibrate Wildcard DNS (-ac)
   * Probes random canary domains to detect wildcard DNS resolution.
   */
  async calibrateWildcard(apex, queryDoHFunc) {
    this.wildcardIps.clear();
    this.hasWildcard = false;

    // Four canaries, counted: an IP only counts as wildcard when at least
    // two independent canary answers contain it. Rotating wildcard pools
    // therefore degrade to "unknown", and the downstream verifier is the
    // backstop instead of a flood of false ffuf hits.
    const canaries = Array.from({ length: 4 }, () =>
      `ffuf-canary-${Math.random().toString(36).substring(2, 9)}.${apex}`);
    const counts = new Map();
    let responses = 0;

    const results = await Promise.allSettled(canaries.map(c => queryDoHFunc(c, 'A', 2500)));
    for (const res of results) {
      if (res.status !== 'fulfilled') continue;
      responses++;
      const seen = new Set();
      for (const rec of res.value || []) {
        if (rec.type === 1 && rec.data) seen.add(rec.data.trim());
      }
      for (const ip of seen) counts.set(ip, (counts.get(ip) || 0) + 1);
    }

    for (const [ip, count] of counts.entries()) {
      if (count >= 2 || responses <= 1) {
        this.wildcardIps.add(ip);
        this.hasWildcard = true;
      }
    }

    return {
      hasWildcard: this.hasWildcard,
      wildcardIps: Array.from(this.wildcardIps)
    };
  }

  /**
   * Run High-Speed Concurrency Fuzzing Pool
   */
  async runFuzz(apex, queryDoHFunc, isExcludedFunc, currentIp, onProgress, onHit) {
    // 1. Auto-Calibrate Wildcard DNS
    await this.calibrateWildcard(apex, queryDoHFunc);

    const hits = [];
    const total = this.wordlist.length;
    let completed = 0;

    // Chunked concurrency runner
    for (let i = 0; i < this.wordlist.length; i += this.concurrency) {
      const chunk = this.wordlist.slice(i, i + this.concurrency);
      const tasks = chunk.map(async sub => {
        const fqdn = `${sub}.${apex}`;
        try {
          const answers = await queryDoHFunc(fqdn, 'A', 2800);
          for (const record of answers) {
            if (record.type === 1 && record.data) {
              const ip = record.data.trim();

              // Wildcard DNS Filter (-ac): Discard if matching canary IP
              if (this.wildcardIps.has(ip)) {
                continue;
              }

              // Filter out known CDN/WAF/Mail provider IPs
              const coreApi = (typeof globalThis !== 'undefined' ? globalThis.TeleportCore : null);
              const validIp = coreApi && coreApi.isIpv4 ? coreApi.isIpv4(ip) : /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/.test(ip);
              if (ip && ip !== currentIp && !isExcludedFunc(ip) && validIp) {
                const hitItem = {
                  ip,
                  subdomain: fqdn,
                  source: `FFUF Wordlist: ${fqdn}`,
                  confidence: 'HIGH',
                  initialScore: 25
                };
                hits.push(hitItem);
                if (onHit) onHit(hitItem);
              }
            }
          }
        } catch {} finally {
          completed++;
        }
      });

      await Promise.allSettled(tasks);
      if (onProgress) {
        onProgress(Math.min(completed, total), total, hits.length);
      }
    }

    return hits;
  }
}

// Global instance ready for popup.js
if (typeof window !== 'undefined') {
  window.embeddedFfuf = new FfufEngine();
}
