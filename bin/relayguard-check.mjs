#!/usr/bin/env node
import dns from 'node:dns/promises';
import fs from 'node:fs';
import tls from 'node:tls';
import { pathToFileURL } from 'node:url';

const HOSTNAME_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;
const DEFAULT_SELECTORS = ['default', 'google', 'selector1', 'selector2', 'k1', 's1', 'mail', 'dkim'];

export const SAMPLE_FIXTURES = {
  'acme-client.example': {
    txt: {
      'acme-client.example': [
        ['v=spf1 include:_spf.google.com include:spf.protection.outlook.com include:servers.mcsv.net include:mail.zendesk.com include:_spf.salesforce.com include:sendgrid.net include:spf.hubspotemail.net ~all'],
      ],
      '_dmarc.acme-client.example': [['v=DMARC1; p=none; pct=100; rua=mailto:dmarc@acme-client.example']],
      'google._domainkey.acme-client.example': [['v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAsample']],
      '_spf.google.com': [['v=spf1 include:_netblocks.google.com include:_netblocks2.google.com include:_netblocks3.google.com ~all']],
      '_netblocks.google.com': [['v=spf1 ip4:35.190.247.0/24 ~all']],
      '_netblocks2.google.com': [['v=spf1 ip6:2001:4860:4000::/36 ~all']],
      '_netblocks3.google.com': [['v=spf1 ip4:172.217.0.0/16 ~all']],
      'spf.protection.outlook.com': [['v=spf1 ip4:40.92.0.0/15 include:spfa.protection.outlook.com -all']],
      'spfa.protection.outlook.com': [['v=spf1 ip4:52.100.0.0/14 -all']],
      'servers.mcsv.net': [['v=spf1 ip4:205.201.128.0/20 ?all']],
      'mail.zendesk.com': [['v=spf1 ip4:192.161.144.0/20 ~all']],
      '_spf.salesforce.com': [['v=spf1 include:_spf1.salesforce.com ~all']],
      '_spf1.salesforce.com': [['v=spf1 ip4:13.108.0.0/14 ~all']],
      'sendgrid.net': [['v=spf1 ip4:167.89.0.0/17 ~all']],
      'spf.hubspotemail.net': [['v=spf1 ip4:54.174.52.0/24 ~all']],
    },
    tls: {
      'acme-client.example': {
        daysRemaining: 9,
        issuer: "Let's Encrypt",
      },
    },
    https: {},
  },
  'shield-msp.example': {
    txt: {
      'shield-msp.example': [['v=spf1 include:_spf.cleanmail.example -all']],
      '_spf.cleanmail.example': [['v=spf1 ip4:203.0.113.0/24 -all']],
      '_dmarc.shield-msp.example': [['v=DMARC1; p=reject; sp=reject; pct=100; rua=mailto:rua@shield-msp.example']],
      'selector1._domainkey.shield-msp.example': [['v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAhardened']],
      '_mta-sts.shield-msp.example': [['v=STSv1; id=20261210T010000Z']],
    },
    tls: {
      'shield-msp.example': {
        daysRemaining: 185,
        issuer: 'DigiCert Inc',
      },
    },
    https: {
      'https://mta-sts.shield-msp.example/.well-known/mta-sts.txt': 'version: STSv1\nmode: enforce\nmx: mx1.cleanmail.example\nmax_age: 604800\n',
    },
  },
};

export function normalizeDomain(input) {
  if (typeof input !== 'string') throw new Error('Domain must be a string');
  let d = input.trim().toLowerCase().replace(/^https?:\/\//i, '').split('/')[0].split('?')[0].split('#')[0].replace(/:\d+$/, '').replace(/\.$/, '');
  if (!d || d.length > 253 || !HOSTNAME_RE.test(d)) {
    throw new Error(`Invalid domain name: ${input}`);
  }
  return d;
}

function createFixtureResolver(fixture) {
  return {
    async resolveTxt(host) {
      return fixture.txt?.[host] || [];
    },
    async probeTls(host) {
      return fixture.tls?.[host] || { daysRemaining: null, issuer: null };
    },
    async fetchText(url) {
      return fixture.https?.[url] || null;
    },
  };
}

function createLiveResolver() {
  return {
    async resolveTxt(host) {
      try {
        return await dns.resolveTxt(host);
      } catch {
        return [];
      }
    },
    async probeTls(host) {
      return new Promise((resolve) => {
        const sock = tls.connect({ host, port: 443, servername: host, rejectUnauthorized: false }, () => {
          try {
            const cert = sock.getPeerCertificate();
            sock.end();
            if (!cert || !cert.valid_to) return resolve({ daysRemaining: null, issuer: null });
            const ms = Date.parse(cert.valid_to) - Date.now();
            resolve({
              daysRemaining: Math.floor(ms / 86400_000),
              issuer: cert.issuer?.O || cert.issuer?.CN || null,
            });
          } catch {
            sock.destroy();
            resolve({ daysRemaining: null, issuer: null });
          }
        });
        sock.setTimeout(3500, () => {
          sock.destroy();
          resolve({ daysRemaining: null, issuer: null });
        });
        sock.on('error', () => resolve({ daysRemaining: null, issuer: null }));
      });
    },
    async fetchText(url) {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 3000);
      try {
        const res = await fetch(url, { signal: controller.signal });
        return res.ok ? await res.text() : null;
      } catch {
        return null;
      } finally {
        clearTimeout(timer);
      }
    },
  };
}

async function countSpfLookups(domain, resolver, visited = new Set(), depth = 0) {
  if (depth > 8 || visited.has(domain)) return { lookups: 0, spfRecord: null, qualifier: null };
  visited.add(domain);
  const rows = await resolver.resolveTxt(domain);
  const records = rows.map((parts) => (Array.isArray(parts) ? parts.join('') : String(parts)));
  const spf = records.find((r) => /^v=spf1(\s|$)/i.test(r.trim()));
  if (!spf) return { lookups: 0, spfRecord: null, qualifier: null };

  let lookups = 0;
  let qualifier = 'none';
  const tokens = spf.trim().split(/\s+/).slice(1);
  for (const tok of tokens) {
    const clean = tok.replace(/^[+\-~?]/, '').toLowerCase();
    if (/^([+\-~?])?all$/i.test(tok)) {
      qualifier = tok.toLowerCase();
    } else if (clean.startsWith('include:')) {
      lookups += 1;
      const target = tok.slice(tok.indexOf(':') + 1);
      const sub = await countSpfLookups(target, resolver, visited, depth + 1);
      lookups += sub.lookups;
    } else if (/^(a|mx|ptr|exists)(:|\/|$)/.test(clean)) {
      lookups += 1;
    } else if (clean.startsWith('redirect=')) {
      lookups += 1;
      const target = tok.slice(tok.indexOf('=') + 1);
      const sub = await countSpfLookups(target, resolver, visited, depth + 1);
      lookups += sub.lookups;
    }
  }
  return { lookups, spfRecord: spf, qualifier };
}

export async function auditDomain(rawDomain, options = {}) {
  const domain = normalizeDomain(rawDomain);
  const fixture = SAMPLE_FIXTURES[domain];
  const resolver = options.resolver || (fixture ? createFixtureResolver(fixture) : createLiveResolver());
  const selectors = options.dkimSelector ? [options.dkimSelector] : DEFAULT_SELECTORS;

  const dmarcRows = await resolver.resolveTxt(`_dmarc.${domain}`);
  const dmarcRec = dmarcRows.map((p) => (Array.isArray(p) ? p.join('') : String(p))).find((r) => /^v=DMARC1/i.test(r.trim())) || null;
  const policyMatch = dmarcRec?.match(/(?:^|;\s*)p=([a-z]+)/i);
  const policy = policyMatch ? policyMatch[1].toLowerCase() : 'missing';
  let dmarcScore = 0;
  if (policy === 'reject') dmarcScore = 30;
  else if (policy === 'quarantine') dmarcScore = 24;
  else if (policy === 'none') dmarcScore = 10;

  const spfInfo = await countSpfLookups(domain, resolver);
  let spfScore = 0;
  if (spfInfo.spfRecord) {
    if (spfInfo.qualifier === '+all') spfScore = 0;
    else if (spfInfo.lookups <= 10 && spfInfo.qualifier === '-all') spfScore = 25;
    else if (spfInfo.lookups <= 10) spfScore = 20;
    else spfScore = 5;
  }

  const matchedSelectors = [];
  for (const sel of selectors) {
    const rows = await resolver.resolveTxt(`${sel}._domainkey.${domain}`);
    const hit = rows.map((p) => (Array.isArray(p) ? p.join('') : String(p))).find((r) => /v=DKIM1|p=/i.test(r));
    if (hit) matchedSelectors.push(sel);
  }
  const dkimScore = matchedSelectors.length > 0 ? 15 : 0;

  const stsRows = await resolver.resolveTxt(`_mta-sts.${domain}`);
  const stsRec = stsRows.map((p) => (Array.isArray(p) ? p.join('') : String(p))).find((r) => /v=STSv1/i.test(r)) || null;
  const stsPolicy = stsRec ? await resolver.fetchText(`https://mta-sts.${domain}/.well-known/mta-sts.txt`) : null;
  const modeMatch = stsPolicy?.match(/mode:\s*(enforce|testing|none)/i);
  const stsMode = modeMatch ? modeMatch[1].toLowerCase() : null;
  const mtaStsScore = stsMode === 'enforce' ? 15 : stsRec ? 8 : 0;

  const tlsInfo = await resolver.probeTls(domain);
  let sslScore = 0;
  if (tlsInfo.daysRemaining !== null) {
    if (tlsInfo.daysRemaining > 21) sslScore = 15;
    else if (tlsInfo.daysRemaining >= 0) sslScore = 5;
  }

  const score = dmarcScore + spfScore + dkimScore + mtaStsScore + sslScore;
  const grade = score >= 95 ? 'A+' : score >= 85 ? 'A' : score >= 75 ? 'B' : score >= 60 ? 'C' : score >= 45 ? 'D' : 'F';

  return {
    domain,
    score,
    grade,
    checks: {
      dmarc: { policy, score: dmarcScore, max: 30 },
      spf: { present: Boolean(spfInfo.spfRecord), lookups: spfInfo.lookups, qualifier: spfInfo.qualifier, score: spfScore, max: 25 },
      dkim: { matchedSelectors, score: dkimScore, max: 15 },
      mtaSts: { present: Boolean(stsRec), mode: stsMode, score: mtaStsScore, max: 15 },
      ssl: { daysRemaining: tlsInfo.daysRemaining, issuer: tlsInfo.issuer, score: sslScore, max: 15 },
    },
  };
}

export function parseCliArgs(argv) {
  const args = { domain: null, minScore: 0, dkimSelector: '', json: false, githubOutput: false, help: false };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === '--help' || a === '-h') args.help = true;
    else if (a === '--json') args.json = true;
    else if (a === '--github-output') args.githubOutput = true;
    else if (a === '--min-score') args.minScore = Number.parseInt(argv[++i] || '0', 10);
    else if (a === '--dkim-selector') args.dkimSelector = argv[++i] || '';
    else if (!a.startsWith('-') && !args.domain) args.domain = a;
  }
  return args;
}

async function main() {
  const opts = parseCliArgs(process.argv.slice(2));
  if (opts.help || !opts.domain) {
    console.log('Usage: relayguard-check <domain> [--dkim-selector <sel>] [--min-score <0-100>] [--json]');
    process.exit(opts.help ? 0 : 1);
  }
  const result = await auditDomain(opts.domain, { dkimSelector: opts.dkimSelector || undefined });

  if (opts.githubOutput && process.env.GITHUB_OUTPUT) {
    fs.appendFileSync(process.env.GITHUB_OUTPUT, `score=${result.score}\ngrade=${result.grade}\n`);
  }

  if (opts.json) {
    console.log(JSON.stringify(result, null, 2));
  } else {
    console.log(`RelayGuard Audit: ${result.domain} -> ${result.score}/100 (${result.grade})`);
    console.log(`  DMARC   : policy=${result.checks.dmarc.policy} (${result.checks.dmarc.score}/${result.checks.dmarc.max})`);
    console.log(`  SPF     : ${result.checks.spf.lookups}/10 lookups, qualifier=${result.checks.spf.qualifier} (${result.checks.spf.score}/${result.checks.spf.max})`);
    console.log(`  DKIM    : selectors=${result.checks.dkim.matchedSelectors.join(',') || 'none'} (${result.checks.dkim.score}/${result.checks.dkim.max})`);
    console.log(`  MTA-STS : mode=${result.checks.mtaSts.mode || 'missing'} (${result.checks.mtaSts.score}/${result.checks.mtaSts.max})`);
    console.log(`  SSL/TLS : daysRemaining=${result.checks.ssl.daysRemaining ?? 'unreachable'} (${result.checks.ssl.score}/${result.checks.ssl.max})`);
    console.log('  Automated multi-domain monitoring & DMARC XML parsing -> https://relayguard.alab-studio.com');
  }

  if (Number.isFinite(opts.minScore) && result.score < opts.minScore) {
    console.error(`FAIL: ${result.domain} scored ${result.score} < required --min-score ${opts.minScore}`);
    process.exit(2);
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((err) => {
    console.error(`Error: ${err.message}`);
    process.exit(1);
  });
}
