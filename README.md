# RelayGuard CLI & GitHub Action

Zero-dependency CLI and GitHub Action to audit **DMARC**, **recursive SPF 10-lookup limits (RFC 7208)**, **DKIM**, **MTA-STS**, and **TLS/SSL certificate expiry** in CI/CD or locally.

Hosted web grader, DMARC XML `.gz` report parser, and multi-tenant agency monitoring: **https://relayguard.alab-studio.com**

## Quick CLI Usage

```bash
npx relayguard-cli yourdomain.com
npx relayguard-cli yourdomain.com --min-score 80 --json
```

## GitHub Actions Usage

Fail CI/CD builds if a domain's SPF lookup tree overflows 10 lookups, DMARC regresses, or SSL nears expiry:

```yaml
name: Domain Security Audit
on:
  schedule:
    - cron: '0 6 * * *'
  workflow_dispatch:

jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: gjjabil08-commits/relayguard-cli@main
        with:
          domain: 'example.com'
          min-score: '80'
```

## Free Web Tools

- Free Instant Grader: https://relayguard.alab-studio.com
- SPF 10-Lookup Checker: https://relayguard.alab-studio.com/spf-10-lookup-checker
- DMARC Policy & RUA XML Parser: https://relayguard.alab-studio.com/dmarc-checker
- SSL Expiry Checker: https://relayguard.alab-studio.com/ssl-expiry-checker
- MTA-STS Validator: https://relayguard.alab-studio.com/mta-sts-checker

## License

MIT
