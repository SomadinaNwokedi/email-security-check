# email-security-check

A tiny, dependency-free CLI that checks whether a domain is protected against **email spoofing** —
by inspecting its **SPF**, **DMARC**, and **MX** records.

Most businesses have no enforced DMARC, which means attackers can send email *as them* (fake invoices,
wire-fraud, phishing their customers). This tool shows that gap in seconds.

## Usage
```bash
python3 email_security_check.py yourdomain.com
```

## Example
```
Email security for example.com: 4/10
----------------------------------------
SPF: present ✅
DMARC: MISSING ❌ (this is how spoofed email reaches your customers)
MX: present ✅
```

Requires `dig` (install `dnsutils` / `bind-utils`). No Python packages needed.

Built by [Securitik](https://securitik.com) — practical cybersecurity for growing businesses.
