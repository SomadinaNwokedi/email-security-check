#!/usr/bin/env python3
"""email_security_check.py - quick email-security posture check for any domain.

Checks whether a domain is protected against email spoofing: SPF, DMARC policy, and MX.
A domain with no DMARC (or p=none) can be impersonated - attackers send email "as" them.

Usage:  python3 email_security_check.py example.com
Requires: dig (dnsutils). No external Python packages.
"""
import subprocess, sys, re


def txt(name):
    try:
        out = subprocess.run(["dig", "+short", "TXT", name], capture_output=True, text=True, timeout=10).stdout
        return [l.strip('"') for l in out.splitlines() if l.strip()]
    except Exception:
        return []


def has(name, kind):
    try:
        return bool(subprocess.run(["dig", "+short", kind, name], capture_output=True, text=True, timeout=10).stdout.strip())
    except Exception:
        return False


def check(domain):
    score, notes = 0, []
    spf = [r for r in txt(domain) if r.lower().startswith("v=spf1")]
    if spf:
        score += 3; notes.append("SPF: present ✅")
        if "-all" in spf[0]:
            score += 1; notes.append("  SPF is strict (-all) ✅")
        elif "~all" in spf[0]:
            notes.append("  SPF is soft (~all) - consider -all")
    else:
        notes.append("SPF: MISSING ❌ (anyone can claim to send for you)")

    dmarc = [r for r in txt("_dmarc." + domain) if r.lower().startswith("v=dmarc1")]
    if dmarc:
        m = re.search(r"p=(\w+)", dmarc[0])
        pol = m.group(1).lower() if m else "none"
        if pol in ("quarantine", "reject"):
            score += 5; notes.append(f"DMARC: enforced (p={pol}) ✅")
        else:
            score += 1; notes.append("DMARC: present but p=none ❌ (not enforced - spoofable)")
    else:
        notes.append("DMARC: MISSING ❌ (this is how spoofed email reaches your customers)")

    if has(domain, "MX"):
        score += 1; notes.append("MX: present ✅")
    else:
        notes.append("MX: none")

    return min(score, 10), notes


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("usage: python3 email_security_check.py <domain>"); sys.exit(1)
    d = sys.argv[1].strip().lower().replace("https://", "").replace("http://", "").strip("/")
    s, notes = check(d)
    print(f"\nEmail security for {d}: {s}/10\n" + "-" * 40)
    for n in notes:
        print(n)
    print("\nBuilt by Securitik - https://securitik.com")
