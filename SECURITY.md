# Security Policy

GHOST is a pre-1.0 project maintained on a best-effort basis. It has not had a professional security audit. Do not rely on it where a failure would put someone at risk.

## Reporting a vulnerability

Report privately through GitHub: [Report a vulnerability](https://github.com/bulbashenko/ghost-vpn/security/advisories/new).

Do not open a public issue, pull request or discussion for a security problem.

Please include:

- the affected version or commit;
- what an attacker needs (no credentials, a client key, local access) and what they gain;
- steps or a proof of concept, and whether you actually ran it;
- a suggested fix, if you have one.

One problem per report. If you used AI tools to find or write it, say so, and check the claims before sending.

## What to expect

| Step | Target |
|---|---|
| Acknowledgement | within 7 days |
| First assessment | within 14 days |
| Fix and public advisory | within 90 days of the report |

These are targets, not guarantees. If a fix needs longer, we will say why and agree on a new date with you. Please do not disclose the issue publicly before the advisory is published or the agreed date has passed.

## Supported versions

Only the latest release and the `main` branch receive security fixes. There are no backports before 1.0.

## Scope

In scope:

- authentication or authorization bypass, key or plaintext disclosure;
- one client affecting another client's traffic or session;
- crashes, hangs or resource exhaustion of the server or client;
- ways for an observer or an active probe to identify a GHOST server or its traffic;
- privilege problems in the NetworkManager plugin;
- traffic leaving the tunnel while the VPN appears active.

Out of scope:

- problems that require an already compromised host or root on it;
- hardening suggestions with no concrete attack (open a normal issue);
- vulnerabilities in third-party dependencies that are not reachable through GHOST;
- volumetric denial of service against a network.

## Testing rules

Test only against servers you run yourself or have explicit permission to test. Do not access other people's traffic or data. We will not take legal action against research that follows this policy in good faith.

There is no bug bounty.

## Credit

Reporters are credited in the advisory unless they prefer not to be. We request a CVE for confirmed issues where it makes sense.
