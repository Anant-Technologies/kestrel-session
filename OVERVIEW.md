# kestrel-session: MVP spec

Dec 11, 2026 · @Hariraj Dyal · Working name; draft for discussion

## Summary

kestrel-session is a drop-in SDK that makes a stolen session cookie useless within minutes, without the app rewriting its login. Web comes first; mobile is planned. It is built for app developers: SaaS, fintech and AI-API companies protecting their own users' sessions.

- **Problem:** passkeys closed the login door, so attackers now steal the session issued after login. Infostealers lift cookies, and a copied cookie works from any machine.
- **Opening:** Chrome now ships Device Bound Session Credentials (DBSC), but each site must build new server endpoints. Safari and Firefox have no support, and native apps are not covered.
- **Product:** one middleware that speaks DBSC where the browser supports it, falls back to a WebCrypto-signed session elsewhere, and detects cookie replay. Hardware keys in mobile SDKs are planned.
- **First release:** the Express SDK (working prototype). Next.js is planned next.

## Why now

Three shifts in 2026 make session binding both necessary and newly buildable.

1. **Attackers moved to sessions.** Trend Micro reports that phishing-resistant login has lowered the resale value of passwords, pushing criminals toward session tokens, cookies and recovery flows ([Trend Micro](https://www.trendmicro.com/vinfo/br/security/news/cybercrime-and-digital-threats/from-stealers-to-systems-the-new-model-of-credential-theft)). Okta found infostealer logs sold with tools that pick out AI-service session tokens, with single victims facing bills near $1 million ([Okta](https://www.okta.com/blog/threat-intelligence/signing_in_without_actually_signing_in/)).
2. **Passkeys are mainstream.** FIDO Alliance estimates 5 billion passkeys in active use ([FIDO Alliance](https://fidoalliance.org/?p=89336)). The weak point moves from login to everything after it.
3. **The browser primitive shipped.** DBSC reached public availability in Chrome 146 on Windows, with macOS following ([Google](https://blog.google/security/protecting-cookies-with-device-bound-session-credentials/)). Google says sessions it protected this way saw a significant drop in theft. Sites still need new registration and refresh endpoints to use it, and Safari and Firefox have no implementation ([Corbado](https://www.corbado.com/blog/device-bound-session-credentials-dbsc)).

The gap: a strong primitive exists, but only in one browser family, and every app team must build and operate it themselves.

## Target users

- **AI and API platforms:** stolen sessions can be used to run up compute usage.
- **Fintech and crypto:** a hijacked session can act on a user's account.
- **B2B SaaS selling to enterprises:** security questionnaires increasingly ask how sessions are protected.

## Product architecture

The middleware runs inside the customer's server, so session cookies never leave it. A small browser script covers browsers without DBSC.

Private signing keys are created and kept on the user's device. The server stores only public keys.

| Where | What it stores | Who runs it |
| --- | --- | --- |
| User's device | Private signing key: held by the browser in hardware with Chrome DBSC, or a non-extractable WebCrypto key (session-client.js) | The user's hardware and browser |
| Customer's server | kestrel-session middleware; public key per session; session records; cookie tokens | The customer |

The prototype keeps sessions in memory and stores cookie tokens as they are. Planned: Redis or Postgres storage, and storing tokens only as hashes.

**Later, optional (not built):** a hosted service that receives risk events and provides a dashboard and alerts. To be validated with early users.

## MVP scope

The MVP proves one claim to early users: a cookie copied off a user's machine stops working within minutes, on every major browser, with under a day of integration work.

**In scope (v0.1, about 10 weeks for one engineer). Items marked planned are not built yet.**

1. **Node middleware:** Express today, Next.js planned. Issues a short-lived session cookie (5 minutes) plus a binding record per session.
2. **DBSC path:** registration and refresh endpoints following the W3C draft, so Chrome on Windows and macOS uses its hardware-held key. Written, but not yet tested against a real Chrome.
3. **Fallback path:** a small browser script creates a non-extractable ECDSA P-256 key with WebCrypto and signs each refresh challenge. Covers Safari, Firefox and older Chrome.
4. **Replay detection:** cookie token rotation with reuse detection. Reuse of a rotated cookie, or a refresh signed with the wrong key, revokes the session by default.
5. **Risk signals:** key mismatch, challenge replay, unbound session, rotated cookie reuse and IP address change, each passed to the app's `onRisk` handler. Planned: country change, concurrent use and step-up.
6. **Minimal status view:** a JSON endpoint in the demo showing sessions bound (DBSC, fallback or unbound), revocations and recent events. A dashboard page is planned.

**Limits**

- The fallback key is software-held. It defeats cookie-only theft, which is what most infostealers sell, but malware that copies the whole browser profile may also copy the key. DBSC is the strong tier today; mobile hardware keys are planned.
- Like DBSC itself, kestrel-session does not stop malware acting live on the user's device while it is resident. It forces the attacker to stay on the device, where endpoint tools can catch it.
- A stolen short-lived cookie still works until it expires (5 minutes by default).

**Not in v0.1:** mobile SDKs, Python/Ruby/Go servers, IdP plug-ins, SOC 2, edge proxy, hosted service.

## Sources

- [Google: Protecting cookies with Device Bound Session Credentials](https://blog.google/security/protecting-cookies-with-device-bound-session-credentials/)
- [W3C: Device Bound Session Credentials draft](https://www.w3.org/TR/dbsc/)
- [Chrome Developers: DBSC implementation guide](https://developer.chrome.com/docs/web-platform/device-bound-session-credentials)
- [Corbado: DBSC browser support status](https://www.corbado.com/blog/device-bound-session-credentials-dbsc)
- [Trend Micro: From Stealers to Systems](https://www.trendmicro.com/vinfo/br/security/news/cybercrime-and-digital-threats/from-stealers-to-systems-the-new-model-of-credential-theft)
- [Okta: Signing in without actually signing in](https://www.okta.com/blog/threat-intelligence/signing_in_without_actually_signing_in/)
- [FIDO Alliance: 5 billion passkeys](https://fidoalliance.org/?p=89336)
