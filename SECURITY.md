# Security policy

## Reporting a vulnerability

Email **info-kestrel-session@anantt.com**. Please do not open a public issue or
pull request for a security problem.

Include what you can:

- the version or commit
- your settings, and which store you use (memory, Redis or Postgres)
- steps to reproduce, or a proof of concept
- what an attacker gains

Do not send real session cookies, keys or user data. Test only against systems
you own.

We will confirm that we received your report and tell you what we plan to do.
Please give us time to release a fix before you publish details.

## Supported versions

kestrel-session is a prototype. Fixes go into the latest release only.

## Known limits

These are documented, so a report is useful only if the effect is worse than
described: see [What it does not stop](README.md#what-it-does-not-stop) and
[Limits under a flood](CONFIGURATION.md#limits-under-a-flood).
