> This document is not legal advice. It describes how Sentinel behaves and what the project asks of you.

# Security policy

Sentinel is scanned by Sentinel in CI, so a vulnerability in Sentinel is treated like any other. Today that gate only checks that the scan pipeline runs cleanly — it does not yet block merges on findings, because the hunters that would produce findings are still being built. `SELF-SCAN.md` records what the scan does and does not establish.

## Reporting a vulnerability

Please report privately, not in a public issue or pull request.

Use GitHub's private vulnerability reporting on this repository: the **Security** tab, then **Report a vulnerability**. That keeps the report between you and the maintainer until there is a fix.

Include what you found, the affected version or commit, steps to reproduce, and the impact you expect. Do not include exploit payloads beyond what is needed to reproduce.

Things we especially want to hear about: any way to make Sentinel accept a target outside its scope limit, skip the authorization attestation, write to or execute anything in a scanned target, or open a network connection to it.

## What to expect

This is a single-maintainer project with no commercial backing, so handling is **best effort and on no fixed timetable**. No acknowledgement, assessment or fix window is promised, because a promise nobody can keep is worse than none. Reports are read and taken seriously; urgent ones are prioritised.

If you want credit in the fix commit or release notes, say so in the report and name how you would like to be credited. Otherwise reports are handled without attribution.

## Supported versions

Only the latest commit on `main`. There are no released or tagged versions yet, and no backports. If you are running an older commit, update before reporting.
