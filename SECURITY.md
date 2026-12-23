Security policy
===============

Reporting a problem
-------------------

If you find a bug in `emberpow-py` that could let a wrong header or proof of
work pass as valid, or crash a program that uses it, please report it
**privately**, not in a public issue:

- on GitHub, open this repository's **Security** tab and choose
  **Report a vulnerability** (private vulnerability reporting);
- without a GitHub account, write to `contact@nember.org`. Please say only
  what the problem is about and leave the details for the reply.

`emberpow-py` is the Python version of the EmberPow light hash. The reference
code is in the node repository; problems in the node, wallet or network
belong there: https://github.com/nember-coin/nember/security

Please include what you found, how to reproduce it, and which version or
commit you used. A maintainer will answer as soon as they can. Once a fix is
released, the problem and the fix are described in public, and the reporter
is credited if they wish.

Severity and disclosure
-----------------------

Each problem gets one of these classes (adapted from Bitcoin Core):

- **Critical:** inflation, theft, a consensus split, or remote code execution.
- **High:** a remote crash or denial of service with default settings.
- **Medium:** needs non-default settings, or only degrades service.
- **Low:** hard to exploit, or minor impact.

Details of a problem stay private until a fixed release is out and the
project's own servers run it. They are then published:

- **Low and Medium:** 14 days after the fixed release.
- **High and Critical:** at least 14 days after the fixed release, and only
  once most users have updated.

Nember is a small volunteer project. There is no paid bug bounty at the
moment; if that changes, it will be announced here.
