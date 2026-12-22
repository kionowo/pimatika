# Reporting a vulnerability

Email **security@kionowo.com**. Please do not open a public issue for a
vulnerability: the first people to read it would be the ones best placed to use
it.

Tell us what you did, what happened, and what you expected. A permit, the
request you judged and the decision you got are worth more than a description.
Reproduce it with `pimatika-cli` or the Python binding on your own machine —
`docs/GETTING-STARTED.md` signs a permit and judges two requests in a few
minutes. **Do not test against `api.pimatika.dev`**: it serves other people's
organisations, and we cannot tell your probe from an attack.

We will acknowledge your report, tell you whether we can reproduce it, and say
what we intend to do. If we disagree that it is a vulnerability we will say why
rather than go quiet. We have no bounty programme and will not pretend
otherwise; we will credit you in the release notes if you want to be named.

## What this covers

`pimatika-cli`, the `pimatika` Python binding and `pimatika-nazelo` in this
repository. The latest release is the only version that gets fixes — there is
no maintained older branch, and a fix lands in a new release rather than a
patch to an old one.

## What is in scope, and what is already known

In scope: a request allowed that the signed permit does not allow; a permit or
a bundle accepted with a bad signature, or after it was changed; a decision
recorded differently from the one that was enforced; a projection to naZelo
rules that opens more than the permit granted.

Not a vulnerability, because it is how the enforcer is built and documented:

- **The enforcer runs on the host it protects.** Whoever controls that host —
  root, or the operator who starts the process — can stop it or run without
  it. It decides and records; it cannot defend itself against its own machine.
- **Limitations stated in `docs/SECURITY-MODEL.md`**, such as the DNS drift
  limitation, are not new findings.
- **The engine is source-available, not open source.** Reading it is allowed.
  The licence (`LICENSE`, BUSL-1.1) governs what you may do with it, and a
  licence question is not a security report — use the same address and say so.

## Keys and secrets

If you believe one of our keys or secrets has leaked — a signing key, a token
in a log — say so in the first line of the email. That is the one case where we
would rather be woken up.
