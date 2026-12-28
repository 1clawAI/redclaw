# Security Policy

RedClaw is an offensive-security tool. Two things belong under "security" here:
how to report a vulnerability **in RedClaw itself**, and the rules for using it
safely and lawfully. Both matter — a red-team engine with a hole in it, or
pointed at a system nobody authorized, is the problem it exists to prevent.

## Reporting a vulnerability in RedClaw

Email **ops@1claw.co** with `SECURITY` in the subject line, including:

- The component affected (`redclaw-core`, `-sast`, `-dast`, `-net`, `-scope`,
  `-evidence`, `-store`, `-cli`, or the hosted beta).
- Reproduction steps or a proof of concept.
- The impact you believe it has.

Please do **not** open a public GitHub issue or disclose it publicly before we
have responded. We aim to acknowledge within 2 business days and to provide an
initial assessment within 5.

A finding that lets an engagement escape its declared scope, rules of
engagement, or safety spine — the controls that let you point RedClaw at a live
target — is treated as **critical**, not as an abuse report.

## Supported versions

RedClaw is pre-1.0 (beta). Security fixes land on `main` and in the latest
release; there is no back-porting to older tags yet. Run a recent `main` or the
newest release.

## Authorized use only

RedClaw attacks the target you point it at. **Only run it against systems you
own or are explicitly authorized in writing to test.** Unauthorized use may be a
crime (e.g. the U.S. Computer Fraud and Abuse Act and equivalents elsewhere) and
is never endorsed by this project or by 1Claw Enterprises, Inc.

- Declare scope, rules of engagement, and target ownership for every engagement.
  RedClaw's safety spine refuses live-target work that isn't attested — do not
  patch it out.
- Network and credential modules can touch infrastructure you did not intend.
  Keep CIDRs and targets inside your authorization.
- The default build ships without an HTTP/network client on purpose. Building
  with the network features is you taking responsibility for where it points.

If you find RedClaw being used against a target without authorization, that is an
abuse report, not a vulnerability — email the same address.

## Safe harbour (for research against RedClaw and the hosted beta)

We will not pursue legal action for good-faith research that follows this
policy: testing only against your own accounts and systems, avoiding privacy
violations and service degradation, and giving us reasonable time to remediate
before disclosure. This safe harbour covers RedClaw and the 1Claw hosted
surfaces listed at [1claw.co/security](https://1claw.co/security); it does **not**
authorize you to attack anyone else with RedClaw.
