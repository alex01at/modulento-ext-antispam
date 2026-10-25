# Anti-Spam

An addon for [Modulento](https://github.com/alex01at/modulento) that
protects registration against fake accounts: a disposable-email blocklist
and a pluggable CAPTCHA ("challenge"). As an addon, it can be active
together with any other addon and with the installation's one app.

## What it does

- **Disposable e-mail domains are refused.** A built-in list of ~55
  well-known throwaway domains (`data/disposable-domains.txt`) ships with
  the addon; an administrator can add their own under Administration ->
  Anti-Spam, one per line - any subdomain of a blocked entry is refused
  too. Matching is case-insensitive.
- **A CAPTCHA on the registration form**, behind a small `Challenge`
  interface (`src/Challenge.php`) so that more kinds can be added later
  without touching the registration flow itself:
  - `MathChallenge` - a small addition ("3 + 5 = ?"), generated fresh every
    time the form is shown and checked server-side against the session,
    never against anything the browser sent back. No external service, no
    cookie, always available.
  - `ExternalChallenge` - hCaptcha, reCAPTCHA v2 or Cloudflare Turnstile.
    Verified server-side with a POST to that provider's own
    `siteverify` endpoint, through the core's injectable `HttpClient`
    (`Modulento\Core\Support\HttpClient`) - exactly the pattern the core
    itself uses for Stripe, so this addon's own tests never reach the
    network either.
- **An external provider only ever loads with consent.** `ChallengeResolver`
  (`src/ChallengeResolver.php`) is the single place that decides which
  challenge is active; it only ever returns an `ExternalChallenge` when an
  administrator configured that provider's sitekey and secret AND the
  visitor granted cookie consent for that provider's own declared category
  (`Modulento\Core\Cookie\Consent::granted()`, which is false whenever the
  cookie-consent addon (`modulento-ext-cookie`) is not installed at all, or
  installed but not yet agreed to for that category). Either missing falls
  back to the math challenge. Both the registration form's own section and
  the registration guard that verifies the answer call this same resolver,
  so what is rendered and what is checked can never drift apart - without
  consent, the external provider's script and widget markup are never
  emitted in the first place, not merely hidden.
- **Three distinct, honestly worded refusal messages**: a disposable
  domain, a wrong math answer, and a failed external verification are
  three different problems, not one generic "spam detected".
- **Administration -> Anti-Spam** (permission `antispam.manage`): choose
  the active challenge, enter each external provider's sitekey/secret (the
  secret is encrypted with the core's own `Secrets` service, the same way
  the core keeps its own Stripe secret key - never stored in the clear and
  never echoed back, only its last four characters as a hint), and manage
  the admin-added part of the domain blocklist.

## Installing

Clone or symlink this repository into `extensions/antispam` of a Modulento
installation, then enable it under Administration -> Extensions. No
database migration is needed - every setting this addon keeps is a handful
of scalar values in the core's own Settings mechanism
(`Modulento\Core\Support\Settings`), the same way `modulento-ext-abos`
keeps its bank and invoice-issuer details; there is no table of its own.

For an external CAPTCHA provider to ever be offered, `modulento-ext-cookie`
must also be installed and enabled, and a visitor must have agreed to the
matching cookie category - otherwise this addon transparently falls back
to its own math challenge.

## Running its tests

```
MODULENTO_CORE=/path/to/modulento php tests/run.php
```

## Licence

Dies ist ein kommerzielles Produkt, lizenziert je Installation unter dem Endnutzer-Lizenzvertrag in `LICENSE` - nicht GPL (der Modulento-Kern selbst bleibt GPL-3.0-or-later; diese Erweiterung ist ein eigenständiges, proprietäres Werk).
