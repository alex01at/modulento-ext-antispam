<?php

declare(strict_types=1);

return [
    'antispam.permission.manage' => 'Manage Anti-Spam',
    'antispam.admin.menu' => 'Anti-Spam',
    'antispam.admin.card' => 'Protection against fake sign-ups',

    'antispam.admin.title' => 'Anti-Spam',
    'antispam.admin.intro' => 'Protection against fake registrations: a blocklist for disposable e-mail addresses and a security challenge on the registration form.',
    'antispam.admin.active' => 'Currently active: {challenge}.',
    'antispam.admin.no_cookie_addon' => 'The cookie consent extension is not installed. An external provider cannot be loaded because of this - the built-in math challenge always applies.',
    'antispam.admin.no_encryption' => 'Encryption is not available on this server (the sodium PHP extension is missing). An external provider\'s secret key cannot be stored - the built-in math challenge applies.',
    'antispam.admin.save' => 'Save',

    'antispam.admin.challenge.title' => 'Security challenge',
    'antispam.admin.challenge.math' => 'Math challenge (built in)',
    'antispam.admin.challenge.hcaptcha' => 'hCaptcha',
    'antispam.admin.challenge.recaptcha' => 'reCAPTCHA',
    'antispam.admin.challenge.turnstile' => 'Cloudflare Turnstile',

    'antispam.admin.provider.site_key' => 'Site key',
    'antispam.admin.provider.secret_key' => 'Secret key',
    'antispam.admin.provider.secret_hint' => 'stored, ends in …{hint}',
    'antispam.admin.provider.configured' => 'Configured',
    'antispam.admin.provider.not_configured' => 'Not configured',
    'antispam.admin.provider.consent_granted' => 'Consent for this category is (currently) granted',
    'antispam.admin.provider.consent_missing' => 'Consent for this category is (currently) not granted - the built-in math challenge applies',

    'antispam.admin.domains.title' => 'Blocked e-mail domains',
    'antispam.admin.domains.intro' => 'Beyond {count} built-in disposable domains, you can add your own here - one domain per line. Removing a domain just means deleting its line here.',
    'antispam.admin.domains.field' => 'Additional domains',
    'antispam.admin.flash.saved' => 'The anti-spam settings have been saved.',
    'antispam.admin.flash.domains_saved' => 'Saved: {count} additional domain(s).',

    'antispam.cookie.hcaptcha.label' => 'hCaptcha (anti-spam)',
    'antispam.cookie.hcaptcha.description' => 'Loads the script of hCaptcha (Intuition Machines, Inc.) to detect automated requests during registration. This may set cookies set by hCaptcha.',
    'antispam.cookie.recaptcha.label' => 'reCAPTCHA (anti-spam)',
    'antispam.cookie.recaptcha.description' => 'Loads the script of Google reCAPTCHA to detect automated requests during registration. This may set cookies set by Google.',
    'antispam.cookie.turnstile.label' => 'Cloudflare Turnstile (anti-spam)',
    'antispam.cookie.turnstile.description' => 'Loads the script of Cloudflare Turnstile to detect automated requests during registration. This may set cookies set by Cloudflare.',

    'antispam.register.math.label' => 'To confirm you are not a robot: {a} + {b} = ?',
    'antispam.register.error.disposable_domain' => 'This e-mail address is from a disposable-address provider and cannot be used to register.',
    'antispam.register.error.math' => 'The math question was not answered correctly. Please try again.',
    'antispam.register.error.external' => 'The security challenge could not be confirmed. Please try again.',
];
