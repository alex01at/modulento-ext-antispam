<?php

declare(strict_types=1);

return [
    'antispam.permission.manage' => 'Anti-Spam verwalten',
    'antispam.admin.menu' => 'Anti-Spam',
    'antispam.admin.card' => 'Schutz vor falschen Registrierungen',

    'antispam.admin.title' => 'Anti-Spam',
    'antispam.admin.intro' => 'Schutz gegen gefälschte Registrierungen: eine Sperrliste für Wegwerf-E-Mail-Adressen und eine Sicherheitsabfrage auf dem Registrierungsformular.',
    'antispam.admin.active' => 'Derzeit aktiv: {challenge}.',
    'antispam.admin.no_cookie_addon' => 'Die Erweiterung „Cookie-Consent“ ist nicht installiert. Ein externer Anbieter kann deshalb nicht geladen werden - es gilt immer die eingebaute Rechenaufgabe.',
    'antispam.admin.no_encryption' => 'Verschlüsselung ist auf diesem Server nicht verfügbar (PHP-Erweiterung sodium fehlt). Secret Keys externer Anbieter können nicht gespeichert werden - es gilt die eingebaute Rechenaufgabe.',
    'antispam.admin.save' => 'Speichern',

    'antispam.admin.challenge.title' => 'Sicherheitsabfrage',
    'antispam.admin.challenge.math' => 'Rechenaufgabe (eingebaut)',
    'antispam.admin.challenge.hcaptcha' => 'hCaptcha',
    'antispam.admin.challenge.recaptcha' => 'reCAPTCHA',
    'antispam.admin.challenge.turnstile' => 'Cloudflare Turnstile',

    'antispam.admin.provider.site_key' => 'Site Key',
    'antispam.admin.provider.secret_key' => 'Secret Key',
    'antispam.admin.provider.secret_hint' => 'gespeichert, endet auf …{hint}',
    'antispam.admin.provider.configured' => 'Konfiguriert',
    'antispam.admin.provider.not_configured' => 'Nicht konfiguriert',
    'antispam.admin.provider.consent_granted' => 'Einwilligung für diese Kategorie liegt (derzeit) vor',
    'antispam.admin.provider.consent_missing' => 'Einwilligung für diese Kategorie liegt (derzeit) nicht vor - es gilt die eingebaute Rechenaufgabe',

    'antispam.admin.domains.title' => 'Gesperrte E-Mail-Domains',
    'antispam.admin.domains.intro' => 'Zusätzlich zu {count} fest eingebauten Wegwerf-Domains kannst du hier eigene ergänzen - eine Domain pro Zeile. Eine Domain zu entfernen heißt, die Zeile hier zu löschen.',
    'antispam.admin.domains.field' => 'Zusätzliche Domains',
    'antispam.admin.flash.saved' => 'Die Anti-Spam-Einstellungen wurden gespeichert.',
    'antispam.admin.flash.domains_saved' => 'Gespeichert: {count} zusätzliche Domain(s).',

    'antispam.cookie.hcaptcha.label' => 'hCaptcha (Anti-Spam)',
    'antispam.cookie.hcaptcha.description' => 'Lädt das Skript von hCaptcha (Intuition Machines, Inc.), um bei der Registrierung automatisierte Anfragen zu erkennen. Dabei können Cookies von hCaptcha gesetzt werden.',
    'antispam.cookie.recaptcha.label' => 'reCAPTCHA (Anti-Spam)',
    'antispam.cookie.recaptcha.description' => 'Lädt das Skript von Google reCAPTCHA, um bei der Registrierung automatisierte Anfragen zu erkennen. Dabei können Cookies von Google gesetzt werden.',
    'antispam.cookie.turnstile.label' => 'Cloudflare Turnstile (Anti-Spam)',
    'antispam.cookie.turnstile.description' => 'Lädt das Skript von Cloudflare Turnstile, um bei der Registrierung automatisierte Anfragen zu erkennen. Dabei können Cookies von Cloudflare gesetzt werden.',

    'antispam.register.math.label' => 'Zur Bestätigung, dass du kein Roboter bist: {a} + {b} = ?',
    'antispam.register.error.disposable_domain' => 'Diese E-Mail-Adresse stammt von einem Wegwerf-Anbieter und kann für die Registrierung nicht verwendet werden.',
    'antispam.register.error.math' => 'Die Rechenaufgabe wurde nicht richtig gelöst. Bitte versuche es erneut.',
    'antispam.register.error.external' => 'Die Sicherheitsabfrage konnte nicht bestätigt werden. Bitte versuche es erneut.',
];
