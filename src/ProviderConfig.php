<?php

declare(strict_types=1);

namespace Modulento\Antispam;

use Modulento\Core\Support\Secrets;
use Modulento\Core\Support\Settings;

/**
 * An external CAPTCHA provider's sitekey and secret, kept in the core's
 * Settings mechanism - the same place other addons keep small admin-edited
 * configuration (e.g. modulento-ext-abos's bank details and invoice
 * issuer); no table of its own is needed for three pairs of strings. The
 * secret is encrypted with the core's own Secrets service before it is
 * stored, exactly like the core's own Stripe secret key
 * (Modulento\Core\Payment\Payments::saveStripeKeys()) - a leaked database
 * dump alone must not hand out a working secret key. The sitekey is public
 * by design (it is sent to every visitor's browser), so it is kept as
 * plain text.
 */
final class ProviderConfig
{
    public function __construct(private Settings $settings, private Secrets $secrets)
    {
    }

    public function siteKey(string $provider): string
    {
        return $this->settings->get($this->settingName($provider, 'site_key'));
    }

    /** The decrypted secret, or null if none is stored, it cannot be decrypted, or encryption is unavailable. */
    public function secretKey(string $provider): ?string
    {
        $stored = $this->settings->get($this->settingName($provider, 'secret_key'));
        if ($stored === '') {
            return null;
        }
        $plain = $this->secrets->decrypt($stored);

        return $plain !== null && $plain !== '' ? $plain : null;
    }

    /** The secret's last characters only, so an admin form can show "a key is set" without ever echoing it back. */
    public function secretKeyHint(string $provider): ?string
    {
        $secret = $this->secretKey($provider);

        return $secret !== null ? substr($secret, -4) : null;
    }

    public function configured(string $provider): bool
    {
        return $this->siteKey($provider) !== '' && $this->secretKey($provider) !== null;
    }

    /**
     * Saves the sitekey as given (an empty value removes it) and, where a
     * new secret was typed, encrypts and saves that too. A null $secretKey
     * means the admin form's secret field was left blank - "keep the
     * secret that is already stored" - never "remove it"; an explicit
     * empty string does remove it.
     */
    public function save(string $provider, string $siteKey, ?string $secretKey): void
    {
        $this->settings->set($this->settingName($provider, 'site_key'), $siteKey);
        if ($secretKey !== null) {
            $this->settings->set(
                $this->settingName($provider, 'secret_key'),
                $secretKey === '' ? '' : $this->secrets->encrypt($secretKey)
            );
        }
    }

    private function settingName(string $provider, string $part): string
    {
        return "antispam.{$provider}.{$part}";
    }
}
