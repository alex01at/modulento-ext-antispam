<?php

declare(strict_types=1);

namespace Modulento\Antispam;

use Modulento\Core\App;
use Modulento\Core\Support\HttpClient;

/**
 * Decides which Challenge is active right now, for this one visitor. It is
 * the ONLY place that decision is made - Extension.php calls it both from
 * the registrationSection() closure (what gets rendered) and from the
 * registrationGuard() closure (what gets verified), so the two can never
 * drift apart: whatever resolve() returns is both shown and checked.
 *
 * An external provider is only ever returned when an operator has typed a
 * sitekey and secret for it under Administration -> Anti-Spam AND the
 * visitor has granted cookie consent for that provider's own declared
 * category (Modulento\Core\Cookie\Consent::granted(), false whenever the
 * cookie-consent addon is not installed at all, or installed but not yet
 * agreed to). Either missing - not configured, or configured but no
 * consent - falls back to MathChallenge, which needs neither an external
 * script nor any consent. The registration form's own external
 * script/widget markup is only ever reached through ExternalChallenge's
 * render(), which only this resolve() ever constructs: no consent, no
 * ExternalChallenge instance, no markup, no script, in either the form or
 * the guard.
 */
final class ChallengeResolver
{
    public function __construct(private HttpClient $http)
    {
    }

    public function resolve(App $app): Challenge
    {
        $type = $app->settings->get('antispam.challenge', 'math');
        if (!in_array($type, ExternalChallenge::PROVIDERS, true)) {
            return new MathChallenge();
        }

        $config = new ProviderConfig($app->settings, $app->secrets);
        $siteKey = $config->siteKey($type);
        $secretKey = $config->secretKey($type);
        if ($siteKey === '' || $secretKey === null || !$app->consent->granted("antispam.{$type}")) {
            return new MathChallenge();
        }

        return new ExternalChallenge($type, $siteKey, $secretKey, $this->http);
    }
}
