<?php

declare(strict_types=1);

namespace Modulento\Antispam;

use Modulento\Core\App;
use Modulento\Core\Support\HttpClient;

/**
 * An external CAPTCHA service: hCaptcha, reCAPTCHA v2 or Cloudflare
 * Turnstile. The three are close enough in shape (a sitekey shown to the
 * visitor, a secret key kept server-side, a widget div with a script tag,
 * and a verification POST that answers {"success": bool, ...}) that one
 * class serves all three, switched by $provider.
 *
 * Only ever constructed by ChallengeResolver, and only once it has checked
 * that an operator configured this provider's keys AND the visitor granted
 * consent for this provider's own cookie category - never on its own. That
 * is also the only place anything about an external script is decided: this
 * class itself does not know whether consent was given, it just is this
 * challenge or is not instantiated at all.
 */
final class ExternalChallenge implements Challenge
{
    public const PROVIDERS = ['hcaptcha', 'recaptcha', 'turnstile'];

    /** @var array<string, string> provider => the class its widget div needs; "data-sitekey" is the same attribute name for all three */
    private const WIDGET_CLASS = [
        'hcaptcha' => 'h-captcha',
        'recaptcha' => 'g-recaptcha',
        'turnstile' => 'cf-turnstile',
    ];

    /** @var array<string, string> provider => the script a visitor's browser loads to render the widget */
    private const SCRIPT_URL = [
        'hcaptcha' => 'https://js.hcaptcha.com/1/api.js',
        'recaptcha' => 'https://www.google.com/recaptcha/api.js',
        'turnstile' => 'https://challenges.cloudflare.com/turnstile/v0/api.js',
    ];

    /** @var array<string, string> provider => where verify() posts the secret and the visitor's token */
    private const VERIFY_URL = [
        'hcaptcha' => 'https://hcaptcha.com/siteverify',
        'recaptcha' => 'https://www.google.com/recaptcha/api/siteverify',
        'turnstile' => 'https://challenges.cloudflare.com/turnstile/v0/siteverify',
    ];

    /** @var array<string, string> provider => the form field its widget's script fills in with the visitor's token */
    private const RESPONSE_FIELD = [
        'hcaptcha' => 'h-captcha-response',
        'recaptcha' => 'g-recaptcha-response',
        'turnstile' => 'cf-turnstile-response',
    ];

    public function __construct(
        private string $provider,
        private string $siteKey,
        private string $secretKey,
        private HttpClient $http
    ) {
    }

    public function id(): string
    {
        return $this->provider;
    }

    public function render(App $app): array
    {
        return [
            'challenge_type' => $this->provider,
            'widget_class' => self::WIDGET_CLASS[$this->provider],
            'script_url' => self::SCRIPT_URL[$this->provider],
            'site_key' => $this->siteKey,
        ];
    }

    public function verify(array $input, App $app): bool
    {
        $token = trim((string) ($input[self::RESPONSE_FIELD[$this->provider]] ?? ''));
        if ($token === '') {
            return false;
        }

        $body = http_build_query(['secret' => $this->secretKey, 'response' => $token], '', '&');
        $response = $this->http->request(
            'POST',
            self::VERIFY_URL[$this->provider],
            ['Content-Type' => 'application/x-www-form-urlencoded'],
            $body
        );
        if ($response['status'] !== 200) {
            return false;
        }

        $data = json_decode($response['body'], true);

        return is_array($data) && ($data['success'] ?? false) === true;
    }
}
