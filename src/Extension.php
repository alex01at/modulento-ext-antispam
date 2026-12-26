<?php

declare(strict_types=1);

namespace Modulento\Antispam;

use Modulento\Core\App;
use Modulento\Core\Extension\Extension as ExtensionContract;
use Modulento\Core\Extension\Registrar;
use Modulento\Core\Support\CurlHttpClient;
use Modulento\Core\Support\HttpClient;
use Modulento\Core\Support\Router;
use RuntimeException;

/**
 * Protection against fake registrations: a disposable-email blocklist and a
 * pluggable CAPTCHA ("challenge") shown on the registration form - see
 * Challenge, MathChallenge, ExternalChallenge and ChallengeResolver.
 */
final class Extension implements ExtensionContract
{
    public const PERMISSION = 'antispam.manage';

    /**
     * Overridable by this addon's own tests with a stand-in that records
     * the outbound verification request and answers from a script, the
     * same injectable-HttpClient pattern the core itself uses for Stripe
     * (Modulento\Core\Payment\Payments) - no test here ever reaches
     * hCaptcha/reCAPTCHA/Turnstile over the network.
     */
    public static ?HttpClient $http = null;

    public static function http(App $app): HttpClient
    {
        return self::$http ?? new CurlHttpClient();
    }

    public function register(Registrar $registrar): void
    {
        $app = $registrar->app;
        $resolver = new ChallengeResolver(self::http($app));
        $blocklist = new DomainBlocklist($app->settings);

        $registrar->permission(self::PERMISSION, 'antispam.permission.manage');

        $registrar->routes(function (Router $router): void {
            $router->get('/admin/antispam', [AdminController::class, 'index'], self::PERMISSION);
            $router->post('/admin/antispam/settings', [AdminController::class, 'saveSettings'], self::PERMISSION);
            $router->post('/admin/antispam/domains', [AdminController::class, 'saveDomains'], self::PERMISSION);
        });

        $registrar->adminMenu('antispam.admin.menu', '/admin/antispam', self::PERMISSION, 'people');
        // The line on the admin dashboard's card; a core before 1.2.0 has no cards.
        if (method_exists($registrar, 'adminDashboardCard')) {
            $registrar->adminDashboardCard('/admin/antispam', 'antispam.admin.card');
        }

        // Declared whether or not an operator ever turns the matching
        // provider on, and whether or not the cookie-consent addon is even
        // installed - that is what lets that addon's own settings page
        // list and ask about these categories the moment it is installed,
        // with no further wiring from here (see Registrar::cookieCategory()).
        foreach (ExternalChallenge::PROVIDERS as $provider) {
            $registrar->cookieCategory(
                "antispam.{$provider}",
                "antispam.cookie.{$provider}.label",
                "antispam.cookie.{$provider}.description"
            );
        }

        $registrar->registrationSection('@antispam/register.twig', fn (App $app): array => $resolver->resolve($app)->render($app));

        // Two guards, two honestly worded reasons - never one generic
        // "spam detected": a disposable domain and a failed challenge are
        // different problems with different fixes for whoever hit them.
        $registrar->registrationGuard(function (array $input, App $app) use ($blocklist): void {
            if ($blocklist->isDisposable((string) ($input['email'] ?? ''))) {
                throw new RuntimeException('antispam.register.error.disposable_domain');
            }
        });

        $registrar->registrationGuard(function (array $input, App $app) use ($resolver): void {
            $challenge = $resolver->resolve($app);
            if (!$challenge->verify($input, $app)) {
                throw new RuntimeException(
                    $challenge->id() === 'math' ? 'antispam.register.error.math' : 'antispam.register.error.external'
                );
            }
        });
    }
}
