<?php

declare(strict_types=1);

namespace Modulento\Antispam;

use Modulento\Core\Controller\Controller;
use Modulento\Core\Support\Secrets;
use Modulento\Core\Support\Session;

/**
 * Administration -> Anti-Spam: which challenge is active (math or one of
 * the external providers), each provider's sitekey/secret, and the
 * admin-added additions to the disposable-domain blocklist.
 */
final class AdminController extends Controller
{
    public function index(array $params): void
    {
        $app = $this->app;
        $config = new ProviderConfig($app->settings, $app->secrets);
        $blocklist = new DomainBlocklist($app->settings);
        $resolver = new ChallengeResolver(Extension::http($app));

        $providers = array_map(fn (string $id) => [
            'id' => $id,
            'site_key' => $config->siteKey($id),
            'secret_hint' => $config->secretKeyHint($id),
            'configured' => $config->configured($id),
            'consent_granted' => $app->consent->granted("antispam.{$id}"),
        ], ExternalChallenge::PROVIDERS);

        $this->render('@antispam/admin/settings.twig', [
            'challenge' => $app->settings->get('antispam.challenge', 'math'),
            'active_challenge' => $resolver->resolve($app)->id(),
            'encryption_available' => Secrets::available(),
            'cookie_addon_installed' => $app->consent->hasProvider(),
            'providers' => $providers,
            'seed_count' => $blocklist->seedCount(),
            'custom_domains' => implode("\n", $blocklist->customDomains()),
        ]);
    }

    public function saveSettings(array $params): void
    {
        $app = $this->app;
        $challenge = (string) ($_POST['challenge'] ?? 'math');
        if ($challenge !== 'math' && !in_array($challenge, ExternalChallenge::PROVIDERS, true)) {
            $challenge = 'math';
        }
        $app->settings->set('antispam.challenge', $challenge);

        $config = new ProviderConfig($app->settings, $app->secrets);
        foreach (ExternalChallenge::PROVIDERS as $provider) {
            $siteKey = trim((string) ($_POST["{$provider}_site_key"] ?? ''));
            // A blank secret field means "keep the one already stored", exactly
            // like the core's own Stripe secret-key form (AdminPaymentController).
            $secretKeyField = (string) ($_POST["{$provider}_secret_key"] ?? '');
            $config->save($provider, $siteKey, $secretKeyField !== '' ? trim($secretKeyField) : null);
        }

        $app->adminLog->record($app->auth->account()['id'], 'antispam_settings', null, $challenge);
        Session::flash('success', $this->trans('antispam.admin.flash.saved'));
        $this->redirect('/admin/antispam');
    }

    public function saveDomains(array $params): void
    {
        $app = $this->app;
        $blocklist = new DomainBlocklist($app->settings);
        $count = $blocklist->saveCustom((string) ($_POST['domains'] ?? ''));

        $app->adminLog->record($app->auth->account()['id'], 'antispam_domains', null, (string) $count);
        Session::flash('success', $this->trans('antispam.admin.flash.domains_saved', ['count' => $count]));
        $this->redirect('/admin/antispam');
    }
}
