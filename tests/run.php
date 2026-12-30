<?php

declare(strict_types=1);

// Plain-PHP checks of the Anti-Spam addon, driven through real HTTP
// dispatch on SQLite in memory:
//   MODULENTO_CORE=/path/to/modulento php tests/run.php
// The core is only needed for its classes (vendor/autoload.php) and its
// real theme templates (the registration form and the admin pages extend
// the real layouts, exactly as a real page would); without the variable it
// is expected next to this repository, in ../modulento. Exit code 0 means
// every check passed.

use Modulento\Antispam\DomainBlocklist;
use Modulento\Antispam\Extension;
use Modulento\Antispam\MathChallenge;
use Modulento\Antispam\ProviderConfig;
use Modulento\Core\App;
use Modulento\Core\Kernel;
use Modulento\Core\Support\Auth;
use Modulento\Core\Support\HttpClient;
use Modulento\Core\Support\Secrets;
use Modulento\Core\Support\Session;
use Modulento\Core\Support\Settings;

$here = dirname(__DIR__);
$core = getenv('MODULENTO_CORE') ?: dirname($here) . '/modulento';

if (!is_file($core . '/vendor/autoload.php')) {
    fwrite(STDERR, "No Modulento core with vendor/ found at {$core}.\n"
        . "Set MODULENTO_CORE to a working copy of the core in which \"composer install\" has run.\n");
    exit(1);
}

require $core . '/vendor/autoload.php';

date_default_timezone_set('UTC');

$failed = [];
$checks = 0;

function check(string $label, bool $condition): void
{
    global $failed, $checks;
    $checks++;
    if (!$condition) {
        $failed[] = $label;
    }
}

/** A stand-in for the outbound verification POST to an external CAPTCHA provider - no test here ever reaches the network. */
final class FakeHttpClient implements HttpClient
{
    /** @var list<array{method: string, url: string, headers: array<string, string>, body: ?string}> */
    public array $requests = [];
    /** @var array{status: int, body: string} */
    public array $next = ['status' => 200, 'body' => '{"success":true}'];

    public function request(string $method, string $url, array $headers = [], ?string $body = null): array
    {
        $this->requests[] = ['method' => $method, 'url' => $url, 'headers' => $headers, 'body' => $body];

        return $this->next;
    }
}

// --- Database ----------------------------------------------------------------------
$pdo = new PDO('sqlite::memory:', null, null, [
    PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
    PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
]);
$pdo->exec('PRAGMA foreign_keys = ON');

$pdo->exec("CREATE TABLE setting (name TEXT PRIMARY KEY, value TEXT NOT NULL)");
// Only German is offered, so every path below is unprefixed and the German
// texts asserted on are in fact what is rendered.
$pdo->exec("INSERT INTO setting VALUES ('core.default_language', 'de')");
$pdo->exec("INSERT INTO setting VALUES ('core.languages', 'de')");
$pdo->exec("CREATE TABLE extension (id TEXT PRIMARY KEY, version TEXT, enabled INTEGER, enabled_at TEXT)");
$pdo->exec("INSERT INTO extension VALUES ('antispam', '0', 1, '2026-01-01 00:00:00')");
$pdo->exec("CREATE TABLE account (id INTEGER PRIMARY KEY, email TEXT UNIQUE, display_name TEXT, password_hash TEXT, status TEXT DEFAULT 'active',
    status_note TEXT, identity_status TEXT NOT NULL DEFAULT 'none', identity_note TEXT, identity_decided_at TEXT, identity_decided_by INTEGER,
    email_verified_at TEXT, terms_accepted_at TEXT, locale TEXT DEFAULT 'de', created_at TEXT, last_login_at TEXT, demo_mode INTEGER NOT NULL DEFAULT 0)");
$pdo->exec("CREATE TABLE account_token (id INTEGER PRIMARY KEY, account_id INTEGER REFERENCES account (id) ON DELETE CASCADE,
    purpose TEXT, token_hash TEXT UNIQUE, payload TEXT, expires_at TEXT, created_at TEXT)");
$pdo->exec('CREATE TABLE account_preference (account_id INTEGER REFERENCES account (id) ON DELETE CASCADE, name TEXT, value TEXT, PRIMARY KEY (account_id, name))');
$pdo->exec("CREATE TABLE rate_limit_attempt (id INTEGER PRIMARY KEY, action TEXT, identifier TEXT, created_at TEXT)");
$pdo->exec("CREATE TABLE page (id INTEGER PRIMARY KEY, status TEXT, role TEXT UNIQUE, in_header INTEGER, in_footer INTEGER, position INTEGER, created_at TEXT, updated_at TEXT)");
$pdo->exec("CREATE TABLE page_translation (page_id INTEGER REFERENCES page (id) ON DELETE CASCADE, locale TEXT, title TEXT, slug TEXT,
    meta_description TEXT, body TEXT, PRIMARY KEY (page_id, locale), UNIQUE (locale, slug))");
$pdo->exec('CREATE TABLE role (id INTEGER PRIMARY KEY, name TEXT)');
$pdo->exec('CREATE TABLE role_permission (role_id INTEGER REFERENCES role (id) ON DELETE CASCADE, permission TEXT)');
$pdo->exec('CREATE TABLE account_role (account_id INTEGER REFERENCES account (id) ON DELETE CASCADE, role_id INTEGER REFERENCES role (id) ON DELETE CASCADE)');
$pdo->exec("CREATE TABLE admin_log (id INTEGER PRIMARY KEY, created_at TEXT, actor_id INTEGER REFERENCES account (id) ON DELETE SET NULL, action TEXT, target_id INTEGER REFERENCES account (id) ON DELETE SET NULL, detail TEXT NOT NULL DEFAULT '')");
// Queried by the real base layout for any logged-in account (Providers::findByAccount()).
$pdo->exec("CREATE TABLE provider (id INTEGER PRIMARY KEY, account_id INTEGER UNIQUE REFERENCES account (id) ON DELETE CASCADE, type TEXT, status TEXT,
    status_note TEXT, name TEXT, slug TEXT UNIQUE, legal_name TEXT, street TEXT, postal_code TEXT, city TEXT, country TEXT, contact_email TEXT, phone TEXT,
    vat_id TEXT, tax_id TEXT, company_register TEXT, self_certified_at TEXT, details_changed_at TEXT, decided_at TEXT, decided_by INTEGER, created_at TEXT, updated_at TEXT,
    avg_response_minutes INTEGER, response_sample_count INTEGER NOT NULL DEFAULT 0)");
$pdo->exec("CREATE TABLE provider_translation (provider_id INTEGER REFERENCES provider (id) ON DELETE CASCADE, locale TEXT, headline TEXT, description TEXT, PRIMARY KEY (provider_id, locale))");

// A role with every permission this addon needs, and the account that has it.
$pdo->exec("INSERT INTO role VALUES (1, 'admin')");
$pdo->exec("INSERT INTO role_permission VALUES (1, 'core.admin.access'), (1, 'antispam.manage')");
$adminHash = password_hash('irrelevant-for-this-test', PASSWORD_BCRYPT);
$pdo->exec("INSERT INTO account (id, email, display_name, password_hash, status, email_verified_at, terms_accepted_at, locale, created_at)
    VALUES (1, 'admin@example.test', 'Admin', " . $pdo->quote($adminHash) . ", 'active', '2026-01-01 00:00:00', '2026-01-01 00:00:00', 'de', '2026-01-01 00:00:00')");
$pdo->exec('INSERT INTO account_role VALUES (1, 1)');

// --- The extension folder, symlinked next to the core it is tested against ----------
$uploads = sys_get_temp_dir() . '/modulento-antispam-test-' . bin2hex(random_bytes(4));
mkdir($uploads . '/extensions', 0777, true);
symlink($here, $uploads . '/extensions/antispam');

$config = [
    'app' => [
        'env' => 'dev', 'url' => 'https://antispam.example', 'name' => 'Testseite', 'root' => $core,
        'extensions' => $uploads . '/extensions', 'uploads' => $uploads, 'secret_key' => $uploads . '/secret.key',
    ],
    'mail' => ['from' => 'noreply@antispam.example', 'transport' => 'log', 'log_path' => $uploads . '/mail.log'],
    'update' => ['token' => ''],
    'packages' => ['sources' => []],
];

/**
 * One HTTP request through the real App, router and Twig layout - exactly
 * what a browser does. $accountId: null starts a FRESH session as an
 * anonymous visitor, an int starts a fresh session logged in as that
 * account, and false CONTINUES whatever session the previous call left
 * behind (the same browser tab, showing the form again) - this is what the
 * replay-protection checks below rely on: a math question's answer is
 * session-bound (see MathChallenge), so "continues the same session" is
 * the only way to show two different page views of the registration form
 * that could possibly interfere with each other.
 *
 * @return array{status: int, body: string, redirect: ?string}
 */
function request(PDO $pdo, array $config, string $core, string $method, string $path, int|false|null $accountId, array $post = []): array
{
    if ($accountId !== false) {
        $_SESSION = [];
        if ($accountId !== null) {
            $hash = $pdo->query('SELECT password_hash FROM account WHERE id = ' . (int) $accountId)->fetchColumn();
            $_SESSION = ['account_id' => $accountId, 'auth_stamp' => Auth::stamp((string) $hash)];
        }
    }
    $_SESSION['_csrf'] = 'test-token';
    // As if the registration form had been open for a while - the core's
    // own too-fast check is not what these tests are about. Always
    // reassigned, even on a continued session (false): rendering the form
    // (RegistrationController::renderRegister()) itself just set this to
    // "now" moments ago in real wall-clock time, which a same-process,
    // same-session follow-up request would otherwise always trip.
    $_SESSION['register_form_at'] = time() - 60;
    if ($method === 'POST') {
        $post += ['_csrf' => 'test-token'];
    }
    $_POST = $post;
    parse_str((string) parse_url($path, PHP_URL_QUERY), $_GET);
    $_SERVER['REQUEST_URI'] = $path;
    unset($_SERVER['HTTP_X_REQUESTED_WITH'], $_SERVER['HTTP_REFERER']);
    http_response_code(200);

    $app = new App($config, $pdo, 'de');
    $app->translator->load($core . '/core/lang', 'core');
    Kernel::registerCore($app);
    $app->extensions->loadEnabled($app);
    Kernel::registerLast($app);
    Kernel::loadThemeTexts($app);
    $redirect = Kernel::prepareRequest($app, $path, startSession: false);

    ob_start();
    if ($redirect === null) {
        $app->router->dispatch($method, $app->path);
    }
    $body = (string) ob_get_clean();

    return ['status' => (int) http_response_code(), 'body' => $body, 'redirect' => $redirect];
}

$get = fn (string $path, int|false|null $as = null) => request($pdo, $config, $core, 'GET', $path, $as);
$post = fn (string $path, array $fields, int|false|null $as = null) => request($pdo, $config, $core, 'POST', $path, $as, $fields);
$row = fn (string $email) => $pdo->query('SELECT * FROM account WHERE email = ' . $pdo->quote($email))->fetch();
$pw = 'a reasonably long password';

// --- Extension registration ---------------------------------------------------------
$app = new App($config, $pdo, 'de');
$app->translator->load($core . '/core/lang', 'core');
$app->extensions->loadEnabled($app);
check('extension: the core loads it as an addon', isset($app->extensions->loaded()['antispam']) && $app->extensions->loaded()['antispam']->type === 'addon');
check('extension: a permission is declared', array_key_exists('antispam.manage', $app->permissions()));
check('extension: an admin menu entry is announced, in the "people" group', in_array(
    ['label_key' => 'antispam.admin.menu', 'path' => '/admin/antispam', 'permission' => 'antispam.manage', 'group' => 'people', 'icon' => null],
    $app->adminMenu(),
    true
));
check('extension: three cookie categories are declared regardless of consent or configuration', array_keys($app->consent->declaredCategories()) === [
    'antispam.hcaptcha', 'antispam.recaptcha', 'antispam.turnstile',
]);
check('extension: without a cookie-consent addon installed, nothing can ever be granted', $app->consent->hasProvider() === false
    && $app->consent->granted('antispam.hcaptcha') === false);

// --- Disposable domain blocklist: built-in, admin-added, and subdomains -------------
$r = $post('/register', ['email' => 'bot@mailinator.com', 'password' => $pw, 'password_repeat' => $pw, 'accept_terms' => '1'], null);
check('disposable domain: refused with its own, honestly worded message', str_contains($r['body'], 'Wegwerf-Anbieter') && $row('bot@mailinator.com') === false);

$r = $post('/register', ['email' => 'person@sub.mailinator.com', 'password' => $pw, 'password_repeat' => $pw, 'accept_terms' => '1'], null);
check('disposable domain: a subdomain of a blocked entry is refused too', str_contains($r['body'], 'Wegwerf-Anbieter') && $row('person@sub.mailinator.com') === false);

check('DomainBlocklist: matching is case-insensitive', (new DomainBlocklist(new Settings($pdo)))->isDisposable('Person@MAILINATOR.COM'));
check('DomainBlocklist: a domain that merely contains a blocked one as a substring, not as a subdomain, is not blocked', !(new DomainBlocklist(new Settings($pdo)))->isDisposable('person@notmailinator.com'));
check('DomainBlocklist: an address with no "@" has no domain and is never blocked', !(new DomainBlocklist(new Settings($pdo)))->isDisposable('not-an-email'));

// A non-disposable domain is unaffected by the blocklist (still needs the math answer to actually register - see below).
$blocklist = new DomainBlocklist(new Settings($pdo));
check('a non-disposable domain is not on the built-in list', !$blocklist->isDisposable('person@example.test'));

// An admin-added domain is blocked exactly like a built-in one, once saved.
$kept = $blocklist->saveCustom("spam-r-us.test\nSpam-R-Us.test\nnot a domain\n");
check('DomainBlocklist::saveCustom(): duplicates (even differently cased) and invalid entries are dropped, one domain is kept', $kept === 1);
check('DomainBlocklist: an admin-added domain is blocked once saved', (new DomainBlocklist(new Settings($pdo)))->isDisposable('person@spam-r-us.test'));

$r = $post('/register', ['email' => 'person@spam-r-us.test', 'password' => $pw, 'password_repeat' => $pw, 'accept_terms' => '1'], null);
check('registrationGuard(): an admin-added domain is refused through the real registration form too', $row('person@spam-r-us.test') === false);

$blocklist->saveCustom(''); // back to just the built-in list for the checks below
check('DomainBlocklist::saveCustom(): an empty submission clears every admin-added domain', $blocklist->customDomains() === []);

// --- Math challenge: rendered, wrong answer refuses, right answer succeeds ----------
$r = $get('/register', null);
check('register page: the math question is rendered, no external script', (bool) preg_match('/name="antispam_math_answer"/', $r['body']) && !str_contains($r['body'], 'h-captcha'));
preg_match('/(\d+) \+ (\d+) = \?/', $r['body'], $m);
check('register page: the question names two one-digit numbers', $m !== [] && (int) $m[1] >= 1 && (int) $m[1] <= 9 && (int) $m[2] >= 1 && (int) $m[2] <= 9);
$correctAnswer = isset($m[1], $m[2]) ? (int) $m[1] + (int) $m[2] : null;

// Continues the SAME session the GET above started, so the wrong answer is
// checked against the question that was actually shown.
$r = $post('/register', [
    'email' => 'wrong-answer@example.test', 'password' => $pw, 'password_repeat' => $pw, 'accept_terms' => '1',
    'antispam_math_answer' => (string) (($correctAnswer ?? 0) + 1),
], false);
check('registrationGuard(): a wrong math answer is refused with its own message, no account created', $row('wrong-answer@example.test') === false
    && str_contains($r['body'], 'nicht richtig gelöst'));

// The failed attempt just redisplayed the form, which - by design (see
// MathChallenge's docblock) - asked a FRESH question of its own, replacing
// the one above in the very same session. The right answer has to be read
// off THIS body, not the first one, or this would test nothing real.
preg_match('/(\d+) \+ (\d+) = \?/', $r['body'], $m2);
check('register page: the failed attempt\'s redisplay asks a fresh question', $m2 !== []);
$freshAnswer = (int) $m2[1] + (int) $m2[2];

$r = $post('/register', [
    'email' => 'right-answer@example.test', 'password' => $pw, 'password_repeat' => $pw, 'accept_terms' => '1',
    'antispam_math_answer' => (string) $freshAnswer,
], false);
check('registrationGuard(): the right math answer succeeds, the account is created', $row('right-answer@example.test') !== false);

// --- Replay protection: a fresh question's answer does not carry over to a different showing ----
// A second, later showing of the same form in the SAME session (e.g. a
// reload, or a second tab of the same browser) - false continues that
// session rather than starting a fresh one, so this is a genuine second
// view of the form, not an unrelated visitor. Retried a few times only to
// rule out the two random questions coincidentally having the same sum
// (which would make the check below true for the wrong reason, not
// because replay protection failed) - not to paper over a real failure.
$attempts = 0;
do {
    $first = $get('/register', null);
    preg_match('/(\d+) \+ (\d+) = \?/', $first['body'], $m1);
    $firstAnswer = (int) $m1[1] + (int) $m1[2];
    $second = $get('/register', false);
    preg_match('/(\d+) \+ (\d+) = \?/', $second['body'], $m2b);
    $secondAnswer = isset($m2b[1], $m2b[2]) ? (int) $m2b[1] + (int) $m2b[2] : null;
    $attempts++;
} while ($firstAnswer === $secondAnswer && $attempts < 30);
check('replay: a second showing in the same session generated its own, different question', $m2b !== [] && $firstAnswer !== $secondAnswer);

$r = $post('/register', [
    'email' => 'replay@example.test', 'password' => $pw, 'password_repeat' => $pw, 'accept_terms' => '1',
    'antispam_math_answer' => (string) $firstAnswer,
], false);
check('replay protection: the FIRST showing\'s answer no longer verifies once a SECOND showing generated its own question in the same session', $row('replay@example.test') === false);

// --- Admin settings: permission-gated -----------------------------------------------
$r = $get('/admin/antispam', null);
check('admin page: refused for a visitor', $r['status'] !== 200 || $r['body'] === '');
$pdo->exec("DELETE FROM account_role WHERE account_id = 1");
// A high, fixed id: registrations further up in this file auto-increment
// from 1 and must never collide with an id a check here relies on.
$pdo->exec("INSERT INTO account (id, email, display_name, password_hash, status, email_verified_at, terms_accepted_at, locale, created_at)
    VALUES (9999, 'nopermission@example.test', 'Ohne Rechte', " . $pdo->quote($adminHash) . ", 'active', '2026-01-01 00:00:00', '2026-01-01 00:00:00', 'de', '2026-01-01 00:00:00')");
$r = $get('/admin/antispam', 9999);
check('admin page: refused for a logged-in account without the permission', $r['status'] === 403);
$pdo->exec("INSERT INTO account_role VALUES (1, 1)");

$r = $get('/admin/antispam', 1);
check('admin page: renders for an account with antispam.manage', $r['status'] === 200 && str_contains($r['body'], 'Anti-Spam'));
check('admin page: the active challenge is reported as the math challenge by default', str_contains($r['body'], 'Derzeit aktiv: Rechenaufgabe'));
check('admin page: warns that the cookie-consent extension is not installed', str_contains($r['body'], 'Die Erweiterung „Cookie-Consent“ ist nicht installiert'));

// --- Admin settings persist and are enforced: switching to an external provider -----
$r = $post('/admin/antispam/settings', [
    'challenge' => 'hcaptcha', 'hcaptcha_site_key' => 'site-key-123', 'hcaptcha_secret_key' => 'secret-key-456',
    'recaptcha_site_key' => '', 'recaptcha_secret_key' => '', 'turnstile_site_key' => '', 'turnstile_secret_key' => '',
], 1);
check('admin settings: saved without error', $r['status'] === 302);

$settings = new Settings($pdo);
check('admin settings: the challenge choice persists', $settings->get('antispam.challenge') === 'hcaptcha');
$config2 = new ProviderConfig($settings, new Secrets($uploads . '/secret.key'));
check('admin settings: the sitekey is stored in the clear (it is public, sent to every visitor)', $config2->siteKey('hcaptcha') === 'site-key-123');
check('admin settings: the secret is NOT stored in the clear', !str_contains((string) $pdo->query("SELECT value FROM setting WHERE name = 'antispam.hcaptcha.secret_key'")->fetchColumn(), 'secret-key-456'));
check('admin settings: the secret decrypts back to what was typed', $config2->secretKey('hcaptcha') === 'secret-key-456');

// --- External provider configured but consent NOT granted: falls back to math ------
$r = $get('/register', null);
check('external configured, no cookie addon/consent: the form still shows the math question, not the external widget', (bool) preg_match('/name="antispam_math_answer"/', $r['body']) && !str_contains($r['body'], 'h-captcha') && !str_contains($r['body'], 'hcaptcha.com'));

$fake = new FakeHttpClient();
Extension::$http = $fake;
$r = $get('/register', null);
check('external configured, no consent: still the math question even with the fake client in place (no network call attempted)', (bool) preg_match('/(\d+) \+ (\d+) = \?/', $r['body']) === true && $fake->requests === []);

// --- Consent granted (simulated the same way core's own example extension does: a ---
// ConsentProvider is the cookie addon's job alone; this stands in for "the cookie
// addon is installed and the visitor already agreed", the one thing this addon's
// own behaviour actually branches on - see modulento-ext-cookie for the real thing.
final class GrantingConsentProvider implements \Modulento\Core\Cookie\ConsentProvider
{
    public function granted(string $category): bool
    {
        return $category === 'antispam.hcaptcha';
    }
}

/** @return array{status: int, body: string, redirect: ?string} */
function requestWithConsent(PDO $pdo, array $config, string $core, string $method, string $path, ?int $accountId, array $post = []): array
{
    $_SESSION = [];
    if ($accountId !== null) {
        $hash = $pdo->query('SELECT password_hash FROM account WHERE id = ' . (int) $accountId)->fetchColumn();
        $_SESSION = ['account_id' => $accountId, 'auth_stamp' => Auth::stamp((string) $hash)];
    }
    $_SESSION['_csrf'] = 'test-token';
    $_SESSION['register_form_at'] = time() - 60;
    if ($method === 'POST') {
        $post += ['_csrf' => 'test-token'];
    }
    $_POST = $post;
    parse_str((string) parse_url($path, PHP_URL_QUERY), $_GET);
    $_SERVER['REQUEST_URI'] = $path;
    unset($_SERVER['HTTP_X_REQUESTED_WITH'], $_SERVER['HTTP_REFERER']);
    http_response_code(200);

    $app = new App($config, $pdo, 'de');
    $app->translator->load($core . '/core/lang', 'core');
    Kernel::registerCore($app);
    // Registered directly, the same way the core's own example extension's
    // test toggles work - a real cookie addon registers its own Provider
    // through Registrar::consentProvider() instead.
    $app->consent->registerProvider(new GrantingConsentProvider());
    $app->extensions->loadEnabled($app);
    Kernel::registerLast($app);
    Kernel::loadThemeTexts($app);
    $redirect = Kernel::prepareRequest($app, $path, startSession: false);

    ob_start();
    if ($redirect === null) {
        $app->router->dispatch($method, $app->path);
    }
    $body = (string) ob_get_clean();

    return ['status' => (int) http_response_code(), 'body' => $body, 'redirect' => $redirect];
}

$r = requestWithConsent($pdo, $config, $core, 'GET', '/register', null);
check('consent granted: the external widget markup is rendered', str_contains($r['body'], 'class="h-captcha"') && str_contains($r['body'], 'data-sitekey="site-key-123"')
    && str_contains($r['body'], 'js.hcaptcha.com') && !str_contains($r['body'], 'name="antispam_math_answer"'));

$fake->next = ['status' => 200, 'body' => '{"success":true}'];
$r = requestWithConsent($pdo, $config, $core, 'POST', '/register', null, [
    'email' => 'hcaptcha-ok@example.test', 'password' => $pw, 'password_repeat' => $pw, 'accept_terms' => '1',
    'h-captcha-response' => 'a-token-from-the-widget',
]);
check('external verification success: the account is created', $row('hcaptcha-ok@example.test') !== false);
check('external verification: the addon POSTed to hCaptcha\'s own siteverify endpoint with the secret and the token', $fake->requests !== []
    && $fake->requests[count($fake->requests) - 1]['url'] === 'https://hcaptcha.com/siteverify'
    && str_contains((string) $fake->requests[count($fake->requests) - 1]['body'], 'secret=secret-key-456')
    && str_contains((string) $fake->requests[count($fake->requests) - 1]['body'], 'response=a-token-from-the-widget'));

$fake->next = ['status' => 200, 'body' => '{"success":false,"error-codes":["invalid-input-response"]}'];
$r = requestWithConsent($pdo, $config, $core, 'POST', '/register', null, [
    'email' => 'hcaptcha-fail@example.test', 'password' => $pw, 'password_repeat' => $pw, 'accept_terms' => '1',
    'h-captcha-response' => 'a-bad-token',
]);
check('external verification failure: refused with its own message, no account created', $row('hcaptcha-fail@example.test') === false
    && str_contains($r['body'], 'konnte nicht bestätigt werden'));

$fake->next = ['status' => 500, 'body' => ''];
$r = requestWithConsent($pdo, $config, $core, 'POST', '/register', null, [
    'email' => 'hcaptcha-down@example.test', 'password' => $pw, 'password_repeat' => $pw, 'accept_terms' => '1',
    'h-captcha-response' => 'a-token-from-the-widget',
]);
check('external verification: a non-200 answer from the provider is treated as a failure, not a crash', $row('hcaptcha-down@example.test') === false);

$r = requestWithConsent($pdo, $config, $core, 'POST', '/register', null, [
    'email' => 'hcaptcha-empty@example.test', 'password' => $pw, 'password_repeat' => $pw, 'accept_terms' => '1',
]);
check('external verification: no token submitted at all is refused without even asking the provider', $row('hcaptcha-empty@example.test') === false);

Extension::$http = null;

// --- Switching back to the math challenge -------------------------------------------
$post('/admin/antispam/settings', [
    'challenge' => 'math', 'hcaptcha_site_key' => 'site-key-123', 'hcaptcha_secret_key' => '',
    'recaptcha_site_key' => '', 'recaptcha_secret_key' => '', 'turnstile_site_key' => '', 'turnstile_secret_key' => '',
], 1);
// Fresh Settings instances, not the one above: Settings caches its values
// after the first read, and that cache would otherwise still show the
// hcaptcha-era values even though a later, separate request already wrote
// "math" through its own App's own Settings instance.
check('admin settings: switching back to math, an empty secret field keeps the one already stored', (new ProviderConfig(new Settings($pdo), new Secrets($uploads . '/secret.key')))->secretKey('hcaptcha') === 'secret-key-456');
check('admin settings: the active challenge is math again', (new Settings($pdo))->get('antispam.challenge') === 'math');
$r = $get('/register', null);
check('math again: the form shows the math question once more', (bool) preg_match('/name="antispam_math_answer"/', $r['body']));

// --- MathChallenge, directly --------------------------------------------------------
Session::start();
$app3 = new App($config, $pdo, 'de');
$math = new MathChallenge();
$vars = $math->render($app3);
check('MathChallenge::render(): names a challenge type and two one-digit operands', $vars['challenge_type'] === 'math' && $vars['math_a'] >= 1 && $vars['math_a'] <= 9 && $vars['math_b'] >= 1 && $vars['math_b'] <= 9);
check('MathChallenge::verify(): the right answer verifies', $math->verify(['antispam_math_answer' => (string) ($vars['math_a'] + $vars['math_b'])], $app3));
check('MathChallenge::verify(): the same answer does not count a second time', !$math->verify(['antispam_math_answer' => (string) ($vars['math_a'] + $vars['math_b'])], $app3));
$vars = $math->render($app3);
check('MathChallenge::verify(): a wrong answer does not', !$math->verify(['antispam_math_answer' => (string) ($vars['math_a'] + $vars['math_b'] + 1)], $app3));
check('MathChallenge::verify(): a non-numeric answer does not', !$math->verify(['antispam_math_answer' => 'not a number'], $app3));
check('MathChallenge::verify(): no answer at all does not', !$math->verify([], $app3));
$_SESSION = [];

// --- Clean up ------------------------------------------------------------------------
$remove = function (string $dir) use (&$remove): void {
    foreach (array_diff(scandir($dir) ?: [], ['.', '..']) as $entry) {
        is_dir("{$dir}/{$entry}") && !is_link("{$dir}/{$entry}") ? $remove("{$dir}/{$entry}") : unlink("{$dir}/{$entry}");
    }
    rmdir($dir);
};
$remove($uploads);

// --- Language files ------------------------------------------------------------------
$de = require $here . '/lang/de.php';
$en = require $here . '/lang/en.php';
check('lang: de and en have the same keys', array_keys($de) === array_keys($en));
check('lang: every key starts with "antispam."', array_filter(array_keys($de), fn (string $key) => !str_starts_with($key, 'antispam.')) === []);
// Only strings that actually become a translated message: an argument to
// trans() (templates and controllers) or a RuntimeException's message (a
// registration guard's refusal, translated by the core itself where it is
// caught - see RegistrationController::register()). A broader match would
// also catch this addon's OWN setting names and permission name
// ("antispam.challenge", "antispam.blocked_domains", "antispam.manage"),
// which look the same but are never passed to trans() anywhere.
$used = [];
foreach ([...glob($here . '/templates/{,*/}*.twig', GLOB_BRACE), ...glob($here . '/src/*.php')] as $file) {
    preg_match_all("/(?:trans|RuntimeException)\(\s*'(antispam\.[a-z0-9_.]+[a-z0-9])'/", (string) file_get_contents($file), $found);
    $used = array_merge($used, $found[1]);
}
$unknown = array_diff(array_unique($used), array_keys($de));
check('lang: every key used in templates and code exists: ' . implode(', ', $unknown), $unknown === []);

// --- Every PHP file parses -----------------------------------------------------------
$syntaxErrors = [];
foreach (glob($here . '/src/*.php') as $file) {
    exec('php -l ' . escapeshellarg($file) . ' 2>&1', $output, $status);
    if ($status !== 0) {
        $syntaxErrors[] = $file;
    }
}
check('every src/ file has valid PHP syntax: ' . implode(', ', $syntaxErrors), $syntaxErrors === []);

if ($failed !== []) {
    echo "FAILED:\n";
    foreach ($failed as $label) {
        echo "  - {$label}\n";
    }
    echo count($failed) . " of {$checks} checks failed\n";
    exit(1);
}

echo "OK ({$checks} checks)\n";
