<?php

declare(strict_types=1);

namespace Modulento\Antispam;

use Modulento\Core\Support\Settings;

/**
 * Disposable/throwaway e-mail domains a registration is refused for: the
 * list shipped with this addon (data/disposable-domains.txt, one domain
 * per line) plus whatever an administrator added under Administration ->
 * Anti-Spam. Modelled directly on the core's own BadWords
 * (Modulento\Core\Support\BadWords): a shipped list on disk, an
 * admin-edited addition kept in the core's Settings mechanism as one
 * newline-separated value - no table of its own is needed for a list of
 * strings. Unlike BadWords, the admin's list only ever ADDS to the shipped
 * one (the brief: "let the admin add domains of their own"); it never
 * replaces it, so there is no "reset to defaults" here - removing an
 * admin-added domain is just editing it out of the saved text.
 */
final class DomainBlocklist
{
    public const SETTING = 'antispam.blocked_domains';
    public const DEFAULT_SEED_FILE = __DIR__ . '/../data/disposable-domains.txt';
    private const MAX_DOMAINS = 500;
    private const MAX_DOMAIN_LENGTH = 255;

    /** @var list<string>|null */
    private static ?array $seedCache = null;

    public function __construct(private Settings $settings, private string $seedFile = self::DEFAULT_SEED_FILE)
    {
    }

    /** Whether the e-mail's domain (case-insensitive, and any subdomain of a blocked entry) is on the list. */
    public function isDisposable(string $email): bool
    {
        $domain = self::domainOf($email);
        if ($domain === '') {
            return false;
        }

        foreach ($this->allDomains() as $blocked) {
            if ($domain === $blocked || str_ends_with($domain, '.' . $blocked)) {
                return true;
            }
        }

        return false;
    }

    /** The part after the last "@", lowercased and trimmed; "" for an address with none. */
    public static function domainOf(string $email): string
    {
        $at = strrpos($email, '@');

        return $at === false ? '' : strtolower(trim(substr($email, $at + 1)));
    }

    /** @return list<string> admin-added domains, beyond the built-in seed list, exactly as currently saved */
    public function customDomains(): array
    {
        $saved = $this->settings->get(self::SETTING);

        return $saved === '' ? [] : array_values(array_filter(array_map('trim', explode("\n", $saved)), fn (string $d) => $d !== ''));
    }

    /**
     * Saves a list typed by an administrator - domains separated by line
     * breaks, commas or spaces, same as BadWords::save(). Duplicates,
     * empty entries and anything that is not a plausible domain are
     * dropped silently (an admin re-pasting the same list back sees no
     * error for that). @return int how many domains were kept
     */
    public function saveCustom(string $typed): int
    {
        $domains = [];
        foreach (preg_split('/[\s,;]+/', mb_strtolower($typed, 'UTF-8')) ?: [] as $candidate) {
            $domain = self::normalize($candidate);
            if ($domain !== '') {
                $domains[$domain] = true;
            }
        }
        $domains = array_slice(array_keys($domains), 0, self::MAX_DOMAINS);
        $this->settings->set(self::SETTING, implode("\n", $domains));

        return count($domains);
    }

    /** How many domains ship built in, for the admin page's "...plus these N built-in ones" note. */
    public function seedCount(): int
    {
        return count($this->seedDomains());
    }

    private static function normalize(string $domain): string
    {
        $domain = trim($domain);

        return strlen($domain) <= self::MAX_DOMAIN_LENGTH
            && preg_match('/^(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}$/', $domain) === 1
            ? $domain
            : '';
    }

    /** @return list<string> seed domains, lowercased, plus whatever the admin added */
    private function allDomains(): array
    {
        return [...$this->seedDomains(), ...$this->customDomains()];
    }

    /** @return list<string> */
    private function seedDomains(): array
    {
        if ($this->seedFile === self::DEFAULT_SEED_FILE && self::$seedCache !== null) {
            return self::$seedCache;
        }

        $domains = [];
        foreach (file($this->seedFile, FILE_IGNORE_NEW_LINES) ?: [] as $line) {
            $line = strtolower(trim($line));
            if ($line !== '' && !str_starts_with($line, '#')) {
                $domains[] = $line;
            }
        }

        if ($this->seedFile === self::DEFAULT_SEED_FILE) {
            self::$seedCache = $domains;
        }

        return $domains;
    }
}
