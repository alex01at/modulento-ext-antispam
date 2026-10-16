<?php

declare(strict_types=1);

namespace Modulento\Antispam;

use Modulento\Core\App;

/**
 * One kind of anti-bot check offered on the registration form. There is
 * exactly one active challenge at a time (ChallengeResolver::resolve()
 * decides which), but any number of implementations can exist - the built-in
 * MathChallenge, and ExternalChallenge for hCaptcha/reCAPTCHA/Turnstile.
 * Adding a further kind later (an image challenge, a proof-of-work puzzle...)
 * needs nothing beyond a new class implementing this interface and a branch
 * in ChallengeResolver.
 */
interface Challenge
{
    /** A short, stable id ("math", "hcaptcha", "recaptcha", "turnstile", ...), used only in error-message selection. */
    public function id(): string;

    /**
     * The variables templates/register.twig needs to show this challenge -
     * a question and nothing else for the math challenge, a sitekey and a
     * script URL for an external one. Runs every time the registration form
     * is shown, so a fresh question (or widget) is possible on every attempt.
     *
     * @return array<string, mixed>
     */
    public function render(App $app): array;

    /**
     * Whether the submitted registration attempt answers this challenge
     * correctly. $input is the raw $_POST of that attempt.
     *
     * @param array<string, mixed> $input
     */
    public function verify(array $input, App $app): bool;
}
