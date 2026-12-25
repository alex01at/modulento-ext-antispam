<?php

declare(strict_types=1);

namespace Modulento\Antispam;

use Modulento\Core\App;
use Modulento\Core\Support\Session;

/**
 * The built-in challenge, always available, no external service and no
 * cookie consent needed: a small addition, "a + b = ?". Accessible on
 * purpose - plain numbers, a plain text field, read fine by a screen reader
 * and solvable without seeing a distorted image.
 *
 * The correct answer never goes to the browser: render() stores it in the
 * session (the same place the core itself keeps "register_form_at" for its
 * own timing check - see RegistrationController), and verify() reads it
 * back from there. Since Registrar::registrationSection()'s $data closure
 * runs again every time the form is shown (including a redisplay after a
 * failed attempt), every showing gets its own question and its own answer
 * in the session, overwriting whatever answer an earlier showing left
 * there - a stale answer from a different page view never verifies.
 */
final class MathChallenge implements Challenge
{
    private const SESSION_KEY = 'antispam_math_answer';

    public function id(): string
    {
        return 'math';
    }

    public function render(App $app): array
    {
        $a = random_int(1, 9);
        $b = random_int(1, 9);
        // Addition only: the answer is never negative, so there is nothing
        // to explain about reading "the difference" as a sign.
        Session::set(self::SESSION_KEY, $a + $b);

        return ['challenge_type' => $this->id(), 'math_a' => $a, 'math_b' => $b];
    }

    public function verify(array $input, App $app): bool
    {
        $expected = Session::get(self::SESSION_KEY);
        // Good for one attempt: the same sum must not open the door twice.
        Session::remove(self::SESSION_KEY);
        $given = trim((string) ($input['antispam_math_answer'] ?? ''));

        return $expected !== null && $given !== '' && is_numeric($given) && (int) $given === (int) $expected;
    }
}
