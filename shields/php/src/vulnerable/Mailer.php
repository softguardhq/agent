<?php
/**
 * Stand-in for a class-scoped vulnerable method — mirrors the shape of
 * the real CVE-2016-10033 (PHPMailer::mailSend()) sink, which is the
 * reason php_function_block gained an optional className field: a
 * flat functionName couldn't target a class method at all.
 */
class Mailer
{
    public function mailSend(string $to): string
    {
        error_log("[Mailer] mailSend() executing for: {$to}");
        return "sent:{$to}";
    }
}
