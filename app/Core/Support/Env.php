<?php

namespace App\Core\Support;

class Env
{
    private static bool $loaded = false;

    /**
     * Native .env parser (replaces the phpdotenv package).
     * Only sets variables that are not already defined (immutable behavior).
     */
    public static function load(string $path): void
    {
        if (self::$loaded || !is_file($path) || !is_readable($path)) {
            self::$loaded = true;
            return;
        }

        self::$loaded = true;

        $lines = file($path, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
        if ($lines === false) {
            return;
        }

        foreach ($lines as $line) {
            $line = trim($line);

            if ($line === '' || str_starts_with($line, '#')) {
                continue;
            }

            $line = ltrim($line, 'export ');

            $separatorPos = strpos($line, '=');
            if ($separatorPos === false) {
                continue;
            }

            $key = trim(substr($line, 0, $separatorPos));
            $value = trim(substr($line, $separatorPos + 1));

            if ($key === '' || !preg_match('/^[A-Za-z_][A-Za-z0-9_.]*$/', $key)) {
                continue;
            }

            $value = self::stripInlineComment($value);

            if (isset($_ENV[$key]) || isset($_SERVER[$key]) || getenv($key) !== false) {
                continue;
            }

            $normalized = self::normalizeValue($value);
            $_ENV[$key] = $normalized;
            $_SERVER[$key] = $normalized;

            if (is_string($normalized)) {
                putenv("{$key}={$normalized}");
            }
        }
    }

    private static function stripInlineComment(string $value): string
    {
        if ($value !== '' && ($value[0] === '"' || $value[0] === "'")) {
            $quote = $value[0];
            $closing = strrpos($value, $quote);
            if ($closing !== false && $closing > 0) {
                return substr($value, 0, $closing + 1);
            }
            return $value;
        }

        $hashPos = strpos($value, ' #');
        if ($hashPos !== false) {
            $value = trim(substr($value, 0, $hashPos));
        }

        return $value;
    }

    public static function get(string $key, mixed $default = null): mixed
    {
        $value = null;
        if (isset($_ENV[$key])) {
            $value = $_ENV[$key];
        } elseif (isset($_SERVER[$key])) {
            $value = $_SERVER[$key];
        } else {
            $value = getenv($key);
        }

        if ($value === false || $value === null) {
            return $default;
        }

        return self::normalizeValue($value);
    }

    public static function writeValues(string $path, array $values): void
    {
        $content = file_exists($path) ? file_get_contents($path) : '';

        foreach ($values as $key => $value) {
            $linePattern = '/^' . preg_quote((string) $key, '/') . '=.*$/m';
            $newLine = $key . '=' . self::formatValue($value);

            if (preg_match($linePattern, $content)) {
                $content = preg_replace($linePattern, $newLine, $content);
            } elseif (trim($content) === '') {
                $content = $newLine . "\n";
            } else {
                $content = rtrim($content) . "\n" . $newLine . "\n";
            }
        }

        file_put_contents($path, rtrim($content) . "\n");
    }

    private static function normalizeValue(mixed $value): mixed
    {
        if (!is_string($value)) {
            return $value;
        }

        switch (strtolower($value)) {
            case 'true':
            case '(true)':
                return true;
            case 'false':
            case '(false)':
                return false;
            case 'empty':
            case '(empty)':
                return '';
            case 'null':
            case '(null)':
                return null;
        }

        if (preg_match('/\A"(.*)"\z/', $value, $matches)) {
            return stripcslashes($matches[1]);
        }

        return $value;
    }

    private static function formatValue(mixed $value): string
    {
        if (is_bool($value)) {
            return $value ? 'true' : 'false';
        }

        if ($value === null) {
            return 'null';
        }

        $value = str_replace(
            ["\\", '"', "\n", "\r"],
            ["\\\\", '\"', '\n', '\r'],
            (string) $value
        );

        return '"' . $value . '"';
    }
}
