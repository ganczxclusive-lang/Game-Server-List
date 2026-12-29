<?php

namespace App\Core\Security;

use Exception;

/**
 * Request rate limiting.
 *
 * Native leaky-bucket implementation (replaces the Stiphle package).
 * Uses APCu for shared counters when available; without APCu it falls back
 * to the file-based storage and intentionally fails open (allows requests).
 */
class RateLimit
{
    private static ?RateLimit $instance = null;
    private mixed $config;
    private string $storageDir;

    private function __construct()
    {
        $this->config = require __DIR__ . '/../../../config/ratelimit.php';
        $this->storageDir = dirname(__DIR__, 3) . '/storage/framework/rate_limits';

        if (!extension_loaded('apcu') || !apcu_enabled()) {
            if (!is_dir($this->storageDir)) {
                @mkdir($this->storageDir, 0755, true);
            }
        }
    }

    public static function getInstance(): RateLimit
    {
        if (self::$instance === null) {
            self::$instance = new self();
        }
        return self::$instance;
    }

    /**
     * Leaky bucket: compute how many requests may still pass within the window.
     * Returns the number of allowed hits (0 when the bucket is full).
     */
    private function bucketAllow(string $key, int $limit, int $windowSeconds): bool
    {
        $now = microtime(true);
        $windowMs = $windowSeconds * 1000;

        if (extension_loaded('apcu') && apcu_enabled()) {
            $success = false;
            $raw = apcu_fetch($key, $success);
            $data = $success && is_array($raw) ? $raw : ['count' => 0, 'start' => $now];

            if (($now - $data['start']) * 1000 >= $windowMs) {
                $data = ['count' => 0, 'start' => $now];
            }

            if ($data['count'] >= $limit) {
                apcu_store($key, $data, $windowSeconds + 60);
                return false;
            }

            $data['count']++;
            apcu_store($key, $data, $windowSeconds + 60);
            return true;
        }

        $file = $this->storageDir . '/' . sha1($key) . '.data';
        $handle = fopen($file, 'c+');
        if (!$handle) {
            throw new Exception("Unable to open rate limit file: {$file}");
        }

        try {
            if (!flock($handle, LOCK_EX)) {
                throw new Exception("Unable to lock rate limit file: {$file}");
            }

            $contents = stream_get_contents($handle);
            $data = is_string($contents) && $contents !== ''
                ? json_decode($contents, true)
                : null;

            if (!is_array($data) || !isset($data['count'], $data['start']) || ($now - $data['start']) * 1000 >= $windowMs) {
                $data = ['count' => 0, 'start' => $now];
            }

            if ($data['count'] >= $limit) {
                fseek($handle, 0);
                ftruncate($handle, 0);
                fwrite($handle, json_encode($data));
                fflush($handle);
                flock($handle, LOCK_UN);
                fclose($handle);
                return false;
            }

            $data['count']++;
            fseek($handle, 0);
            ftruncate($handle, 0);
            fwrite($handle, json_encode($data));
            fflush($handle);
            flock($handle, LOCK_UN);
            fclose($handle);
            return true;
        } finally {
            if (isset($handle) && is_resource($handle)) {
                @fclose($handle);
            }
        }
    }

    public function checkRequest($route, $method = 'GET'): bool
    {
        // Global enable/disable switch
        $enabled = $this->config['enabled'] ?? true;
        if (!$enabled) {
            return true; // Fail open / bypass rate limiter completely
        }

        // Bypass checks must run first so trusted callers aren't throttled.
        if ($this->shouldBypass()) {
            $this->logDebug("Request bypassed", ['route' => $route, 'reason' => 'user_in_bypass_list']);
            return true;
        }

        $rule = $this->findMatchingRule($route);

        if (!$rule) {
            $this->logDebug("No matching rule found", ['route' => $route]);
            return true;
        }

        $key = $this->generateKey($rule, $route);

        try {
            $waitTime = 0;
            $allowed = $this->bucketAllow($key, (int)$rule['limit'], (int)$rule['window']);

            if (!$allowed) {
                $elapsedMs = 0;
                $data = $this->bucketPeek($key, (int)$rule['window']);
                if ($data !== null) {
                    $elapsedMs = (int) round((microtime(true) - $data['start']) * 1000);
                }
                $waitTime = max(0, (int)$rule['window'] * 1000 - $elapsedMs);
            }

            $this->logDebug("Rate limit check", [
                'route' => $route,
                'key' => $key,
                'limit' => $rule['limit'],
                'window' => $rule['window'],
                'wait_time_ms' => $waitTime,
                'allowed' => $allowed
            ]);

            if (!$allowed && $this->config['logging']['log_violations']) {
                $this->logViolation($route, $rule, $key, $waitTime);
            }

            return $allowed;

        } catch (Exception $e) {
            $this->logError("Rate limiting error: " . $e->getMessage(), [
                'route' => $route,
                'key' => $key,
                'exception' => get_class($e)
            ]);
            // Fail open: rate limiting should not take the site down if storage breaks.
            return true;
        }
    }

    /**
     * Read the current bucket state without consuming a hit.
     */
    private function bucketPeek(string $key, int $windowSeconds): ?array
    {
        if (extension_loaded('apcu') && apcu_enabled()) {
            $success = false;
            $raw = apcu_fetch($key, $success);
            return $success && is_array($raw) ? $raw : null;
        }

        $file = $this->storageDir . '/' . sha1($key) . '.data';
        if (!is_file($file)) {
            return null;
        }

        $contents = file_get_contents($file);
        $data = is_string($contents) && $contents !== '' ? json_decode($contents, true) : null;

        return is_array($data) && isset($data['start']) ? $data : null;
    }

    private function shouldBypass(): bool
    {
        $bypass = $this->config['bypass'];

        // Check IP bypass
        $clientIp = $this->getClientIp();
        if (in_array($clientIp, $bypass['ips'])) {
            return true;
        }

        // Check user role bypass
        if (function_exists('isLoggedIn') && isLoggedIn()) {
            $user = function_exists('auth') ? auth() : null;
            if ($user && isset($user->type) && in_array($user->type, $bypass['roles'])) {
                return true;
            }
        }

        return false;
    }

    private function findMatchingRule($route)
    {
        $rules = $this->config['rules'];

        // Check specific rules first (excluding 'general')
        foreach ($rules as $ruleName => $rule) {
            if ($ruleName === 'general') continue;

            foreach ($rule['routes'] as $pattern) {
                if ($this->routeMatches($route, $pattern)) {
                    $this->logDebug("Rule matched", [
                        'rule' => $ruleName,
                        'pattern' => $pattern,
                        'route' => $route
                    ]);
                    return $rule;
                }
            }
        }

        // Fall back to general rule
        $this->logDebug("Using general rule", ['route' => $route]);
        return $rules['general'] ?? null;
    }

    private function routeMatches($route, $pattern): bool|int
    {
        // Simple wildcard support ("*") for route patterns.
        if ($pattern === '*') {
            return true;
        }

        if (strpos($pattern, '*') !== false) {
            $pattern = str_replace('*', '.*', $pattern);
            return preg_match('#^' . $pattern . '$#', $route);
        }

        return $route === $pattern;
    }

    private function generateKey($rule, $route): string
    {
        $keyType = $rule['key_type'];
        $parts = [];

        switch ($keyType) {
            case 'ip':
                $parts[] = 'ip:' . $this->getClientIp();
                break;

            case 'user':
                if (function_exists('isLoggedIn') && isLoggedIn()) {
                    $user = function_exists('auth') ? auth() : null;
                    $parts[] = 'user:' . ($user->id ?? 'unknown');
                } else {
                    $parts[] = 'ip:' . $this->getClientIp();
                }
                break;

            case 'combined':
                $parts[] = 'ip:' . $this->getClientIp();
                if (function_exists('isLoggedIn') && isLoggedIn()) {
                    $user = function_exists('auth') ? auth() : null;
                    $parts[] = 'user:' . ($user->id ?? 'unknown');
                }
                break;
        }

        $parts[] = 'route:' . $route;

        return implode('|', $parts);
    }

    public function getClientIp()
    {
        $headers = [
            'HTTP_X_FORWARDED_FOR',
            'HTTP_X_REAL_IP',
            'HTTP_CLIENT_IP',
            'REMOTE_ADDR'
        ];

        foreach ($headers as $header) {
            if (!empty($_SERVER[$header])) {
                $ip = $_SERVER[$header];
                if (strpos($ip, ',') !== false) {
                    $ip = trim(explode(',', $ip)[0]);
                }
                if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) {
                    return $ip;
                }
            }
        }

        return $_SERVER['REMOTE_ADDR'] ?? '0.0.0.0';
    }

    public function getClientIpAddress(): string
    {
        return $this->getClientIp();
    }

    private function logViolation($route, $rule, $key, $waitTime): void
    {
        if (!$this->config['logging']['enabled']) {
            return;
        }

        $logFile = $this->config['logging']['log_file'];
        $logDir = dirname($logFile);

        if (function_exists('ensureDirectoryExists')) {
            ensureDirectoryExists($logDir);
        }

        $logEntry = [
            'timestamp' => date('Y-m-d H:i:s'),
            'type' => 'VIOLATION',
            'ip' => $this->getClientIp(),
            'user_id' => (function_exists('isLoggedIn') && isLoggedIn()) ?
                        (function_exists('auth') ? auth()->id ?? null : null) : null,
            'route' => $route,
            'key' => $key,
            'limit' => $rule['limit'],
            'window' => $rule['window'],
            'wait_time_ms' => $waitTime,
            'user_agent' => $_SERVER['HTTP_USER_AGENT'] ?? 'Unknown'
        ];

        $logLine = json_encode($logEntry) . "\n";
        file_put_contents($logFile, $logLine, FILE_APPEND | LOCK_EX);
    }

    private function logDebug($message, $context = []): void
    {
        if (!$this->config['logging']['enabled']) {
            return;
        }

        $logFile = $this->config['logging']['log_file'];
        $logDir = dirname($logFile);

        if (function_exists('ensureDirectoryExists')) {
            ensureDirectoryExists($logDir);
        }

        $logEntry = [
            'timestamp' => time(),
            'type' => 'DEBUG',
            'message' => $message,
            'context' => $context,
            'ip' => $this->getClientIp()
        ];

        $logLine = json_encode($logEntry) . "\n";
        file_put_contents($logFile, $logLine, FILE_APPEND | LOCK_EX);
    }

    private function logError($message, $context = []): void
    {
        $logFile = $this->config['logging']['log_file'];
        $logDir = dirname($logFile);

        if (function_exists('ensureDirectoryExists')) {
            ensureDirectoryExists($logDir);
        }

        $logEntry = [
            'timestamp' => date('Y-m-d H:i:s'),
            'type' => 'ERROR',
            'message' => $message,
            'context' => $context,
            'ip' => $this->getClientIp()
        ];

        $logLine = json_encode($logEntry) . "\n";
        file_put_contents($logFile, $logLine, FILE_APPEND | LOCK_EX);
    }

    public function getRetryAfter($route, $method = 'GET')
    {
        $rule = $this->findMatchingRule($route);
        return $rule ? $rule['window'] : 3600;
    }

    public function handleRateLimitExceeded($route): void
    {
        $config = $this->config['responses']['too_many_requests'];
        $retryAfter = $this->getRetryAfter($route);
        $minutes = ceil($retryAfter / 60);

        // For regular web requests, use flash message and redirect
        flash('error', $config['message'] . ' Please wait approximately ' . $minutes . ' minute(s) before trying again.');

        // Get referer or fallback to home
        $redirectUrl = $_SERVER['HTTP_REFERER'] ?? '/';

        // Don't redirect back to the same rate-limited route
        if (strpos($redirectUrl, $route) !== false) {
            $redirectUrl = '/';
        }

        redirect($redirectUrl);
    }
}
