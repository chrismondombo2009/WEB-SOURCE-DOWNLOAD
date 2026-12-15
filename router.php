<?php

declare(strict_types=1);

/**
 * Front controller for PHP built-in server.
 * Apache uses .htaccess instead.
 */

$uri = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH) ?: '/';
$uri = '/' . ltrim($uri, '/');

if ($uri === '/api/process' || $uri === '/api/process.php') {
    require __DIR__ . '/api/process.php';
    return true;
}

$blocked = ['/config.php', '/includes'];
foreach ($blocked as $prefix) {
    if ($uri === $prefix || str_starts_with($uri, $prefix . '/')) {
        http_response_code(403);
        header('Content-Type: text/plain; charset=utf-8');
        echo 'Forbidden';
        return true;
    }
}

$path = __DIR__ . $uri;
if ($uri !== '/' && is_file($path)) {
    return false;
}

if ($uri === '/' || $uri === '/index.html') {
    return false;
}

http_response_code(404);
header('Content-Type: text/plain; charset=utf-8');
echo 'Not found';
return true;
