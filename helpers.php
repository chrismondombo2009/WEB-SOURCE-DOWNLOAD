<?php

declare(strict_types=1);

/**
 * XALIF Web2Zip - Core helpers.
 * Downloader, sanitizer, zipper, rate limiter, SSRF protection.
 */

final class Web2ZipException extends RuntimeException
{
    public function __construct(
        string $message,
        private readonly string $codeKey = 'error',
        int $httpStatus = 400
    ) {
        parent::__construct($message, $httpStatus);
    }

    public function getCodeKey(): string
    {
        return $this->codeKey;
    }

    public function getHttpStatus(): int
    {
        return $this->getCode();
    }
}

function w2z_config(): array
{
    static $config;
    if ($config === null) {
        $config = require dirname(__DIR__) . '/config.php';
    }
    return $config;
}

function w2z_json_response(array $payload, int $status = 200): never
{
    http_response_code($status);
    header('Content-Type: application/json; charset=utf-8');
    header('X-Content-Type-Options: nosniff');
    header('Cache-Control: no-store');
    echo json_encode($payload, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    exit;
}

function w2z_csrf_token(): string
{
    $existing = $_COOKIE['XALIF_csrf'] ?? '';
    if (is_string($existing) && preg_match('/^[a-f0-9]{64}$/', $existing)) {
        return $existing;
    }
    $token = bin2hex(random_bytes(32));
    $secure = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off');
    setcookie('XALIF_csrf', $token, [
        'expires' => 0,
        'path' => '/',
        'secure' => $secure,
        'httponly' => true,
        'samesite' => 'Lax',
    ]);
    $_COOKIE['XALIF_csrf'] = $token;
    return $token;
}

function w2z_csrf_verify(?string $token): void
{
    $expected = $_COOKIE['XALIF_csrf'] ?? '';
    if (is_string($token) && preg_match('/^[a-f0-9]{64}$/', $token)) {
        if ($expected === '') {
            $secure = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off');
            setcookie('XALIF_csrf', $token, [
                'expires' => 0,
                'path' => '/',
                'secure' => $secure,
                'httponly' => true,
                'samesite' => 'Lax',
            ]);
            $_COOKIE['XALIF_csrf'] = $token;
            return;
        }
        if (hash_equals($expected, $token)) {
            return;
        }
    }
    throw new Web2ZipException('Invalid security token. Please refresh the page.', 'csrf', 403);
}

function w2z_is_private_ip(string $ip): bool
{
    if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
        $long = ip2long($ip);
        if ($long === false) {
            return true;
        }
        $ranges = [
            ['0.0.0.0', '0.255.255.255'],
            ['10.0.0.0', '10.255.255.255'],
            ['100.64.0.0', '100.127.255.255'],
            ['127.0.0.0', '127.255.255.255'],
            ['169.254.0.0', '169.254.255.255'],
            ['172.16.0.0', '172.31.255.255'],
            ['192.0.0.0', '192.0.0.255'],
            ['192.0.2.0', '192.0.2.255'],
            ['192.168.0.0', '192.168.255.255'],
            ['198.18.0.0', '198.19.255.255'],
            ['198.51.100.0', '198.51.100.255'],
            ['203.0.113.0', '203.0.113.255'],
            ['224.0.0.0', '255.255.255.255'],
        ];
        foreach ($ranges as [$start, $end]) {
            $s = ip2long($start);
            $e = ip2long($end);
            if ($s !== false && $e !== false && $long >= $s && $long <= $e) {
                return true;
            }
        }
        return false;
    }

    if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
        $packed = @inet_pton($ip);
        if ($packed === false) {
            return true;
        }
        $normalized = strtolower($ip);
        if ($normalized === '::1' || str_starts_with($normalized, 'fe80:') || str_starts_with($normalized, 'fc') || str_starts_with($normalized, 'fd')) {
            return true;
        }
        if (str_starts_with($normalized, '::ffff:')) {
            $v4 = substr($ip, strrpos($ip, ':') + 1);
            return w2z_is_private_ip($v4);
        }
        return !filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6 | FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE);
    }

    return true;
}

function w2z_host_is_blocked(string $host): bool
{
    $host = strtolower(rtrim($host, '.'));
    if ($host === '' || $host === 'localhost' || str_ends_with($host, '.localhost') || str_ends_with($host, '.local')) {
        return true;
    }
    if (filter_var($host, FILTER_VALIDATE_IP) && w2z_is_private_ip($host)) {
        return true;
    }
    return false;
}

function w2z_resolve_and_check_host(string $host): void
{
    static $ok = [];
    static $bad = [];
    $host = strtolower(rtrim($host, '.'));
    if (isset($ok[$host])) {
        return;
    }
    if (isset($bad[$host])) {
        throw $bad[$host];
    }

    try {
        w2z_resolve_and_check_host_uncached($host);
        $ok[$host] = true;
    } catch (Web2ZipException $e) {
        $bad[$host] = $e;
        throw $e;
    }
}

function w2z_resolve_and_check_host_uncached(string $host): void
{
    if (w2z_host_is_blocked($host)) {
        throw new Web2ZipException('This host is not allowed. Only public websites can be processed.', 'ssrf', 400);
    }

    if (filter_var($host, FILTER_VALIDATE_IP)) {
        if (w2z_is_private_ip($host)) {
            throw new Web2ZipException('Private or local IP addresses are blocked.', 'ssrf', 400);
        }
        return;
    }

    $records = @dns_get_record($host, DNS_A + DNS_AAAA);
    $ips = [];
    if (is_array($records)) {
        foreach ($records as $row) {
            if (!empty($row['ip'])) {
                $ips[] = $row['ip'];
            }
            if (!empty($row['ipv6'])) {
                $ips[] = $row['ipv6'];
            }
        }
    }

    if ($ips === []) {
        $resolved = @gethostbynamel($host);
        if (is_array($resolved)) {
            $ips = $resolved;
        }
    }

    if ($ips === []) {
        throw new Web2ZipException('Could not resolve the hostname.', 'dns', 400);
    }

    foreach (array_unique($ips) as $ip) {
        if (w2z_is_private_ip($ip)) {
            throw new Web2ZipException('This host resolves to a private or blocked address.', 'ssrf', 400);
        }
    }
}

function w2z_normalize_url(string $url, string $base = ''): ?string
{
    $url = trim($url);
    if ($url === '' || str_starts_with($url, 'data:') || str_starts_with($url, 'javascript:') || str_starts_with($url, 'blob:') || str_starts_with($url, '#')) {
        return null;
    }
    if (str_starts_with($url, '//')) {
        $scheme = parse_url($base, PHP_URL_SCHEME) ?: 'https';
        $url = $scheme . ':' . $url;
    } elseif (!preg_match('#^https?://#i', $url)) {
        if ($base === '') {
            return null;
        }
        $url = w2z_join_url($base, $url);
    }

    $parts = parse_url($url);
    if (!is_array($parts) || empty($parts['scheme']) || empty($parts['host'])) {
        return null;
    }

    $scheme = strtolower((string) $parts['scheme']);
    if (!in_array($scheme, w2z_config()['allowed_schemes'], true)) {
        return null;
    }

    $host = strtolower((string) $parts['host']);
    $port = isset($parts['port']) ? ':' . (int) $parts['port'] : '';
    $path = $parts['path'] ?? '/';
    $query = isset($parts['query']) ? '?' . $parts['query'] : '';

    $path = preg_replace('#/\./#', '/', $path) ?? $path;
    $segments = [];
    foreach (explode('/', $path) as $seg) {
        if ($seg === '' || $seg === '.') {
            if ($seg === '' && $segments === []) {
                $segments[] = '';
            }
            continue;
        }
        if ($seg === '..') {
            if (count($segments) > 1) {
                array_pop($segments);
            }
            continue;
        }
        $segments[] = $seg;
    }
    $cleanPath = implode('/', $segments);
    if ($cleanPath === '' || $cleanPath[0] !== '/') {
        $cleanPath = '/' . ltrim($cleanPath, '/');
    }

    return $scheme . '://' . $host . $port . $cleanPath . $query;
}

function w2z_join_url(string $base, string $rel): string
{
    $baseParts = parse_url($base);
    if (!is_array($baseParts) || empty($baseParts['scheme']) || empty($baseParts['host'])) {
        return $rel;
    }
    $scheme = $baseParts['scheme'];
    $host = $baseParts['host'];
    $port = isset($baseParts['port']) ? ':' . $baseParts['port'] : '';
    $origin = $scheme . '://' . $host . $port;

    if (str_starts_with($rel, '/')) {
        return $origin . $rel;
    }

    $basePath = $baseParts['path'] ?? '/';
    if (!str_ends_with($basePath, '/')) {
        $basePath = preg_replace('#/[^/]*$#', '/', $basePath) ?? '/';
    }
    return $origin . $basePath . $rel;
}

function w2z_same_origin(string $a, string $b): bool
{
    $pa = parse_url($a);
    $pb = parse_url($b);
    if (!is_array($pa) || !is_array($pb)) {
        return false;
    }
    return strtolower((string) ($pa['scheme'] ?? '')) === strtolower((string) ($pb['scheme'] ?? ''))
        && strtolower((string) ($pa['host'] ?? '')) === strtolower((string) ($pb['host'] ?? ''))
        && (int) ($pa['port'] ?? 0) === (int) ($pb['port'] ?? 0);
}

function w2z_extension_from_url(string $url, string $mime = '', string $fallback = 'bin'): string
{
    $path = parse_url($url, PHP_URL_PATH) ?: '';
    $ext = strtolower(pathinfo($path, PATHINFO_EXTENSION));
    $ext = preg_replace('/[^a-z0-9]/', '', $ext) ?? '';

    $blocked = w2z_config()['blocked_extensions'];
    if ($ext !== '' && in_array($ext, $blocked, true)) {
        return $fallback;
    }

    if ($ext !== '') {
        return $ext;
    }

    $map = [
        'text/css' => 'css',
        'text/javascript' => 'js',
        'application/javascript' => 'js',
        'application/x-javascript' => 'js',
        'image/jpeg' => 'jpg',
        'image/png' => 'png',
        'image/gif' => 'gif',
        'image/webp' => 'webp',
        'image/svg+xml' => 'svg',
        'image/x-icon' => 'ico',
        'image/vnd.microsoft.icon' => 'ico',
        'font/woff' => 'woff',
        'font/woff2' => 'woff2',
        'font/ttf' => 'ttf',
        'font/otf' => 'otf',
        'application/font-woff' => 'woff',
        'application/font-woff2' => 'woff2',
        'application/vnd.ms-fontobject' => 'eot',
        'video/mp4' => 'mp4',
        'video/webm' => 'webm',
        'audio/mpeg' => 'mp3',
        'text/html' => 'html',
        'application/json' => 'json',
    ];
    $mime = strtolower(trim(explode(';', $mime)[0]));
    return $map[$mime] ?? $fallback;
}

function w2z_folder_for_ext(string $ext): string
{
    $css = ['css'];
    $js = ['js', 'mjs', 'map'];
    $img = ['png', 'jpg', 'jpeg', 'gif', 'webp', 'svg', 'ico', 'bmp', 'avif', 'tif', 'tiff'];
    $fonts = ['woff', 'woff2', 'ttf', 'otf', 'eot'];
    $media = ['mp4', 'webm', 'ogg', 'mp3', 'wav', 'm4a'];

    if (in_array($ext, $css, true)) {
        return 'assets/css';
    }
    if (in_array($ext, $js, true)) {
        return 'assets/js';
    }
    if (in_array($ext, $img, true)) {
        return 'assets/img';
    }
    if (in_array($ext, $fonts, true)) {
        return 'assets/fonts';
    }
    if (in_array($ext, $media, true)) {
        return 'assets/media';
    }
    return 'assets/other';
}

function w2z_safe_filename(string $url, string $ext): string
{
    $path = parse_url($url, PHP_URL_PATH) ?: 'file';
    $base = pathinfo($path, PATHINFO_FILENAME);
    $base = preg_replace('/[^a-zA-Z0-9._-]+/', '-', $base) ?? 'file';
    $base = trim($base, '.-_');
    if ($base === '') {
        $base = 'file';
    }
    if (strlen($base) > 40) {
        $base = substr($base, 0, 40);
    }
    $hash = substr(hash('sha256', $url), 0, 8);
    return $base . '-' . $hash . '.' . $ext;
}

/**
 * Fetch a remote resource with SSRF checks, size limits and redirects.
 *
 * @return array{body:string,content_type:string,final_url:string,status:int}
 */
function &w2z_fetch_bag(): array
{
    static $bag = [];
    return $bag;
}

function w2z_prefetch(array $urls, int $maxBytes): void
{
    $bag = &w2z_fetch_bag();
    $cfg = w2z_config();
    $pending = [];
    foreach ($urls as $url) {
        $n = w2z_normalize_url((string) $url);
        if ($n === null || isset($bag[$n])) {
            continue;
        }
        $pending[$n] = true;
    }
    $list = array_keys($pending);
    $chunkSize = 8;
    $http2 = defined('CURL_HTTP_VERSION_2TLS') ? CURL_HTTP_VERSION_2TLS : CURL_HTTP_VERSION_1_1;
    for ($i = 0, $n = count($list); $i < $n; $i += $chunkSize) {
        $mh = curl_multi_init();
        if ($mh === false) {
            return;
        }
        $map = [];
        foreach (array_slice($list, $i, $chunkSize) as $url) {
            $parts = parse_url($url);
            if (!is_array($parts) || empty($parts['host'])) {
                continue;
            }
            try {
                w2z_resolve_and_check_host((string) $parts['host']);
            } catch (Throwable $e) {
                continue;
            }
            $ch = curl_init($url);
            if ($ch === false) {
                continue;
            }
            curl_setopt_array($ch, [
                CURLOPT_RETURNTRANSFER => true,
                CURLOPT_FOLLOWLOCATION => false,
                CURLOPT_HEADER => false,
                CURLOPT_CONNECTTIMEOUT => (int) $cfg['connect_timeout'],
                CURLOPT_TIMEOUT => (int) $cfg['timeout'],
                CURLOPT_USERAGENT => $cfg['user_agent'],
                CURLOPT_ENCODING => '',
                CURLOPT_SSL_VERIFYPEER => true,
                CURLOPT_SSL_VERIFYHOST => 2,
                CURLOPT_NOSIGNAL => true,
                CURLOPT_DNS_CACHE_TIMEOUT => 120,
                CURLOPT_TCP_NODELAY => true,
                CURLOPT_HTTP_VERSION => $http2,
                CURLOPT_PROTOCOLS => CURLPROTO_HTTP | CURLPROTO_HTTPS,
                CURLOPT_HTTPHEADER => [
                    'Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
                    'Accept-Language: en-US,en;q=0.8,bn;q=0.6',
                ],
            ]);
            curl_multi_add_handle($mh, $ch);
            $map[] = ['ch' => $ch, 'url' => $url];
        }
        if ($map === []) {
            curl_multi_close($mh);
            continue;
        }
        do {
            $status = curl_multi_exec($mh, $running);
            if ($running) {
                curl_multi_select($mh, 0.2);
            }
        } while ($running && $status === CURLM_OK);
        foreach ($map as $item) {
            $ch = $item['ch'];
            $url = $item['url'];
            $body = curl_multi_getcontent($ch);
            $statusCode = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
            $contentType = (string) curl_getinfo($ch, CURLINFO_CONTENT_TYPE);
            $err = curl_errno($ch);
            curl_multi_remove_handle($mh, $ch);
            curl_close($ch);
            if ($err !== 0 || !is_string($body) || $statusCode < 200 || $statusCode >= 300) {
                continue;
            }
            if (strlen($body) > $maxBytes) {
                continue;
            }
            $bag[$url] = [
                'body' => $body,
                'content_type' => $contentType,
                'final_url' => $url,
                'status' => $statusCode,
            ];
        }
        curl_multi_close($mh);
    }
}

function w2z_fetch(string $url, int $maxBytes, bool $isHtml = false): array
{
    $cfg = w2z_config();
    $current = w2z_normalize_url($url);
    if ($current === null) {
        throw new Web2ZipException('Invalid URL.', 'url', 400);
    }
    $bag = &w2z_fetch_bag();
    if (isset($bag[$current])) {
        $hit = $bag[$current];
        unset($bag[$current]);
        return $hit;
    }

    $redirects = 0;
    $maxRedirects = (int) $cfg['max_redirects'];

    while (true) {
        $parts = parse_url($current);
        if (!is_array($parts) || empty($parts['host'])) {
            throw new Web2ZipException('Invalid URL after redirect.', 'url', 400);
        }
        w2z_resolve_and_check_host((string) $parts['host']);

        $ch = curl_init($current);
        if ($ch === false) {
            throw new Web2ZipException('Failed to start the download.', 'curl', 500);
        }

        $body = '';
        $tooLarge = false;
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => false,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_HEADER => false,
            CURLOPT_CONNECTTIMEOUT => (int) $cfg['connect_timeout'],
            CURLOPT_TIMEOUT => (int) $cfg['timeout'],
            CURLOPT_USERAGENT => $cfg['user_agent'],
            CURLOPT_ENCODING => '',
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_NOSIGNAL => true,
            CURLOPT_DNS_CACHE_TIMEOUT => 120,
            CURLOPT_TCP_NODELAY => true,
            CURLOPT_HTTP_VERSION => defined('CURL_HTTP_VERSION_2TLS') ? CURL_HTTP_VERSION_2TLS : CURL_HTTP_VERSION_1_1,
            CURLOPT_PROTOCOLS => CURLPROTO_HTTP | CURLPROTO_HTTPS,
            CURLOPT_REDIR_PROTOCOLS => CURLPROTO_HTTP | CURLPROTO_HTTPS,
            CURLOPT_HTTPHEADER => [
                'Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
                'Accept-Language: en-US,en;q=0.8,bn;q=0.6',
            ],
            CURLOPT_WRITEFUNCTION => static function ($ch, $data) use (&$body, &$tooLarge, $maxBytes) {
                $body .= $data;
                if (strlen($body) > $maxBytes) {
                    $tooLarge = true;
                    return 0;
                }
                return strlen($data);
            },
        ]);

        $ok = curl_exec($ch);
        $status = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
        $contentType = (string) curl_getinfo($ch, CURLINFO_CONTENT_TYPE);
        $err = curl_error($ch);
        $errno = curl_errno($ch);
        $redirectUrl = (string) curl_getinfo($ch, CURLINFO_REDIRECT_URL);
        curl_close($ch);

        if ($tooLarge) {
            throw new Web2ZipException('A file exceeded the size limit.', 'size', 413);
        }
        if ($ok === false && $errno !== CURLE_WRITE_ERROR) {
            throw new Web2ZipException('Could not fetch the page. Please check the URL.', 'fetch', 502);
        }

        if (in_array($status, [301, 302, 303, 307, 308], true)) {
            if ($redirects >= $maxRedirects) {
                throw new Web2ZipException('Too many redirects.', 'redirect', 400);
            }
            $next = $redirectUrl !== '' ? $redirectUrl : '';
            if ($next === '') {
                throw new Web2ZipException('Redirect without a target URL.', 'redirect', 400);
            }
            $normalized = w2z_normalize_url($next, $current);
            if ($normalized === null) {
                throw new Web2ZipException('Blocked redirect target.', 'redirect', 400);
            }
            $current = $normalized;
            $redirects++;
            continue;
        }

        if ($status < 200 || $status >= 400) {
            throw new Web2ZipException('The remote server returned HTTP ' . $status . '.', 'http', 502);
        }

        if ($isHtml && $body !== '' && !preg_match('/<html|<!doctype|<body|<head/i', $body)) {
            // Not fatal; SPA or unusual markup may still be useful.
        }

        return [
            'body' => $body,
            'content_type' => $contentType,
            'final_url' => $current,
            'status' => $status,
        ];
    }
}

function w2z_parse_srcset(string $srcset): array
{
    $urls = [];
    foreach (explode(',', $srcset) as $part) {
        $part = trim($part);
        if ($part === '') {
            continue;
        }
        $bits = preg_split('/\s+/', $part) ?: [];
        if (!empty($bits[0])) {
            $urls[] = $bits[0];
        }
    }
    return $urls;
}

function w2z_extract_css_urls(string $css): array
{
    $urls = [];
    if (preg_match_all('/@import\s+(?:url\(\s*)?[\'"]?([^\'"\s\)]+)[\'"]?\s*\)?/i', $css, $m)) {
        foreach ($m[1] as $u) {
            $urls[] = ['url' => html_entity_decode($u, ENT_QUOTES | ENT_HTML5), 'import' => true];
        }
    }
    if (preg_match_all('/url\(\s*[\'"]?([^\'"\)]+)[\'"]?\s*\)/i', $css, $m2)) {
        foreach ($m2[1] as $u) {
            $decoded = html_entity_decode(trim($u), ENT_QUOTES | ENT_HTML5);
            if (stripos($decoded, 'data:') === 0) {
                continue;
            }
            $urls[] = ['url' => $decoded, 'import' => false];
        }
    }
    return $urls;
}

function w2z_detect_spa(string $html): bool
{
    $len = strlen(preg_replace('/<script[\s\S]*?<\/script>/i', '', $html) ?? $html);
    $text = trim(strip_tags($html));
    $markers = [
        'id="root"',
        'id="app"',
        'id="__next"',
        'id="__nuxt"',
        'data-reactroot',
        'ng-version',
        '__NEXT_DATA__',
    ];
    $hit = false;
    foreach ($markers as $m) {
        if (stripos($html, $m) !== false) {
            $hit = true;
            break;
        }
    }
    return $hit && strlen($text) < 400 && $len > 0;
}

final class Web2ZipProcessor
{
    private array $cfg;
    private string $workDir;
    private string $baseUrl;
    private array $saved = [];
    private array $urlMap = [];
    private array $warnings = [];
    private int $totalSize = 0;
    private int $assetCount = 0;
    private array $typeCounts = [
        'css' => 0,
        'js' => 0,
        'img' => 0,
        'fonts' => 0,
        'media' => 0,
        'other' => 0,
        'html' => 0,
    ];
    private array $options;
    private array $usedNames = [];
    private array $blobs = [];
    private $onEvent;
    private int $assetTotal = 0;
    private int $assetDone = 0;

    public function __construct(array $options, ?callable $onEvent = null)
    {
        $this->cfg = w2z_config();
        $this->workDir = '';
        $this->options = $options;
        $this->onEvent = $onEvent;
    }

    public function getBlobs(): array
    {
        return $this->blobs;
    }

    public function emit(string $type, array $data = []): void
    {
        if ($this->onEvent !== null) {
            ($this->onEvent)($type, $data);
        }
        if (connection_aborted()) {
            throw new Web2ZipException('Cancelled.', 'cancel', 499);
        }
    }

    public function run(string $pageUrl): array
    {
        $this->emit('step', ['id' => 'fetch', 'label' => 'FETCH', 'percent' => 6]);
        $this->emit('log', ['lvl' => 'sys', 'msg' => 'target lock: ' . $pageUrl]);

        $htmlFetch = w2z_fetch($pageUrl, (int) $this->cfg['max_html_size'], true);
        $this->baseUrl = $htmlFetch['final_url'];
        $html = $htmlFetch['body'];

        if ($html === '') {
            throw new Web2ZipException('The page returned empty content.', 'empty', 422);
        }

        $this->emit('log', [
            'lvl' => 'ok',
            'msg' => 'html captured  ' . w2z_format_bytes(strlen($html)) . '  ' . $this->baseUrl,
        ]);

        if (w2z_detect_spa($html)) {
            $this->warnings[] = 'This looks like a JavaScript-rendered SPA. Offline HTML may be incomplete because client-side content was not executed.';
            $this->emit('log', ['lvl' => 'warn', 'msg' => 'spa signature detected — dynamic nodes may be empty']);
        }

        $this->emit('step', ['id' => 'parse', 'label' => 'PARSE', 'percent' => 18]);
        $this->emit('log', ['lvl' => 'sys', 'msg' => 'dom parser online']);

        libxml_use_internal_errors(true);
        $dom = new DOMDocument('1.0', 'UTF-8');
        $loaded = $dom->loadHTML('<?xml encoding="UTF-8">' . $html, LIBXML_NOWARNING | LIBXML_NOERROR | LIBXML_NONET);
        libxml_clear_errors();
        if (!$loaded) {
            throw new Web2ZipException('Could not parse the HTML document.', 'parse', 422);
        }

        $assets = $this->collectHtmlAssets($dom);
        $internalPages = [];

        if ((int) $this->options['crawl_depth'] >= 1) {
            $internalPages = $this->collectInternalLinks($dom);
            $this->emit('log', ['lvl' => 'sys', 'msg' => 'crawl depth 1 — ' . count($internalPages) . ' internal href']);
        }

        $this->assetTotal = max(1, count($assets));
        $this->writeFile('index.html', $html);
        $this->typeCounts['html']++;
        $this->emit('log', ['lvl' => 'ok', 'msg' => 'seeded index.html']);

        $this->emit('step', ['id' => 'assets', 'label' => 'PULL', 'percent' => 28]);
        $this->emit('log', ['lvl' => 'sys', 'msg' => 'asset queue  ' . count($assets)]);
        w2z_prefetch($assets, (int) $this->cfg['max_file_size']);

        foreach ($assets as $assetUrl) {
            if (connection_aborted()) {
                $this->warnings[] = 'Stopped. Packed files downloaded so far.';
                break;
            }
            $this->downloadAsset($assetUrl, 0);
        }

        $this->emit('step', ['id' => 'rewrite', 'label' => 'REWRITE', 'percent' => 78]);
        $this->emit('log', ['lvl' => 'sys', 'msg' => 'rewriting href/src to local paths']);

        $this->rewriteHtml($dom);
        $this->injectBaseNeutralizer($dom);

        $htmlOut = $dom->saveHTML();
        if (!is_string($htmlOut) || $htmlOut === '') {
            throw new Web2ZipException('Failed to serialize HTML.', 'parse', 500);
        }

        if (!empty($this->options['inline'])) {
            $htmlOut = $this->inlineCssJs($htmlOut);
        }

        $this->writeFile('index.html', $htmlOut);
        $this->typeCounts['html']++;
        $this->emit('file', ['path' => 'index.html', 'size' => strlen($htmlOut)]);
        $this->emit('log', ['lvl' => 'ok', 'msg' => 'wrote index.html']);

        $extraPages = [];
        foreach ($internalPages as $link) {
            if (connection_aborted()) {
                $this->warnings[] = 'Stopped. Packed files downloaded so far.';
                break;
            }
            if ($this->assetCount >= (int) $this->cfg['max_assets']) {
                $this->warnings[] = 'Asset limit reached; extra internal pages were skipped.';
                break;
            }
            try {
                $this->emit('log', ['lvl' => 'sys', 'msg' => 'page  ' . w2z_short_url($link)]);
                $extraPages[] = $this->saveInternalPage($link);
            } catch (Throwable $e) {
                $this->warnings[] = 'Skipped internal page: ' . parse_url($link, PHP_URL_PATH);
                $this->emit('log', ['lvl' => 'warn', 'msg' => 'skip page  ' . w2z_short_url($link)]);
            }
        }

        $this->writeMeta($extraPages);
        $this->emit('log', ['lvl' => 'ok', 'msg' => 'meta pack complete']);

        return [
            'files' => $this->saved,
            'warnings' => $this->warnings,
            'total_size' => $this->totalSize,
            'asset_count' => $this->assetCount,
            'type_counts' => $this->typeCounts,
            'base_url' => $this->baseUrl,
        ];
    }

    private function collectHtmlAssets(DOMDocument $dom): array
    {
        $found = [];
        $xpath = new DOMXPath($dom);

        $queries = [
            '//link[@rel="stylesheet" or contains(translate(@rel,"ABCDEFGHIJKLMNOPQRSTUVWXYZ","abcdefghijklmnopqrstuvwxyz"),"stylesheet")]/@href',
            '//link[contains(translate(@rel,"ABCDEFGHIJKLMNOPQRSTUVWXYZ","abcdefghijklmnopqrstuvwxyz"),"icon")]/@href',
            '//link[@rel="preload" or @rel="prefetch" or @rel="modulepreload"]/@href',
            '//script[@src]/@src',
            '//img[@src]/@src',
            '//img[@srcset]/@srcset',
            '//source[@src]/@src',
            '//source[@srcset]/@srcset',
            '//video[@src]/@src',
            '//video[@poster]/@poster',
            '//audio[@src]/@src',
            '//embed[@src]/@src',
            '//object[@data]/@data',
            '//meta[@property="og:image"]/@content',
            '//meta[@name="twitter:image"]/@content',
            '//meta[@name="msapplication-TileImage"]/@content',
            '//link[@rel="apple-touch-icon"]/@href',
            '//link[@rel="manifest"]/@href',
        ];

        foreach ($queries as $q) {
            $nodes = $xpath->query($q);
            if ($nodes === false) {
                continue;
            }
            foreach ($nodes as $attr) {
                if (!$attr instanceof DOMAttr) {
                    continue;
                }
                $val = trim($attr->value);
                if ($val === '') {
                    continue;
                }
                if (str_contains($q, 'srcset')) {
                    foreach (w2z_parse_srcset($val) as $u) {
                        $n = w2z_normalize_url($u, $this->baseUrl);
                        if ($n !== null) {
                            $found[] = $n;
                        }
                    }
                    continue;
                }
                $n = w2z_normalize_url($val, $this->baseUrl);
                if ($n !== null) {
                    $found[] = $n;
                }
            }
        }

        $styleNodes = $xpath->query('//style');
        if ($styleNodes !== false) {
            foreach ($styleNodes as $node) {
                if (!$node instanceof DOMElement) {
                    continue;
                }
                foreach (w2z_extract_css_urls($node->textContent ?? '') as $item) {
                    $n = w2z_normalize_url($item['url'], $this->baseUrl);
                    if ($n !== null) {
                        $found[] = $n;
                    }
                }
            }
        }

        $inlineStyle = $xpath->query('//*[@style]/@style');
        if ($inlineStyle !== false) {
            foreach ($inlineStyle as $attr) {
                if (!$attr instanceof DOMAttr) {
                    continue;
                }
                foreach (w2z_extract_css_urls($attr->value) as $item) {
                    $n = w2z_normalize_url($item['url'], $this->baseUrl);
                    if ($n !== null) {
                        $found[] = $n;
                    }
                }
            }
        }

        $unique = [];
        foreach ($found as $u) {
            $unique[$u] = true;
        }
        return array_keys($unique);
    }

    private function collectInternalLinks(DOMDocument $dom): array
    {
        $links = [];
        $max = (int) $this->cfg['max_internal_pages'];
        foreach ($dom->getElementsByTagName('a') as $a) {
            if (!$a instanceof DOMElement) {
                continue;
            }
            $href = trim($a->getAttribute('href'));
            $n = w2z_normalize_url($href, $this->baseUrl);
            if ($n === null || !w2z_same_origin($this->baseUrl, $n)) {
                continue;
            }
            $n = strtok($n, '#') ?: $n;
            if ($n === $this->baseUrl) {
                continue;
            }
            $links[$n] = true;
            if (count($links) >= $max) {
                break;
            }
        }
        return array_keys($links);
    }

    private function downloadAsset(string $url, int $cssDepth): ?string
    {
        if (isset($this->urlMap[$url])) {
            return $this->urlMap[$url];
        }
        if ($this->assetCount >= (int) $this->cfg['max_assets']) {
            $this->warnings[] = 'Maximum asset count reached; remaining files were skipped.';
            return null;
        }
        if ($this->totalSize >= (int) $this->cfg['max_total_size']) {
            $this->warnings[] = 'Maximum total size reached; remaining files were skipped.';
            return null;
        }

        $path = parse_url($url, PHP_URL_PATH) ?: '';
        $extGuess = strtolower(pathinfo($path, PATHINFO_EXTENSION));
        if (!$this->shouldInclude($extGuess, $url)) {
            return null;
        }

        try {
            $res = w2z_fetch($url, (int) $this->cfg['max_file_size']);
        } catch (Web2ZipException $e) {
            $this->warnings[] = 'Skipped asset: ' . w2z_short_url($url);
            $this->assetDone++;
            $this->emit('log', ['lvl' => 'warn', 'msg' => 'drop  ' . w2z_short_url($url)]);
            $this->emitProgress();
            return null;
        }

        $ext = w2z_extension_from_url($url, $res['content_type']);
        if (in_array($ext, $this->cfg['blocked_extensions'], true)) {
            $this->warnings[] = 'Blocked potentially unsafe file type.';
            return null;
        }
        if (!$this->shouldInclude($ext, $url)) {
            return null;
        }

        $folder = w2z_folder_for_ext($ext);
        $name = w2z_safe_filename($url, $ext);
        $rel = $folder . '/' . $name;
        $rel = $this->uniqueRel($rel);

        $body = $res['body'];
        if ($ext === 'css' && $cssDepth < (int) $this->cfg['max_css_import_depth']) {
            $body = $this->rewriteCss($body, $res['final_url'], $cssDepth + 1, $folder);
        }

        $this->writeFile($rel, $body);
        $this->urlMap[$url] = $rel;
        $this->urlMap[$res['final_url']] = $rel;
        $this->assetCount++;
        $this->assetDone++;
        $this->bumpType($folder);
        $this->emit('file', ['path' => $rel, 'size' => strlen($body)]);
        $this->emit('log', [
            'lvl' => 'ok',
            'msg' => sprintf('[%s] %s  %s', str_pad((string) $this->assetCount, 3, '0', STR_PAD_LEFT), $rel, w2z_format_bytes(strlen($body))),
        ]);
        $this->emitProgress();
        return $rel;
    }

    private function emitProgress(): void
    {
        $ratio = $this->assetTotal > 0 ? min(1, $this->assetDone / $this->assetTotal) : 0;
        $percent = (int) round(28 + ($ratio * 48));
        $this->emit('progress', [
            'percent' => $percent,
            'current' => $this->assetDone,
            'total' => $this->assetTotal,
            'bytes' => $this->totalSize,
        ]);
    }

    private function rewriteCss(string $css, string $cssUrl, int $depth, string $fromFolder): string
    {
        $css = preg_replace_callback(
            '/@import\s+(?:url\(\s*)?[\'"]([^\'"]+)[\'"]\s*\)?/i',
            function (array $m) use ($cssUrl, $depth, $fromFolder) {
                $abs = w2z_normalize_url(html_entity_decode(trim($m[1]), ENT_QUOTES | ENT_HTML5), $cssUrl);
                if ($abs === null) {
                    return $m[0];
                }
                $rel = $this->downloadAsset($abs, $depth);
                if ($rel === null) {
                    return $m[0];
                }
                return '@import url("' . $this->relativeFrom($fromFolder, $rel) . '")';
            },
            $css
        ) ?? $css;

        return preg_replace_callback(
            '/url\(\s*([\'"]?)([^\'"\)]+)\1\s*\)/i',
            function (array $m) use ($cssUrl, $depth, $fromFolder) {
                $raw = html_entity_decode(trim($m[2]), ENT_QUOTES | ENT_HTML5);
                if ($raw === '' || str_starts_with(strtolower($raw), 'data:')) {
                    return $m[0];
                }
                $abs = w2z_normalize_url($raw, $cssUrl);
                if ($abs === null) {
                    return $m[0];
                }
                $rel = $this->downloadAsset($abs, $depth);
                if ($rel === null) {
                    return $m[0];
                }
                $local = $this->relativeFrom($fromFolder, $rel);
                return 'url("' . $local . '")';
            },
            $css
        ) ?? $css;
    }

    private function rewriteHtml(DOMDocument $dom): void
    {
        $xpath = new DOMXPath($dom);
        $map = $this->urlMap;

        $rewriteAttr = function (DOMAttr $attr, bool $srcset = false) use ($map): void {
            if ($srcset) {
                $parts = [];
                foreach (explode(',', $attr->value) as $chunk) {
                    $chunk = trim($chunk);
                    if ($chunk === '') {
                        continue;
                    }
                    $bits = preg_split('/\s+/', $chunk) ?: [];
                    $u = $bits[0] ?? '';
                    $rest = isset($bits[1]) ? ' ' . implode(' ', array_slice($bits, 1)) : '';
                    $abs = w2z_normalize_url($u, $this->baseUrl);
                    if ($abs !== null && isset($map[$abs])) {
                        $parts[] = $map[$abs] . $rest;
                    } else {
                        $parts[] = $chunk;
                    }
                }
                $attr->value = implode(', ', $parts);
                return;
            }
            $abs = w2z_normalize_url($attr->value, $this->baseUrl);
            if ($abs !== null && isset($map[$abs])) {
                $attr->value = $map[$abs];
            }
        };

        $attrQueries = [
            ['//link[@href]/@href', false],
            ['//script[@src]/@src', false],
            ['//img[@src]/@src', false],
            ['//img[@srcset]/@srcset', true],
            ['//source[@src]/@src', false],
            ['//source[@srcset]/@srcset', true],
            ['//video[@src]/@src', false],
            ['//video[@poster]/@poster', false],
            ['//audio[@src]/@src', false],
            ['//embed[@src]/@src', false],
            ['//object[@data]/@data', false],
            ['//meta[@property="og:image"]/@content', false],
            ['//meta[@name="twitter:image"]/@content', false],
            ['//meta[@name="msapplication-TileImage"]/@content', false],
        ];

        foreach ($attrQueries as [$q, $isSrcset]) {
            $nodes = $xpath->query($q);
            if ($nodes === false) {
                continue;
            }
            foreach ($nodes as $attr) {
                if ($attr instanceof DOMAttr) {
                    $rewriteAttr($attr, $isSrcset);
                }
            }
        }

        $styles = $xpath->query('//style');
        if ($styles !== false) {
            foreach ($styles as $node) {
                if ($node instanceof DOMElement) {
                    $node->textContent = $this->rewriteCss($node->textContent ?? '', $this->baseUrl, 1, '');
                }
            }
        }

        $inline = $xpath->query('//*[@style]/@style');
        if ($inline !== false) {
            foreach ($inline as $attr) {
                if ($attr instanceof DOMAttr) {
                    $attr->value = $this->rewriteCss($attr->value, $this->baseUrl, 1, '');
                }
            }
        }

        foreach ($dom->getElementsByTagName('a') as $a) {
            if (!$a instanceof DOMElement) {
                continue;
            }
            $href = $a->getAttribute('href');
            $abs = w2z_normalize_url($href, $this->baseUrl);
            if ($abs !== null && isset($this->urlMap[$abs])) {
                $a->setAttribute('href', $this->urlMap[$abs]);
            }
        }
    }

    private function injectBaseNeutralizer(DOMDocument $dom): void
    {
        $heads = $dom->getElementsByTagName('head');
        $head = $heads->length > 0 ? $heads->item(0) : null;
        if (!$head instanceof DOMElement) {
            $head = $dom->createElement('head');
            if ($dom->documentElement) {
                $dom->documentElement->insertBefore($head, $dom->documentElement->firstChild);
            }
        }
        foreach ($dom->getElementsByTagName('base') as $base) {
            if ($base instanceof DOMElement && $base->parentNode) {
                $base->parentNode->removeChild($base);
            }
        }
        $meta = $dom->createComment(' Packaged by XALIF Web2Zip for offline use ');
        $head->insertBefore($meta, $head->firstChild);
    }

    private function inlineCssJs(string $html): string
    {
        $html = preg_replace_callback(
            '/<link\b[^>]*rel=(["\'])stylesheet\1[^>]*>/i',
            function (array $m) {
                if (!preg_match('/href=(["\'])([^"\']+)\1/i', $m[0], $hm)) {
                    return $m[0];
                }
                $href = $hm[2];
                if (str_contains($href, '://') || str_starts_with($href, '//')) {
                    return $m[0];
                }
                $rel = ltrim($href, './');
                $css = $this->blobs[$rel] ?? null;
                if (!is_string($css)) {
                    return $m[0];
                }
                $css = preg_replace('/url\(\s*([\'"]?)\.\.\/img\//', 'url($1assets/img/', $css) ?? $css;
                $css = preg_replace('/url\(\s*([\'"]?)\.\.\/fonts\//', 'url($1assets/fonts/', $css) ?? $css;
                $css = preg_replace('/url\(\s*([\'"]?)\.\.\/media\//', 'url($1assets/media/', $css) ?? $css;
                $css = preg_replace('/url\(\s*([\'"]?)\.\.\/other\//', 'url($1assets/other/', $css) ?? $css;
                return '<style>' . $css . '</style>';
            },
            $html
        ) ?? $html;

        $html = preg_replace_callback(
            '/<script\b([^>]*)src=(["\'])([^"\']+)\2([^>]*)>\s*<\/script>/i',
            function (array $m) {
                $src = $m[3];
                if (str_contains($src, '://') || str_starts_with($src, '//')) {
                    return $m[0];
                }
                $rel = ltrim($src, './');
                $js = $this->blobs[$rel] ?? null;
                if (!is_string($js)) {
                    return $m[0];
                }
                $attrs = trim($m[1] . ' ' . $m[4]);
                $attrs = preg_replace('/\ssrc=(["\']).*?\1/i', '', $attrs) ?? $attrs;
                return '<script ' . trim($attrs) . '>' . $js . '</script>';
            },
            $html
        ) ?? $html;

        return $html;
    }

    private function saveInternalPage(string $url): string
    {
        $res = w2z_fetch($url, (int) $this->cfg['max_html_size'], true);
        $name = w2z_safe_filename($url, 'html');
        $rel = 'pages/' . $name;
        $rel = $this->uniqueRel($rel);

        libxml_use_internal_errors(true);
        $dom = new DOMDocument('1.0', 'UTF-8');
        $dom->loadHTML('<?xml encoding="UTF-8">' . $res['body'], LIBXML_NOWARNING | LIBXML_NOERROR | LIBXML_NONET);
        libxml_clear_errors();

        $oldBase = $this->baseUrl;
        $this->baseUrl = $res['final_url'];
        foreach ($this->collectHtmlAssets($dom) as $assetUrl) {
            $this->downloadAsset($assetUrl, 0);
        }
        $this->rewriteHtml($dom);
        foreach ($dom->getElementsByTagName('a') as $a) {
            if ($a instanceof DOMElement) {
                $href = $a->getAttribute('href');
                $abs = w2z_normalize_url($href, $this->baseUrl);
                if ($abs === $oldBase) {
                    $a->setAttribute('href', '../index.html');
                }
            }
        }
        $this->rewriteLocalAssetPrefix($dom, '../');
        $this->baseUrl = $oldBase;

        $out = $dom->saveHTML();
        $this->writeFile($rel, is_string($out) ? $out : $res['body']);
        $this->urlMap[$url] = $rel;
        $this->typeCounts['html']++;
        return $rel;
    }

    private function rewriteLocalAssetPrefix(DOMDocument $dom, string $prefix): void
    {
        $xpath = new DOMXPath($dom);
        $attrs = $xpath->query('//@href | //@src | //@poster | //@data | //@content');
        if ($attrs === false) {
            return;
        }
        foreach ($attrs as $attr) {
            if (!$attr instanceof DOMAttr) {
                continue;
            }
            $v = $attr->value;
            if (str_starts_with($v, 'assets/')) {
                $attr->value = $prefix . $v;
            }
        }
    }

    private function writeMeta(array $extraPages): void
    {
        $readme = "XALIF Web2Zip package\n"
            . "======================\n\n"
            . "Source: {$this->baseUrl}\n"
            . "Created: " . date('c') . "\n"
            . "Files: " . count($this->saved) . "\n"
            . "Size: " . w2z_format_bytes($this->totalSize) . "\n\n"
            . "Open index.html in a browser to view the offline copy.\n"
            . "JavaScript-rendered apps may not include dynamic content.\n"
            . "Only download websites you own or have permission to copy.\n\n"
            . "Developed With love by DARK XALIF\n";

        $report = [
            'source' => $this->baseUrl,
            'created_at' => date('c'),
            'files' => array_map(static fn ($f) => [
                'path' => $f['path'],
                'size' => $f['size'],
            ], $this->saved),
            'warnings' => $this->warnings,
            'type_counts' => $this->typeCounts,
            'extra_pages' => $extraPages,
        ];

        $sitemap = $this->baseUrl . "\n";
        foreach ($extraPages as $p) {
            $sitemap .= $p . "\n";
        }

        $this->writeFile('_meta/README.txt', $readme);
        $this->writeFile('_meta/report.json', json_encode($report, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) ?: '{}');
        $this->writeFile('_meta/sitemap-list.txt', $sitemap);
    }

    private function shouldInclude(string $ext, string $url): bool
    {
        $opt = $this->options;
        $folder = w2z_folder_for_ext($ext !== '' ? $ext : w2z_extension_from_url($url));
        if ($folder === 'assets/css' && empty($opt['include_css'])) {
            return false;
        }
        if ($folder === 'assets/js' && empty($opt['include_js'])) {
            return false;
        }
        if ($folder === 'assets/img' && empty($opt['include_images'])) {
            return false;
        }
        if ($folder === 'assets/fonts' && empty($opt['include_fonts'])) {
            return false;
        }
        return true;
    }

    private function bumpType(string $folder): void
    {
        $key = match ($folder) {
            'assets/css' => 'css',
            'assets/js' => 'js',
            'assets/img' => 'img',
            'assets/fonts' => 'fonts',
            'assets/media' => 'media',
            default => 'other',
        };
        $this->typeCounts[$key]++;
    }

    private function uniqueRel(string $rel): string
    {
        if (!isset($this->usedNames[$rel])) {
            $this->usedNames[$rel] = true;
            return $rel;
        }
        $dir = dirname($rel);
        $base = pathinfo($rel, PATHINFO_FILENAME);
        $ext = pathinfo($rel, PATHINFO_EXTENSION);
        $i = 2;
        do {
            $candidate = $dir . '/' . $base . '-' . $i . ($ext !== '' ? '.' . $ext : '');
            $i++;
        } while (isset($this->usedNames[$candidate]));
        $this->usedNames[$candidate] = true;
        return $candidate;
    }

    private function relativeFrom(string $fromFolder, string $target): string
    {
        if ($fromFolder === '' || $fromFolder === '.') {
            return $target;
        }
        $from = explode('/', $fromFolder);
        $to = explode('/', $target);
        while ($from && $to && $from[0] === $to[0]) {
            array_shift($from);
            array_shift($to);
        }
        return str_repeat('../', count($from)) . implode('/', $to);
    }

    private function writeFile(string $rel, string $contents): void
    {
        $rel = str_replace(['\\', '..'], ['/', ''], $rel);
        $rel = ltrim($rel, '/');
        $size = strlen($contents);
        if (isset($this->blobs[$rel])) {
            $this->totalSize -= strlen($this->blobs[$rel]);
            $this->saved = array_values(array_filter(
                $this->saved,
                static fn(array $file): bool => $file['path'] !== $rel
            ));
        }
        $this->totalSize += $size;
        if ($this->totalSize > (int) $this->cfg['max_total_size']) {
            throw new Web2ZipException('Total package size exceeded the 50MB limit.', 'size', 413);
        }
        $this->blobs[$rel] = $contents;
        $this->saved[] = [
            'path' => $rel,
            'size' => $size,
            'name' => basename($rel),
        ];
        $this->emit('blob', [
            'path' => $rel,
            'size' => $size,
            'b64' => base64_encode($contents),
        ]);
    }
}

function w2z_short_url(string $url): string
{
    $path = parse_url($url, PHP_URL_PATH) ?: $url;
    return strlen($path) > 80 ? substr($path, 0, 77) . '...' : $path;
}

function w2z_format_bytes(int $bytes): string
{
    if ($bytes < 1024) {
        return $bytes . ' B';
    }
    if ($bytes < 1048576) {
        return number_format($bytes / 1024, 1) . ' KB';
    }
    return number_format($bytes / 1048576, 2) . ' MB';
}

function w2z_build_tree(array $files): array
{
    $root = ['name' => 'package', 'type' => 'folder', 'children' => []];
    foreach ($files as $file) {
        $parts = explode('/', $file['path']);
        $cursor = &$root['children'];
        $count = count($parts);
        foreach ($parts as $i => $part) {
            $isFile = ($i === $count - 1);
            $found = null;
            foreach ($cursor as $idx => $child) {
                if ($child['name'] === $part && (($isFile && $child['type'] === 'file') || (!$isFile && $child['type'] === 'folder'))) {
                    $found = $idx;
                    break;
                }
            }
            if ($found === null) {
                if ($isFile) {
                    $cursor[] = [
                        'name' => $part,
                        'type' => 'file',
                        'size' => $file['size'],
                        'path' => $file['path'],
                    ];
                } else {
                    $cursor[] = [
                        'name' => $part,
                        'type' => 'folder',
                        'children' => [],
                    ];
                    $found = count($cursor) - 1;
                    $cursor = &$cursor[$found]['children'];
                }
            } else {
                $cursor = &$cursor[$found]['children'];
            }
        }
        unset($cursor);
    }
    return $root;
}

function w2z_zip_memory(array $blobs): string
{
    if ($blobs === []) {
        throw new Web2ZipException('Nothing to pack.', 'zip', 422);
    }

    $local = '';
    $central = '';
    $offset = 0;
    $count = 0;

    foreach ($blobs as $name => $data) {
        $name = str_replace('\\', '/', (string) $name);
        $data = (string) $data;
        $crc = crc32($data);
        $unc = strlen($data);
        $ext = strtolower(pathinfo($name, PATHINFO_EXTENSION));
        $stored = $unc < 256 || in_array($ext, ['png', 'jpg', 'jpeg', 'gif', 'webp', 'woff', 'woff2', 'mp3', 'mp4', 'webm', 'zip', 'gz', 'br'], true);
        if ($stored) {
            $comp = $data;
            $method = 0;
        } else {
            $raw = gzcompress($data, 1);
            if ($raw === false) {
                throw new Web2ZipException('Could not compress a packaged file.', 'zip', 500);
            }
            $comp = substr($raw, 2, -4);
            $method = 8;
        }
        $clen = strlen($comp);
        $nlen = strlen($name);
        $localHeader = pack('VvvvvvVVVvv', 0x04034b50, 20, 0, $method, 0, 0, $crc, $clen, $unc, $nlen, 0);
        $entry = $localHeader . $name . $comp;
        $local .= $entry;
        $central .= pack('VvvvvvvVVVvvvvvVV', 0x02014b50, 20, 20, 0, $method, 0, 0, $crc, $clen, $unc, $nlen, 0, 0, 0, 0, 0, $offset) . $name;
        $offset += strlen($entry);
        $count++;
    }

    $cdOff = strlen($local);
    $cdLen = strlen($central);
    $end = pack('VvvvvVVv', 0x06054b50, 0, 0, $count, $count, $cdLen, $cdOff, 0);

    return $local . $central . $end;
}

function w2z_zip_filename(string $url): string
{
    $host = strtolower((string) (parse_url($url, PHP_URL_HOST) ?: 'site'));
    $host = preg_replace('/^www\./', '', $host) ?? $host;
    $host = preg_replace('/[^a-z0-9.-]+/', '-', $host) ?? 'site';
    $host = trim($host, '.-');
    if ($host === '') {
        $host = 'site';
    }
    return 'XALIF-web2zip-' . $host . '.zip';
}
