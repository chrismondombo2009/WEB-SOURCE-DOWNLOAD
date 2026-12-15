<?php

declare(strict_types=1);

/**
 * xalif Web2Zip - Process a public webpage into a ZIP package.
 * Supports JSON and live Server-Sent Event streaming.
 */

require_once dirname(__DIR__) . '/includes/helpers.php';

header('X-Content-Type-Options: nosniff');
header('Referrer-Policy: no-referrer');
header('X-Frame-Options: DENY');

if (($_SERVER['REQUEST_METHOD'] ?? '') === 'GET') {
    w2z_json_response([
        'success' => true,
        'csrf' => w2z_csrf_token(),
        'app' => w2z_config()['app_name'],
        'version' => w2z_config()['app_version'],
    ]);
}

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    w2z_json_response(['success' => false, 'error' => 'Method not allowed.', 'code' => 'method'], 405);
}

$raw = file_get_contents('php://input');
$input = is_string($raw) && $raw !== '' ? json_decode($raw, true) : $_POST;
if (!is_array($input)) {
    w2z_json_response(['success' => false, 'error' => 'Invalid request body.', 'code' => 'input'], 400);
}

$wantStream = !empty($input['stream'])
    || str_contains(strtolower((string) ($_SERVER['HTTP_ACCEPT'] ?? '')), 'text/event-stream');

$streaming = false;

function w2z_sse_boot(): void
{
    while (ob_get_level() > 0) {
        @ob_end_flush();
    }
    @ini_set('output_buffering', 'off');
    @ini_set('zlib.output_compression', '0');
    ignore_user_abort(false);
    header('Content-Type: text/event-stream; charset=utf-8');
    header('Cache-Control: no-cache, no-store');
    header('Connection: keep-alive');
    header('X-Accel-Buffering: no');
}

function w2z_sse_emit(string $event, array $data): void
{
    echo 'event: ' . $event . "\n";
    echo 'data: ' . json_encode($data, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES) . "\n\n";
    @ob_flush();
    flush();
}

try {
    @ini_set('memory_limit', '256M');
    $csrf = isset($input['csrf']) ? (string) $input['csrf'] : (string) ($_SERVER['HTTP_X_CSRF_TOKEN'] ?? '');
    w2z_csrf_verify($csrf);

    $url = trim((string) ($input['url'] ?? ''));
    if ($url === '' || strlen($url) > 2048) {
        throw new Web2ZipException('Please enter a valid http or https URL.', 'url', 400);
    }

    $normalized = w2z_normalize_url($url);
    if ($normalized === null) {
        throw new Web2ZipException('Only public http/https URLs are allowed.', 'url', 400);
    }

    $options = [
        'include_images' => !empty($input['include_images']),
        'include_fonts' => !empty($input['include_fonts']),
        'include_js' => !empty($input['include_js']),
        'include_css' => !empty($input['include_css']),
        'inline' => !empty($input['inline']),
        'crawl_depth' => max(0, min(1, (int) ($input['crawl_depth'] ?? 0))),
    ];

    if (empty($options['include_images']) && empty($options['include_fonts']) && empty($options['include_js']) && empty($options['include_css'])) {
        $options['include_css'] = true;
        $options['include_js'] = true;
        $options['include_images'] = true;
        $options['include_fonts'] = true;
    }

    if ($wantStream) {
        $streaming = true;
        w2z_sse_boot();
        w2z_sse_emit('hello', ['ok' => true]);
    }

    $started = microtime(true);
    $onEvent = null;
    if ($streaming) {
        $onEvent = static function (string $type, array $data) {
            w2z_sse_emit($type, $data);
        };
    }

    $processor = new Web2ZipProcessor($options, $onEvent);
    $result = $processor->run($normalized);

    if ($streaming) {
        w2z_sse_emit('step', ['id' => 'zip', 'label' => 'PACK', 'percent' => 90]);
        w2z_sse_emit('log', ['lvl' => 'sys', 'msg' => 'compressing archive in memory']);
    }

    $zipBinary = w2z_zip_memory($processor->getBlobs());
    $zipSize = strlen($zipBinary);
    $elapsed = round(microtime(true) - $started, 2);
    $filename = w2z_zip_filename($result['base_url']);

    $payload = [
        'success' => true,
        'filename' => $filename,
        'source' => $result['base_url'],
        'tree' => w2z_build_tree($result['files']),
        'files' => $result['files'],
        'total_size' => $result['total_size'],
        'zip_size' => $zipSize,
        'total_size_label' => w2z_format_bytes($result['total_size']),
        'zip_size_label' => w2z_format_bytes($zipSize),
        'asset_count' => $result['asset_count'],
        'file_count' => count($result['files']),
        'type_counts' => $result['type_counts'],
        'time_taken' => $elapsed,
        'warnings' => $result['warnings'],
        'zip_b64' => base64_encode($zipBinary),
        'csrf' => w2z_csrf_token(),
    ];

    if ($streaming) {
        unset($payload['zip_b64']);
        w2z_sse_emit('step', ['id' => 'done', 'label' => 'READY', 'percent' => 100]);
        w2z_sse_emit('log', ['lvl' => 'ok', 'msg' => 'payload ready  ' . $payload['zip_size_label'] . '  ' . $elapsed . 's']);
        w2z_sse_emit('done', $payload);
        exit;
    }

    if (!empty($input['binary'])) {
        header('Content-Type: application/zip');
        header('Content-Disposition: attachment; filename="' . $filename . '"');
        header('X-Filename: ' . $filename);
        header('X-File-Count: ' . (string) count($result['files']));
        header('Cache-Control: no-store');
        echo $zipBinary;
        exit;
    }

    w2z_json_response($payload);
} catch (Web2ZipException $e) {
    $err = [
        'success' => false,
        'error' => $e->getMessage(),
        'code' => $e->getCodeKey(),
        'csrf' => w2z_csrf_token(),
    ];
    if ($streaming) {
        w2z_sse_emit('error', $err);
        exit;
    }
    w2z_json_response($err, $e->getHttpStatus());
} catch (Throwable $e) {
    $err = [
        'success' => false,
        'error' => 'Something went wrong while processing the page. Please try again.',
        'code' => 'server',
        'csrf' => w2z_csrf_token(),
    ];
    if ($streaming) {
        w2z_sse_emit('error', $err);
        exit;
    }
    w2z_json_response($err, 500);
}
