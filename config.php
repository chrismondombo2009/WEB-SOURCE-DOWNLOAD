<?php

declare(strict_types=1);

/**
 * XALIF Web2Zip - Application configuration.
 */

return [
    'app_name' => 'XALIF Web2Zip',
    'app_version' => '1.0.0',

    'max_file_size' => 10 * 1024 * 1024,
    'max_total_size' => 50 * 1024 * 1024,
    'max_assets' => 200,
    'max_html_size' => 8 * 1024 * 1024,
    'max_css_import_depth' => 4,
    'max_internal_pages' => 15,

    'timeout' => 25,
    'connect_timeout' => 10,
    'max_redirects' => 5,

    'user_agent' => 'XALIF-Web2Zip/1.0 (+https://local; public-page packager)',

    'allowed_schemes' => ['http', 'https'],

    'allowed_extensions' => [
        'html', 'htm', 'css', 'js', 'mjs', 'map',
        'png', 'jpg', 'jpeg', 'gif', 'webp', 'svg', 'ico', 'bmp', 'avif', 'tif', 'tiff',
        'woff', 'woff2', 'ttf', 'otf', 'eot',
        'mp4', 'webm', 'ogg', 'mp3', 'wav', 'm4a',
        'json', 'xml', 'txt', 'pdf',
    ],

    'blocked_extensions' => [
        'php', 'phtml', 'phar', 'cgi', 'exe', 'sh', 'bat', 'cmd', 'com',
        'htaccess', 'htpasswd', 'ini', 'env',
    ],
];
