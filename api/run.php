<?php
// Runs a PHP file that was uploaded from the dashboard.
// URL shape: /folder/filename?...   (no ".php" in the URL: Vercel blocks any path containing .php)

function __bct_fail($status, $message) {
    http_response_code($status);
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode(['status' => 'error', 'message' => $message], JSON_UNESCAPED_UNICODE);
    exit;
}

$base = rtrim((string) getenv('SUPABASE_URL'), '/');
$key  = (string) getenv('SUPABASE_SECRET_KEY');
if ($base === '' || $key === '') __bct_fail(500, 'Server is not configured');

// Work out /folder/filename from the address the visitor used
$path  = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH) ?: '/';
$parts = array_values(array_filter(explode('/', trim(rawurldecode($path), '/')), 'strlen'));
if (count($parts) !== 2) __bct_fail(404, 'API not found');

$folder = strtolower($parts[0]);
$name   = preg_replace('/\.php$/i', '', $parts[1]);
if (!preg_match('/^[a-z0-9_-]{1,32}$/', $folder) || !preg_match('/^[A-Za-z0-9._-]{1,76}$/', $name)) {
    __bct_fail(404, 'API not found');
}

// Load the stored code from the database
$url = $base . '/rest/v1/api_files?select=content,folders!inner(name)'
     . '&folders.name=eq.' . rawurlencode($folder)
     . '&file_name=eq.' . rawurlencode($name . '.php')
     . '&limit=1';
$ch = curl_init($url);
curl_setopt_array($ch, [
    CURLOPT_RETURNTRANSFER => true,
    CURLOPT_TIMEOUT        => 8,
    CURLOPT_HTTPHEADER     => ['apikey: ' . $key, 'Accept: application/json'],
]);
$body   = curl_exec($ch);
$status = curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
curl_close($ch);
if ($body === false || $status >= 400) __bct_fail(502, 'Could not load the API');

$rows = json_decode($body, true);
if (!is_array($rows) || !isset($rows[0]['content'])) __bct_fail(404, 'API not found');
$code = $rows[0]['content'];

// Keep our own variables away from the uploaded code
unset($base, $key, $path, $parts, $folder, $name, $url, $ch, $body, $status, $rows);

try {
    eval('?>' . $code);
} catch (Throwable $e) {
    if (!headers_sent()) {
        http_response_code(500);
        header('Content-Type: application/json; charset=utf-8');
    }
    echo json_encode(['status' => 'error', 'message' => 'The API code has an error.'], JSON_UNESCAPED_UNICODE);
}
