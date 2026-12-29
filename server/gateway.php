<?php
// Iran gateway (shared-hosting edition): single file, PHP 8.1+ with cURL.
// Put this file in a subdomain folder, e.g. https://gw.example.ir/gateway.php
// Set the token below (or via env IRAN_GATEWAY_TOKEN if your host allows).
$TOKEN = getenv('IRAN_GATEWAY_TOKEN') ?: 'CHANGE-ME-long-random-token';

function token_ok($given) {
    global $TOKEN;
    return $given !== '' && strlen($TOKEN) >= 32 && hash_equals($TOKEN, $given);
}
function ip_allowed() {
    // Optional extra lock: set IRAN_GATEWAY_ALLOW_CIDR (e.g. "104.29.192.0/20",
    // the Muse cloud egress range observed 2026-12-29 — verify your own
    // agent's egress before relying on it). Unset = token is the only lock.
    $cidr = getenv('IRAN_GATEWAY_ALLOW_CIDR') ?: '';
    if ($cidr === '') return true;
    [$net, $bits] = array_pad(explode('/', $cidr, 2), 2, '32');
    $ip = ip2long($_SERVER['REMOTE_ADDR'] ?? '');
    $mask = $bits === '0' ? 0 : (-1 << (32 - (int) $bits));
    return $ip !== false && ($ip & $mask) === (ip2long($net) & $mask);
}
function send_json($status, $obj) {
    http_response_code($status);
    header('Content-Type: application/json');
    echo json_encode($obj);
    exit;
}
function host_is_public($host) {
    $ips = gethostbynamel($host) ?: [];
    if (!$ips) return false;
    foreach ($ips as $ip) {
        // 198.18.0.0/15 is used by some Iranian government DNS answers.
        if ((ip2long($ip) & ip2long('255.254.0.0')) === ip2long('198.18.0.0')) continue;
        // Opt-in narrow exception: some Iranian government hosts (medu.ir)
        // resolve to a private range on Iranian resolvers. Off by default;
        // enable only if you need that exact host family.
        if (getenv('IRAN_GATEWAY_ALLOW_MEDU') === '1'
            && (substr($host, -8) === '.medu.ir' || $host === 'medu.ir')
            && (ip2long($ip) & ip2long('255.255.255.0')) === ip2long('10.30.89.0')) continue;
        if (!filter_var($ip, FILTER_VALIDATE_IP,
                FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) {
            return false;
        }
    }
    return true;
}
function do_fetch($url, $method, $headers, $body, $timeout, $cookieFile) {
    $host = parse_url($url, PHP_URL_HOST);
    $scheme = parse_url($url, PHP_URL_SCHEME);
    if (!in_array($scheme, ['http', 'https'], true) || !$host) {
        throw new Exception('only http/https URLs');
    }
    if (!host_is_public($host)) throw new Exception('target host is not public');
    $ch = curl_init($url);
    $hdrs = [];
    foreach (($headers ?: []) as $k => $v) $hdrs[] = "$k: $v";
    curl_setopt_array($ch, [
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_HEADER => true,
        CURLOPT_FOLLOWLOCATION => false,
        CURLOPT_CUSTOMREQUEST => $method,
        CURLOPT_HTTPHEADER => $hdrs,
        CURLOPT_TIMEOUT => $timeout,
        CURLOPT_USERAGENT => 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) '
            . 'AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36',
        CURLOPT_ACCEPT_ENCODING => '',
    ]);
    if ($body !== null && $body !== '') curl_setopt($ch, CURLOPT_POSTFIELDS, $body);
    if ($cookieFile) {
        curl_setopt($ch, CURLOPT_COOKIEJAR, $cookieFile);
        curl_setopt($ch, CURLOPT_COOKIEFILE, $cookieFile);
    }
    $raw = curl_exec($ch);
    if ($raw === false) throw new Exception(curl_error($ch));
    $status = curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
    $hsize = curl_getinfo($ch, CURLINFO_HEADER_SIZE);
    $out = [];
    foreach (explode("\r\n", substr($raw, 0, $hsize)) as $line) {
        if (strpos($line, ':') !== false) {
            [$k, $v] = explode(':', $line, 2);
            $out[strtolower(trim($k))][] = trim($v);
        }
    }
    return [$status, $out, substr($raw, $hsize)];
}

$path = parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH);
$action = $_GET['action'] ?? (strpos($path, 'browse') !== false ? 'browse' : 'fetch');
if (($_GET['action'] ?? '') === 'health') send_json(200, ['ok' => true]);

try {
    if ($action === 'dns') {
        if (!ip_allowed() || !token_ok($_GET['k'] ?? '')) send_json(401, ['error' => 'bad token']);
        $h = $_GET['host'] ?? '';
        send_json(200, ['host' => $h, 'ips' => gethostbynamel($h) ?: [],
                        'public' => host_is_public($h)]);
    }
    if ($action === 'fetch') {
        $p = json_decode(file_get_contents('php://input'), true) ?: [];
        $auth = $_SERVER['HTTP_AUTHORIZATION']
            ?? $_SERVER['REDIRECT_HTTP_AUTHORIZATION']
            ?? $_SERVER['HTTP_X_GATEWAY_TOKEN'] ?? '';
        $given = $p['token'] ?? trim(str_replace('Bearer', '', $auth));
        if (!ip_allowed() || !token_ok($given)) {
            send_json(401, ['error' => 'bad token']);
        }
        $body = isset($p['body_b64']) ? base64_decode($p['body_b64']) : null;
        [$status, $headers, $data] = do_fetch(
            $p['url'], $p['method'] ?? 'GET', $p['headers'] ?? null, $body,
            min(intval($p['timeout'] ?? 30), 120), null);
        send_json(200, ['status' => $status, 'headers' => $headers,
            'final_url' => $p['url'], 'body_b64' => base64_encode($data)]);
    }

    // browse mode: ?action=browse&u=<url>&t=<token once>
    session_name('igw');
    session_start();
    if (empty($_SESSION['ok'])) {
        if (!ip_allowed() || !token_ok($_GET['k'] ?? $_GET['t'] ?? ''))
            send_json(401, ['error' => 'bad token']);
        $_SESSION['ok'] = true;
        $_SESSION['jar'] = sys_get_temp_dir() . '/igw_' . session_id() . '.txt';
    }
    $url = $_GET['target'] ?? $_GET['u'] ?? '';
    if (!$url) send_json(400, ['error' => 'missing u']);
    $fwd = [];
    if (!empty($_SERVER['CONTENT_TYPE'])) $fwd['Content-Type'] = $_SERVER['CONTENT_TYPE'];
    $body = file_get_contents('php://input');
    [$status, $headers, $data] = do_fetch($url, $_SERVER['REQUEST_METHOD'],
        $fwd, $body !== '' ? $body : null, 30, $_SESSION['jar']);
    $ctype = $headers['content-type'][0] ?? 'application/octet-stream';
    if (strpos($ctype, 'text/html') !== false || strpos($ctype, 'text/css') !== false) {
        $data = preg_replace_callback(
            '/\b(href|src|action)=(["\'])([^"\']+)\2/i',
            function ($m) use ($url) {
                if (preg_match('/^(#|javascript:|data:|mailto:|tel:)/', $m[3])) return $m[0];
                $abs = (strpos($m[3], 'http') === 0) ? $m[3]
                    : rtrim($url, '/') . '/' . ltrim($m[3], '/');
                return $m[1] . '=' . $m[2] . '?action=browse&target='
                    . urlencode($abs) . $m[2];
            }, $data);
    }
    http_response_code($status);
    foreach ($headers as $k => $vals) {
        if (in_array($k, ['content-length', 'content-encoding', 'transfer-encoding',
                'set-cookie', 'content-security-policy', 'x-frame-options',
                'strict-transport-security', 'content-type'], true)) continue;
        foreach ($vals as $v) {
            if ($k === 'location') {
                $v = '?action=browse&target=' . urlencode($v);
            }
            header("$k: $v", false);
        }
    }
    header("Content-Type: $ctype");
    echo $data;
} catch (Exception $e) {
    send_json(502, ['error' => $e->getMessage()]);
}
