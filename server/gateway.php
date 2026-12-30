<?php
// Iran gateway (shared-hosting edition): single file, PHP 8.1+ with cURL.
// Put this file in a subdomain folder, e.g. https://gw.example.ir/gateway.php
// Set the token below (or via env IRAN_GATEWAY_TOKEN if your host allows).
// Optional env: IRAN_GATEWAY_ALLOW_CIDR (comma-separated caller ranges,
// IPv4 and/or IPv6), IRAN_GATEWAY_MAX_BODY (response cap, default 32 MiB),
// IRAN_GATEWAY_ALLOW_MEDU=1 (narrow *.medu.ir exception, off by default).
//
// The token is accepted only via Authorization: Bearer / X-Gateway-Token
// headers (fetch also accepts a JSON body "token"), and for browse via a
// POST login form — never in a query string, so it cannot land in web
// server access logs or browser history. Browse target URLs do appear in
// the query string and may appear in access logs; see README.
$TOKEN = getenv('IRAN_GATEWAY_TOKEN') ?: 'CHANGE-ME-long-random-token';
$MAX_BODY = (int) (getenv('IRAN_GATEWAY_MAX_BODY') ?: 0);
if ($MAX_BODY <= 0) $MAX_BODY = 32 * 1024 * 1024;
$SESSION_TTL = 12 * 3600;

function token_ok($given) {
    global $TOKEN;
    return is_string($given) && $given !== '' && strlen($TOKEN) >= 32
        && hash_equals($TOKEN, $given);
}
function header_token() {
    $auth = $_SERVER['HTTP_AUTHORIZATION']
        ?? $_SERVER['REDIRECT_HTTP_AUTHORIZATION'] ?? '';
    if (stripos($auth, 'Bearer ') === 0) return trim(substr($auth, 7));
    return trim($_SERVER['HTTP_X_GATEWAY_TOKEN'] ?? '');
}
function ip_in_cidr($ip, $cidr) {
    $parts = explode('/', trim($cidr), 2);
    $net = $parts[0];
    $ipBin = @inet_pton($ip);
    $netBin = @inet_pton($net);
    if ($ipBin === false || $netBin === false || strlen($ipBin) !== strlen($netBin)) {
        return false;
    }
    $bits = isset($parts[1]) ? (int) $parts[1] : strlen($ipBin) * 8;
    if ($bits < 0 || $bits > strlen($ipBin) * 8) return false;
    $fullBytes = intdiv($bits, 8);
    $remBits = $bits % 8;
    if ($fullBytes > 0
        && substr($ipBin, 0, $fullBytes) !== substr($netBin, 0, $fullBytes)) {
        return false;
    }
    if ($remBits === 0) return true;
    $mask = (0xFF << (8 - $remBits)) & 0xFF;
    return (ord($ipBin[$fullBytes]) & $mask) === (ord($netBin[$fullBytes]) & $mask);
}
function ip_allowed() {
    // Optional extra lock: IRAN_GATEWAY_ALLOW_CIDR, comma-separated, e.g.
    // "104.29.192.0/20,87.81.224.0/19". Agent egress ranges change over
    // time — measure your own agent's egress (health remote_addr) and
    // re-check instead of copying someone else's range. Unset = token only.
    $raw = getenv('IRAN_GATEWAY_ALLOW_CIDR') ?: '';
    if (trim($raw) === '') return true;
    $ip = $_SERVER['REMOTE_ADDR'] ?? '';
    foreach (explode(',', $raw) as $cidr) {
        if (trim($cidr) !== '' && ip_in_cidr($ip, $cidr)) return true;
    }
    return false;
}
function send_json($status, $obj) {
    http_response_code($status);
    header('Content-Type: application/json');
    header('Cache-Control: no-store');
    echo json_encode($obj);
    exit;
}
function ip_is_public($ip, $host = '') {
    // 198.18.0.0/15 is used by some Iranian government DNS answers.
    if (ip_in_cidr($ip, '198.18.0.0/15')) return true;
    // Opt-in narrow exception: some Iranian government hosts (medu.ir)
    // resolve to a private range on Iranian resolvers. Off by default;
    // enable only if you need that exact host family.
    if (getenv('IRAN_GATEWAY_ALLOW_MEDU') === '1'
        && (substr($host, -8) === '.medu.ir' || $host === 'medu.ir')
        && ip_in_cidr($ip, '10.30.89.0/24')) {
        return true;
    }
    // Unwrap IPv4-mapped IPv6, e.g. ::ffff:127.0.0.1.
    $bin = @inet_pton($ip);
    if ($bin !== false && strlen($bin) === 16
        && substr($bin, 0, 12) === "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff") {
        $ip = inet_ntop(AF_INET, substr($bin, 12));
    }
    foreach (['100.64.0.0/10', '0.0.0.0/8', '127.0.0.0/8', '::1/128',
              'fe80::/10', 'fc00::/7', 'ff00::/8', '::/128'] as $blocked) {
        if (ip_in_cidr($ip, $blocked)) return false;
    }
    $isV6 = strpos($ip, ':') !== false;
    $flags = ($isV6 ? FILTER_FLAG_IPV6 : FILTER_FLAG_IPV4)
        | FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE;
    return filter_var($ip, FILTER_VALIDATE_IP, $flags) !== false;
}
function resolve_host($host) {
    // Resolve A + AAAA once; every address must be public. Returns the IP
    // list (for DNS-rebinding pinning) or null when unsafe/unresolvable.
    if (filter_var($host, FILTER_VALIDATE_IP)) {
        return ip_is_public($host, $host) ? [$host] : null;
    }
    $ips = [];
    foreach ([DNS_A, DNS_AAAA] as $type) {
        $records = @dns_get_record($host, $type);
        if (is_array($records)) {
            foreach ($records as $r) {
                if (!empty($r['ip'])) $ips[] = $r['ip'];
                if (!empty($r['ipv6'])) $ips[] = $r['ipv6'];
            }
        }
    }
    if (!$ips) $ips = gethostbynamel($host) ?: [];
    $ips = array_values(array_unique($ips));
    if (!$ips) return null;
    foreach ($ips as $ip) {
        if (!ip_is_public($ip, $host)) return null;
    }
    return $ips;
}
function host_is_public($host) {
    return resolve_host($host) !== null;
}
function resolve_url($base, $rel) {
    // RFC 3986 resolution for root-relative, protocol-relative, ../, ?query
    // and #fragment references.
    $rel = trim($rel);
    if (preg_match('#^[a-z][a-z0-9+.-]*:#i', $rel)) return $rel;
    $b = parse_url($base);
    if ($b === false || empty($b['scheme']) || empty($b['host'])) return $rel;
    $authority = $b['host'] . (isset($b['port']) ? ':' . $b['port'] : '');
    if (strpos($rel, '//') === 0) return $b['scheme'] . ':' . $rel;
    $r = parse_url($rel);
    if ($r === false) return $rel;
    if (isset($r['path']) && $r['path'] !== '' && $r['path'][0] === '/') {
        $path = $r['path'];
    } elseif (!isset($r['path']) || $r['path'] === '') {
        $path = $b['path'] ?? '/';
        if (!isset($r['query']) && isset($b['query'])) $r['query'] = $b['query'];
    } else {
        $dir = preg_replace('#/[^/]*$#', '/', $b['path'] ?? '/');
        $path = $dir . $r['path'];
    }
    // Remove dot segments.
    $out = [];
    foreach (explode('/', $path) as $seg) {
        if ($seg === '.') continue;
        if ($seg === '..') { array_pop($out); continue; }
        $out[] = $seg;
    }
    $path = implode('/', $out);
    if ($path === '' || $path[0] !== '/') $path = '/' . $path;
    $url = $b['scheme'] . '://' . $authority . $path;
    if (isset($r['query'])) $url .= '?' . $r['query'];
    if (isset($r['fragment'])) $url .= '#' . $r['fragment'];
    return $url;
}
function do_fetch($url, $method, $headers, $body, $timeout, $cookieFile) {
    global $MAX_BODY;
    $host = trim((string) parse_url($url, PHP_URL_HOST), '[]');
    $scheme = parse_url($url, PHP_URL_SCHEME);
    if (!in_array($scheme, ['http', 'https'], true) || !$host) {
        throw new Exception('only http/https URLs');
    }
    $ips = resolve_host($host);
    if ($ips === null) throw new Exception('target host is not public');
    $port = parse_url($url, PHP_URL_PORT) ?: ($scheme === 'https' ? 443 : 80);
    $ch = curl_init($url);
    $hdrs = [];
    foreach (($headers ?: []) as $k => $v) {
        if (strtolower((string) $k) !== 'host') $hdrs[] = "$k: $v";
    }
    $respHeaders = [];
    $respBody = '';
    $tooLarge = false;
    curl_setopt_array($ch, [
        CURLOPT_FOLLOWLOCATION => false,
        CURLOPT_CUSTOMREQUEST => $method,
        CURLOPT_HTTPHEADER => $hdrs,
        CURLOPT_TIMEOUT => $timeout,
        CURLOPT_USERAGENT => 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) '
            . 'AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36',
        CURLOPT_ACCEPT_ENCODING => '',
        // Pin the connection to a validated IP so DNS cannot rebind to a
        // private address between the check and the connect. TLS SNI and
        // certificate verification still use the original hostname.
        CURLOPT_RESOLVE => filter_var($host, FILTER_VALIDATE_IP)
            ? [] : ["$host:$port:{$ips[0]}"],
        CURLOPT_HEADERFUNCTION => function ($ch, $line) use (&$respHeaders) {
            $respHeaders[] = $line;
            return strlen($line);
        },
        CURLOPT_WRITEFUNCTION => function ($ch, $chunk)
            use (&$respBody, &$tooLarge, $MAX_BODY) {
            if (strlen($respBody) + strlen($chunk) > $MAX_BODY) {
                $tooLarge = true;
                return 0; // abort transfer
            }
            $respBody .= $chunk;
            return strlen($chunk);
        },
    ]);
    if ($body !== null && $body !== '') curl_setopt($ch, CURLOPT_POSTFIELDS, $body);
    if ($cookieFile) {
        curl_setopt($ch, CURLOPT_COOKIEJAR, $cookieFile);
        curl_setopt($ch, CURLOPT_COOKIEFILE, $cookieFile);
    }
    $ok = curl_exec($ch);
    if ($tooLarge) throw new Exception('response body too large');
    if ($ok === false) throw new Exception(curl_error($ch));
    $status = curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
    $out = [];
    foreach ($respHeaders as $line) {
        if (strpos($line, ':') !== false) {
            [$k, $v] = explode(':', $line, 2);
            $out[strtolower(trim($k))][] = trim($v);
        }
    }
    return [$status, $out, $respBody];
}
function login_page($target, $error = '') {
    http_response_code(401);
    header('Content-Type: text/html; charset=utf-8');
    header('Cache-Control: no-store');
    $t = htmlspecialchars($target, ENT_QUOTES, 'UTF-8');
    $e = $error === '' ? '' : '<p>' . htmlspecialchars($error, ENT_QUOTES, 'UTF-8') . '</p>';
    echo "<!doctype html><html><head><meta charset=\"utf-8\">"
        . "<title>Iran Web Gateway</title></head><body>"
        . "<h1>Iran Web Gateway</h1>$e"
        . "<form method=\"post\" action=\"?action=browse\">"
        . "<label>Gateway token <input type=\"password\" name=\"token\" required></label><br>"
        . "<label>Target URL <input type=\"url\" name=\"u\" value=\"$t\" size=\"60\"></label><br>"
        . "<button type=\"submit\">Open</button></form></body></html>";
    exit;
}
function cleanup_cookie_jars($ttl) {
    foreach (glob(sys_get_temp_dir() . '/igw_*.txt') ?: [] as $file) {
        if (is_file($file) && time() - (int) @filemtime($file) > $ttl) {
            @unlink($file);
        }
    }
}

$path = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH);
$action = $_GET['action'] ?? (strpos((string) $path, 'browse') !== false ? 'browse' : 'fetch');
if ($action === 'health') {
    $obj = ['ok' => true];
    if (token_ok(header_token())) {
        $obj['remote_addr'] = $_SERVER['REMOTE_ADDR'] ?? '';
    }
    send_json(200, $obj);
}

try {
    if ($action === 'dns') {
        // Header token only: a query-string token would land in access logs.
        if (!ip_allowed() || !token_ok(header_token())) {
            send_json(401, ['error' => 'bad token']);
        }
        $h = $_GET['host'] ?? '';
        $ips = $h !== '' ? resolve_host($h) : null;
        send_json(200, ['host' => $h, 'ips' => $ips ?? [],
                        'public' => $ips !== null]);
    }
    if ($action === 'fetch') {
        $p = json_decode(file_get_contents('php://input'), true);
        if (!is_array($p)) $p = [];
        $given = header_token();
        if ($given === '' && isset($p['token']) && is_string($p['token'])) {
            $given = $p['token'];
        }
        if (!ip_allowed() || !token_ok($given)) {
            send_json(401, ['error' => 'bad token']);
        }
        $url = $p['url'] ?? '';
        if (!is_string($url) || $url === '') {
            send_json(400, ['error' => 'missing url']);
        }
        $body = isset($p['body_b64']) ? base64_decode((string) $p['body_b64']) : null;
        [$status, $headers, $data] = do_fetch(
            $url, $p['method'] ?? 'GET', $p['headers'] ?? null, $body,
            min(intval($p['timeout'] ?? 30), 120), null);
        send_json(200, ['status' => $status, 'headers' => $headers,
            'final_url' => $url, 'body_b64' => base64_encode($data)]);
    }

    // browse mode: POST login form first (token never in the URL), then a
    // session cookie. ?action=browse&u=<target url>
    if (!ip_allowed()) send_json(401, ['error' => 'bad token']);
    cleanup_cookie_jars($SESSION_TTL);
    session_name('igw');
    session_set_cookie_params([
        'lifetime' => $SESSION_TTL,
        'path' => '/',
        'secure' => true,
        'httponly' => true,
        'samesite' => 'Lax',
    ]);
    ini_set('session.gc_maxlifetime', (string) $SESSION_TTL);
    session_start();
    if (!empty($_SESSION['ok'])
        && time() > (int) ($_SESSION['expires'] ?? 0)) {
        if (!empty($_SESSION['jar'])) @unlink($_SESSION['jar']);
        $_SESSION = [];
        session_destroy();
        session_start();
    }
    $url = $_GET['target'] ?? $_GET['u'] ?? '';
    if (empty($_SESSION['ok'])) {
        if (($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'POST'
            && isset($_POST['token'])) {
            if (!token_ok($_POST['token'])) {
                login_page($_POST['u'] ?? $url, 'Bad token.');
            }
            session_regenerate_id(true);
            $_SESSION['ok'] = true;
            $_SESSION['expires'] = time() + $SESSION_TTL;
            $_SESSION['jar'] = sys_get_temp_dir() . '/igw_' . session_id() . '.txt';
            $target = $_POST['u'] ?? $url;
            if (is_string($target) && $target !== '') {
                header('Location: ?action=browse&u=' . urlencode($target), true, 303);
                exit;
            }
            $url = '';
        } else {
            login_page(is_string($url) ? $url : '');
        }
    }
    if (!is_string($url) || $url === '') {
        header('Content-Type: text/html; charset=utf-8');
        header('Cache-Control: no-store');
        echo "<!doctype html><html><head><meta charset=\"utf-8\">"
            . "<title>Iran Web Gateway</title></head><body>"
            . "<h1>Iran Web Gateway</h1>"
            . "<form method=\"get\" action=\"\">"
            . "<input type=\"hidden\" name=\"action\" value=\"browse\">"
            . "<label>Target URL <input type=\"url\" name=\"u\" size=\"60\" required></label>"
            . "<button type=\"submit\">Open</button></form></body></html>";
        exit;
    }
    $fwd = [];
    if (!empty($_SERVER['CONTENT_TYPE'])) $fwd['Content-Type'] = $_SERVER['CONTENT_TYPE'];
    $body = file_get_contents('php://input');
    [$status, $headers, $data] = do_fetch($url, $_SERVER['REQUEST_METHOD'],
        $fwd, $body !== '' ? $body : null, 30, $_SESSION['jar'] ?? null);
    $ctype = $headers['content-type'][0] ?? 'application/octet-stream';
    if (strpos($ctype, 'text/html') !== false || strpos($ctype, 'text/css') !== false) {
        $data = preg_replace_callback(
            '/\b(href|src|action)=(["\'])([^"\']+)\2/i',
            function ($m) use ($url) {
                if (preg_match('/^(#|javascript:|data:|mailto:|tel:)/', $m[3])) return $m[0];
                $abs = resolve_url($url, $m[3]);
                return $m[1] . '=' . $m[2] . '?action=browse&u='
                    . urlencode($abs) . $m[2];
            }, $data);
        $data = preg_replace_callback(
            '/url\((["\']?)([^)"\']+)\1\)/i',
            function ($m) use ($url) {
                if (preg_match('/^(#|data:)/', $m[2])) return $m[0];
                return 'url(' . $m[1] . '?action=browse&u='
                    . urlencode(resolve_url($url, $m[2])) . $m[1] . ')';
            }, $data);
    }
    http_response_code($status);
    foreach ($headers as $k => $vals) {
        if (in_array($k, ['content-length', 'content-encoding', 'transfer-encoding',
                'set-cookie', 'content-security-policy', 'x-frame-options',
                'strict-transport-security', 'content-type'], true)) continue;
        foreach ($vals as $v) {
            if ($k === 'location') {
                $v = '?action=browse&u=' . urlencode(resolve_url($url, $v));
            }
            header("$k: $v", false);
        }
    }
    header("Content-Type: $ctype");
    echo $data;
} catch (Exception $e) {
    send_json(502, ['error' => $e->getMessage()]);
}
