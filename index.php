<?php
// ============================================================
// UTS KRIPTOGRAFI — Super App Terpadu
// Nama   : Muhammad Farhan Fauzi
// NIM    : 231220108
// Kelas  : TI-31
// Prodi  : Teknik Informatika
// Kampus : Universitas Muhammadiyah Pontianak
// Matkul : Kriptografi
// ============================================================

// ──────────────────────────────────────────────
// HELPER: Cari openssl.cnf secara otomatis
// ──────────────────────────────────────────────
function find_openssl_config(): ?string {
    $env = getenv('OPENSSL_CONF');
    if ($env && file_exists($env)) return $env;

    $drives  = ['C', 'D', 'E'];
    $targets = ['openssl.cnf', 'openssl.cfg'];
    foreach ($drives as $drive) {
        $paths = [
            "$drive:/laragon/bin/php/php-8.1.10-Win32-vs16-x64/extras/ssl",
            "$drive:/laragon/bin/php/php-8.2.0-Win32-vs16-x64/extras/ssl",
            "$drive:/laragon/etc/ssl",
            "$drive:/xampp/apache/conf",
            "$drive:/xampp/php/extras/ssl",
            "$drive:/Program Files/OpenSSL-Win64/bin",
        ];
        foreach ($paths as $path) {
            foreach ($targets as $file) {
                $full = "$path/$file";
                if (file_exists($full)) return $full;
            }
        }
    }
    $iniDir = dirname(php_ini_loaded_file());
    foreach ($targets as $file) {
        $full = "$iniDir/extras/ssl/$file";
        if (file_exists($full)) return $full;
    }
    return null;
}

// ──────────────────────────────────────────────
// FUNGSI 1 — Caesar Cipher
// ──────────────────────────────────────────────
function caesar_cipher(string $text, int $key, bool $is_encrypt): string {
    $result = '';
    $shift  = $is_encrypt ? $key % 26 : (26 - ($key % 26)) % 26;
    for ($i = 0; $i < strlen($text); $i++) {
        $c = $text[$i];
        if (ctype_alpha($c)) {
            $base   = ctype_upper($c) ? ord('A') : ord('a');
            $result .= chr($base + (ord($c) - $base + $shift) % 26);
        } else {
            $result .= $c;
        }
    }
    return $result;
}

// ──────────────────────────────────────────────
// FUNGSI 2 — XOR Cipher (Bin2Hex)
// ──────────────────────────────────────────────
function xor_cipher_encrypt(string $text, string $key): string {
    if (empty($key)) return '';
    $raw = '';
    for ($i = 0; $i < strlen($text); $i++) {
        $raw .= chr(ord($text[$i]) ^ ord($key[$i % strlen($key)]));
    }
    return bin2hex($raw);
}

function xor_cipher_decrypt(string $hexCipher, string $key): string|false {
    if (!ctype_xdigit($hexCipher) || strlen($hexCipher) % 2 !== 0) return false;
    if (empty($key)) return false;
    $raw    = hex2bin($hexCipher);
    $result = '';
    for ($i = 0; $i < strlen($raw); $i++) {
        $result .= chr(ord($raw[$i]) ^ ord($key[$i % strlen($key)]));
    }
    return $result;
}

// ──────────────────────────────────────────────
// FUNGSI 3 — SHA-256 Hashing
// ──────────────────────────────────────────────
function sha256_hash(string $text): string {
    return hash('sha256', $text);
}

// ──────────────────────────────────────────────
// FUNGSI 4 — RSA Generator & Encrypt
// ──────────────────────────────────────────────
function rsa_generate_keys(): array {
    $configPath = find_openssl_config();
    $config = [
        "digest_alg"       => "sha256",
        "private_key_bits" => 2048,
        "private_key_type" => OPENSSL_KEYTYPE_RSA,
    ];
    if ($configPath) $config["config"] = $configPath;

    $res = @openssl_pkey_new($config);
    if (!$res) {
        putenv('OPENSSL_CONF=');
        $res = @openssl_pkey_new($config);
    }
    if (!$res) {
        $errs = [];
        while ($e = openssl_error_string()) $errs[] = $e;
        return ['error' => 'Gagal generate key: ' . implode(' | ', $errs)];
    }
    openssl_pkey_export($res, $private_key, null, $config);
    $details = openssl_pkey_get_details($res);
    return ['public' => $details['key'], 'private' => $private_key];
}

function rsa_encrypt(string $data, string $public_key_pem): array {
    $pub = openssl_pkey_get_public(trim($public_key_pem));
    if (!$pub) return ['error' => 'Public Key tidak valid.'];
    $encrypted = '';
    $ok = openssl_public_encrypt($data, $encrypted, $pub, OPENSSL_PKCS1_OAEP_PADDING);
    if (!$ok) {
        $errs = [];
        while ($e = openssl_error_string()) $errs[] = $e;
        return ['error' => 'Enkripsi gagal: ' . implode(' | ', $errs)];
    }
    return ['cipher' => base64_encode($encrypted)];
}

function rsa_decrypt(string $b64Cipher, string $private_key_pem): array {
    $priv = openssl_pkey_get_private(trim($private_key_pem));
    if (!$priv) return ['error' => 'Private Key tidak valid.'];
    $decoded = base64_decode($b64Cipher, true);
    if (!$decoded) return ['error' => 'Format cipher bukan Base64 yang valid.'];
    $decrypted = '';
    $ok = openssl_private_decrypt($decoded, $decrypted, $priv, OPENSSL_PKCS1_OAEP_PADDING);
    if (!$ok) {
        $errs = [];
        while ($e = openssl_error_string()) $errs[] = $e;
        return ['error' => 'Dekripsi gagal: ' . implode(' | ', $errs)];
    }
    return ['plain' => $decrypted];
}

// ──────────────────────────────────────────────
// FUNGSI 5 — Digital Signature (Sign & Verify)
// ──────────────────────────────────────────────
function ds_sign(string $data, string $private_key_pem): array {
    $key = openssl_pkey_get_private(trim($private_key_pem));
    if (!$key) return ['error' => 'Private Key tidak valid. Pastikan format PEM lengkap.'];
    $sig = '';
    $ok  = openssl_sign($data, $sig, $key, OPENSSL_ALGO_SHA256);
    if (!$ok) {
        $errs = [];
        while ($e = openssl_error_string()) $errs[] = $e;
        return ['error' => 'Sign gagal: ' . implode(' | ', $errs)];
    }
    return ['signature' => base64_encode($sig)];
}

function ds_verify(string $data, string $b64Sig, string $public_key_pem): string {
    $pub = openssl_pkey_get_public(trim($public_key_pem));
    if (!$pub) return 'error:Public Key tidak valid.';
    $sig = base64_decode($b64Sig, true);
    if (!$sig) return 'error:Format Signature bukan Base64 yang valid.';
    $status = openssl_verify($data, $sig, $pub, OPENSSL_ALGO_SHA256);
    if ($status === 1)  return 'valid';
    if ($status === 0)  return 'invalid';
    $errs = [];
    while ($e = openssl_error_string()) $errs[] = $e;
    return 'error:' . implode(' | ', $errs);
}

// ──────────────────────────────────────────────
// ROUTING (switch-case)
// ──────────────────────────────────────────────
$tool   = $_GET['tool']   ?? 'caesar';
$result = null;
$error  = null;

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $action = $_POST['action'] ?? '';

    switch ($action) {

        // ── Caesar ──
        case 'caesar_encrypt':
        case 'caesar_decrypt': {
            $msg = $_POST['caesar_text'] ?? '';
            $key = (int)($_POST['caesar_key'] ?? 3);
            if (empty(trim($msg))) { $error = 'Pesan tidak boleh kosong.'; break; }
            if ($key < 1 || $key > 25) { $error = 'Kunci harus antara 1–25.'; break; }
            $result = caesar_cipher($msg, $key, $action === 'caesar_encrypt');
            break;
        }

        // ── XOR ──
        case 'xor_encrypt': {
            $msg = $_POST['xor_text'] ?? '';
            $key = $_POST['xor_key']  ?? '';
            if (empty(trim($msg))) { $error = 'Pesan tidak boleh kosong.'; break; }
            if (empty(trim($key))) { $error = 'Kunci tidak boleh kosong.'; break; }
            $result = xor_cipher_encrypt($msg, $key);
            break;
        }
        case 'xor_decrypt': {
            $msg = trim($_POST['xor_text'] ?? '');
            $key = $_POST['xor_key']  ?? '';
            if (empty($msg)) { $error = 'Hex cipher tidak boleh kosong.'; break; }
            if (empty(trim($key))) { $error = 'Kunci tidak boleh kosong.'; break; }
            $dec = xor_cipher_decrypt($msg, $key);
            if ($dec === false) { $error = 'Format tidak valid. Masukkan hex string (huruf 0-9, a-f).'; break; }
            $result = $dec;
            break;
        }

        // ── SHA-256 ──
        case 'sha256': {
            $msg = $_POST['sha_text'] ?? '';
            if (empty(trim($msg))) { $error = 'Teks tidak boleh kosong.'; break; }
            $result = sha256_hash($msg);
            break;
        }

        // ── RSA ──
        case 'rsa_generate': {
            $keys = rsa_generate_keys();
            if (isset($keys['error'])) { $error = $keys['error']; break; }
            $result = json_encode($keys);
            break;
        }
        case 'rsa_encrypt': {
            $msg = $_POST['rsa_text']   ?? '';
            $pub = $_POST['rsa_pubkey'] ?? '';
            if (empty(trim($msg))) { $error = 'Pesan tidak boleh kosong.'; break; }
            if (empty(trim($pub))) { $error = 'Public Key tidak boleh kosong.'; break; }
            $enc = rsa_encrypt($msg, $pub);
            if (isset($enc['error'])) { $error = $enc['error']; break; }
            $result = $enc['cipher'];
            break;
        }
        case 'rsa_decrypt': {
            $cipher = trim($_POST['rsa_cipher']  ?? '');
            $priv   = $_POST['rsa_privkey'] ?? '';
            if (empty($cipher)) { $error = 'Cipher tidak boleh kosong.'; break; }
            if (empty(trim($priv))) { $error = 'Private Key tidak boleh kosong.'; break; }
            $dec = rsa_decrypt($cipher, $priv);
            if (isset($dec['error'])) { $error = $dec['error']; break; }
            $result = $dec['plain'];
            break;
        }

        // ── Digital Signature ──
        case 'ds_generate': {
            $keys = rsa_generate_keys();
            if (isset($keys['error'])) { $error = $keys['error']; break; }
            $result = json_encode($keys);
            break;
        }
        case 'ds_sign': {
            $doc  = $_POST['ds_document']   ?? '';
            $priv = $_POST['ds_privkey']    ?? '';
            if (empty(trim($doc)))  { $error = 'Dokumen tidak boleh kosong.'; break; }
            if (empty(trim($priv))) { $error = 'Private Key tidak boleh kosong.'; break; }
            $sig = ds_sign($doc, $priv);
            if (isset($sig['error'])) { $error = $sig['error']; break; }
            $result = $sig['signature'];
            break;
        }
        case 'ds_verify': {
            $doc  = $_POST['ds_document'] ?? '';
            $sig  = trim($_POST['ds_signature'] ?? '');
            $pub  = $_POST['ds_pubkey']   ?? '';
            if (empty(trim($doc))) { $error = 'Dokumen tidak boleh kosong.'; break; }
            if (empty($sig))       { $error = 'Signature tidak boleh kosong.'; break; }
            if (empty(trim($pub))) { $error = 'Public Key tidak boleh kosong.'; break; }
            $verif = ds_verify($doc, $sig, $pub);
            $result = $verif;
            break;
        }
    }
}

// Decode json result for RSA key display
$rsaKeys = null;
$dsKeys  = null;
if ($result && in_array($_POST['action'] ?? '', ['rsa_generate'])) {
    $decoded = json_decode($result, true);
    if ($decoded) $rsaKeys = $decoded;
}
if ($result && in_array($_POST['action'] ?? '', ['ds_generate'])) {
    $decoded = json_decode($result, true);
    if ($decoded) $dsKeys = $decoded;
}

// Helper: persist POST values
function v(string $key, string $default = ''): string {
    return htmlspecialchars($_POST[$key] ?? $default);
}
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>KriptoLab — Super App Kriptografi</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=DM+Mono:wght@400;500&family=Outfit:wght@300;400;500;600;700;800&display=swap" rel="stylesheet">
<style>
/* ═══════════════════════════════════════════
   ROOT — Dark Monochrome + White Accent
   (inspired by reference design)
═══════════════════════════════════════════ */
:root {
    --bg:         #111111;
    --surface:    #191919;
    --panel:      #1f1f1f;
    --border:     rgba(255,255,255,0.07);
    --border-hi:  rgba(255,255,255,0.15);
    --white:      #f4f4f4;
    --white-dim:  #888888;
    --muted:      #444444;
    --accent:     #ffffff;
    --accent-glow:rgba(255,255,255,0.08);
    --green:      #22c55e;
    --red:        #ef4444;
    --amber:      #f59e0b;
    --error-bg:   rgba(239,68,68,0.07);
    --error-bdr:  rgba(239,68,68,0.3);
    --success-bg: rgba(34,197,94,0.07);
    --success-bdr:rgba(34,197,94,0.3);
}

*, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
html { scroll-behavior: smooth; }

body {
    font-family: 'Outfit', sans-serif;
    background: var(--bg);
    color: var(--white);
    min-height: 100vh;
    overflow-x: hidden;
}

/* ── Grain overlay ── */
body::before {
    content: '';
    position: fixed; inset: 0;
    background-image: url("data:image/svg+xml,%3Csvg viewBox='0 0 256 256' xmlns='http://www.w3.org/2000/svg'%3E%3Cfilter id='n'%3E%3CfeTurbulence type='fractalNoise' baseFrequency='0.9' numOctaves='4' stitchTiles='stitch'/%3E%3C/filter%3E%3Crect width='100%25' height='100%25' filter='url(%23n)' opacity='0.04'/%3E%3C/svg%3E");
    background-size: 256px 256px;
    pointer-events: none;
    z-index: 0;
    opacity: 0.5;
}

/* ── Radial glow top ── */
body::after {
    content: '';
    position: fixed;
    top: -300px; left: 50%;
    transform: translateX(-50%);
    width: 900px; height: 600px;
    background: radial-gradient(ellipse, rgba(255,255,255,0.04) 0%, transparent 65%);
    pointer-events: none;
    z-index: 0;
}

/* ── Sidebar Nav ── */
.sidebar {
    position: fixed;
    top: 0; left: 0;
    width: 72px;
    height: 100vh;
    background: var(--surface);
    border-right: 1px solid var(--border);
    display: flex;
    flex-direction: column;
    align-items: center;
    padding: 24px 0;
    z-index: 100;
    gap: 6px;
}

.logo-mark {
    width: 40px; height: 40px;
    border: 1px solid var(--border-hi);
    border-radius: 10px;
    display: flex;
    align-items: center;
    justify-content: center;
    font-family: 'DM Mono', monospace;
    font-size: 13px;
    font-weight: 500;
    color: var(--white);
    letter-spacing: -.02em;
    margin-bottom: 20px;
    background: var(--panel);
}

.nav-divider { width: 28px; height: 1px; background: var(--border); margin: 8px 0; }

.nav-item {
    width: 44px; height: 44px;
    border-radius: 10px;
    display: flex;
    align-items: center;
    justify-content: center;
    cursor: pointer;
    color: var(--white-dim);
    text-decoration: none;
    font-size: 18px;
    transition: all .2s ease;
    border: 1px solid transparent;
    position: relative;
}
.nav-item:hover {
    color: var(--white);
    background: var(--panel);
    border-color: var(--border);
}
.nav-item.active {
    color: var(--white);
    background: var(--accent-glow);
    border-color: var(--border-hi);
    box-shadow: 0 0 20px rgba(255,255,255,0.04);
}

/* Tooltip */
.nav-item::after {
    content: attr(data-tip);
    position: absolute;
    left: calc(100% + 14px);
    top: 50%;
    transform: translateY(-50%);
    background: var(--panel);
    border: 1px solid var(--border-hi);
    color: var(--white);
    font-family: 'DM Mono', monospace;
    font-size: 10px;
    letter-spacing: .1em;
    white-space: nowrap;
    padding: 5px 12px;
    border-radius: 6px;
    opacity: 0;
    pointer-events: none;
    transition: opacity .15s;
}
.nav-item:hover::after { opacity: 1; }

.nav-spacer { flex: 1; }

/* ── Main content ── */
.main {
    margin-left: 72px;
    min-height: 100vh;
    position: relative;
    z-index: 1;
}

/* ── Top bar ── */
.topbar {
    height: 64px;
    border-bottom: 1px solid var(--border);
    display: flex;
    align-items: center;
    padding: 0 40px;
    gap: 14px;
    position: sticky;
    top: 0;
    background: rgba(17,17,17,0.85);
    backdrop-filter: blur(20px);
    -webkit-backdrop-filter: blur(20px);
    z-index: 50;
}

.topbar-title {
    font-size: 13px;
    font-weight: 500;
    color: var(--white-dim);
    font-family: 'DM Mono', monospace;
    letter-spacing: .1em;
}

.topbar-sep { color: var(--muted); }

.topbar-current {
    font-size: 13px;
    font-weight: 500;
    color: var(--white);
    font-family: 'DM Mono', monospace;
    letter-spacing: .1em;
}

.topbar-spacer { flex: 1; }

.status-badge {
    display: flex;
    align-items: center;
    gap: 7px;
    font-family: 'DM Mono', monospace;
    font-size: 10px;
    color: var(--white-dim);
    letter-spacing: .1em;
    border: 1px solid var(--border);
    padding: 5px 14px;
    border-radius: 999px;
    background: var(--panel);
}
.status-dot {
    width: 6px; height: 6px;
    border-radius: 50%;
    background: var(--green);
    box-shadow: 0 0 6px var(--green);
    animation: blink 2.5s ease-in-out infinite;
}
@keyframes blink { 0%,100%{opacity:1} 50%{opacity:.3} }

/* ── Page content ── */
.content {
    max-width: 900px;
    margin: 0 auto;
    padding: 52px 40px 80px;
}

/* ── Page Header ── */
.page-header {
    margin-bottom: 52px;
    animation: slideDown .5s ease both;
}

.page-num {
    font-family: 'DM Mono', monospace;
    font-size: 10px;
    color: var(--muted);
    letter-spacing: .2em;
    margin-bottom: 16px;
}

.page-title {
    font-size: clamp(2rem, 4vw, 3.2rem);
    font-weight: 800;
    line-height: 1.1;
    letter-spacing: -.03em;
    color: var(--white);
    margin-bottom: 14px;
}

.page-desc {
    font-size: .93rem;
    color: var(--white-dim);
    font-weight: 300;
    line-height: 1.7;
    max-width: 460px;
}

.title-line {
    width: 48px; height: 2px;
    background: var(--white-dim);
    margin: 20px 0 0;
    border-radius: 99px;
}

/* ── Cards ── */
.card {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 16px;
    padding: 32px;
    margin-bottom: 20px;
    position: relative;
    overflow: hidden;
    animation: fadeUp .5s ease both;
}

.card::before {
    content: '';
    position: absolute;
    top: 0; left: 0; right: 0;
    height: 1px;
    background: linear-gradient(90deg, transparent 10%, var(--border-hi) 50%, transparent 90%);
}

.card-num {
    font-family: 'DM Mono', monospace;
    font-size: 9px;
    letter-spacing: .2em;
    color: var(--muted);
    margin-bottom: 18px;
    display: flex;
    align-items: center;
    gap: 10px;
}
.card-num::before {
    content: '';
    width: 16px; height: 1px;
    background: var(--muted);
}

.card-title {
    font-size: 1rem;
    font-weight: 700;
    color: var(--white);
    margin-bottom: 24px;
    letter-spacing: -.01em;
}

/* ── Form elements ── */
.field { margin-bottom: 20px; }

.field-label {
    display: block;
    font-size: .72rem;
    font-weight: 600;
    color: var(--white-dim);
    letter-spacing: .1em;
    text-transform: uppercase;
    margin-bottom: 8px;
}

textarea,
input[type="text"],
input[type="number"],
select {
    width: 100%;
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 10px;
    color: var(--white);
    font-family: 'DM Mono', monospace;
    font-size: .83rem;
    padding: 13px 16px;
    outline: none;
    transition: border-color .2s, box-shadow .2s;
    -moz-appearance: textfield;
    appearance: textfield;
}
textarea { min-height: 108px; resize: vertical; line-height: 1.7; }
textarea:focus, input:focus, select:focus {
    border-color: var(--border-hi);
    box-shadow: 0 0 0 3px var(--accent-glow);
}
textarea::placeholder, input::placeholder { color: var(--muted); }
select { cursor: pointer; appearance: none; background-image: url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='14' height='8' viewBox='0 0 14 8'%3E%3Cpath d='M1 1l6 6 6-6' stroke='%23666' stroke-width='1.5' fill='none' stroke-linecap='round'/%3E%3C/svg%3E"); background-repeat: no-repeat; background-position: right 14px center; }
input[type="number"]::-webkit-outer-spin-button,
input[type="number"]::-webkit-inner-spin-button { -webkit-appearance: none; }

.row-2 { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; }

/* ── Buttons ── */
.btn-row {
    display: flex;
    gap: 12px;
    flex-wrap: wrap;
    margin-top: 4px;
}

.btn {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: 8px;
    padding: 12px 28px;
    border-radius: 10px;
    font-family: 'Outfit', sans-serif;
    font-size: .875rem;
    font-weight: 600;
    cursor: pointer;
    border: none;
    transition: all .2s ease;
    letter-spacing: .03em;
    white-space: nowrap;
}

.btn-primary {
    background: var(--white);
    color: var(--bg);
}
.btn-primary:hover {
    background: #e0e0e0;
    transform: translateY(-1px);
    box-shadow: 0 4px 20px rgba(255,255,255,0.12);
}

.btn-ghost {
    background: transparent;
    color: var(--white);
    border: 1px solid var(--border-hi);
}
.btn-ghost:hover {
    background: var(--accent-glow);
    border-color: var(--white-dim);
}

.btn-danger {
    background: transparent;
    color: var(--red);
    border: 1px solid rgba(239,68,68,0.3);
}
.btn-danger:hover { background: rgba(239,68,68,0.08); }

.btn:active { transform: scale(.97); }

/* ── Result box ── */
.result-wrap {
    margin-top: 24px;
    padding-top: 24px;
    border-top: 1px solid var(--border);
}

.result-header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    margin-bottom: 10px;
}

.result-tag {
    font-family: 'DM Mono', monospace;
    font-size: 9px;
    letter-spacing: .15em;
    color: var(--white-dim);
    text-transform: uppercase;
}

.result-copy {
    background: transparent;
    border: 1px solid var(--border);
    color: var(--muted);
    font-family: 'DM Mono', monospace;
    font-size: .68rem;
    letter-spacing: .1em;
    padding: 5px 14px;
    border-radius: 6px;
    cursor: pointer;
    transition: all .2s;
}
.result-copy:hover { border-color: var(--border-hi); color: var(--white); }

.result-box {
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 16px 18px;
    font-family: 'DM Mono', monospace;
    font-size: .82rem;
    line-height: 1.8;
    word-break: break-all;
    white-space: pre-wrap;
    color: var(--white);
    min-height: 56px;
}

.result-box.valid-sig {
    border-color: var(--success-bdr);
    background: var(--success-bg);
    color: var(--green);
    font-family: 'Outfit', sans-serif;
    font-size: .95rem;
    font-weight: 600;
}
.result-box.invalid-sig {
    border-color: var(--error-bdr);
    background: var(--error-bg);
    color: var(--red);
    font-family: 'Outfit', sans-serif;
    font-size: .95rem;
    font-weight: 600;
}

/* Key display (RSA) */
.key-display-row {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 16px;
    margin-top: 20px;
}
.key-block { }
.key-block-label {
    font-family: 'DM Mono', monospace;
    font-size: 9px;
    letter-spacing: .15em;
    color: var(--white-dim);
    text-transform: uppercase;
    margin-bottom: 6px;
    display: flex;
    align-items: center;
    justify-content: space-between;
}
.key-textarea {
    width: 100%;
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 10px;
    color: var(--white-dim);
    font-family: 'DM Mono', monospace;
    font-size: .72rem;
    padding: 12px 14px;
    height: 160px;
    resize: vertical;
    line-height: 1.6;
}

/* ── Alert ── */
.alert {
    display: flex;
    align-items: flex-start;
    gap: 10px;
    padding: 13px 16px;
    border-radius: 10px;
    font-size: .83rem;
    font-family: 'DM Mono', monospace;
    margin-bottom: 20px;
    line-height: 1.6;
}
.alert-error {
    background: var(--error-bg);
    border: 1px solid var(--error-bdr);
    color: var(--red);
}

/* ── Identity card ── */
.identity-card {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 16px;
    padding: 28px 32px;
    margin-top: 20px;
    display: flex;
    align-items: center;
    gap: 24px;
    position: relative;
    overflow: hidden;
}
.identity-card::before {
    content: '';
    position: absolute;
    top: 0; left: 0; right: 0;
    height: 1px;
    background: linear-gradient(90deg, transparent 10%, var(--border-hi) 50%, transparent 90%);
}
.id-avatar {
    width: 52px; height: 52px;
    border-radius: 14px;
    background: var(--panel);
    border: 1px solid var(--border-hi);
    display: flex;
    align-items: center;
    justify-content: center;
    font-size: 1.5rem;
    flex-shrink: 0;
}
.id-info { flex: 1; }
.id-name {
    font-size: .97rem;
    font-weight: 700;
    margin-bottom: 10px;
    color: var(--white);
}
.id-sep { height: 1px; background: var(--border); margin-bottom: 10px; }
.id-detail {
    font-family: 'DM Mono', monospace;
    font-size: .69rem;
    color: var(--white-dim);
    line-height: 1.95;
    column-count: 2;
    column-gap: 24px;
}
.id-detail span { color: var(--white); }

/* ── Tabs for RSA/DS subtools ── */
.tabs {
    display: flex;
    gap: 4px;
    margin-bottom: 28px;
    background: var(--panel);
    padding: 4px;
    border-radius: 10px;
    border: 1px solid var(--border);
}
.tab {
    flex: 1;
    padding: 9px 16px;
    border-radius: 7px;
    font-size: .8rem;
    font-weight: 600;
    cursor: pointer;
    text-align: center;
    border: none;
    background: transparent;
    color: var(--white-dim);
    transition: all .2s;
    font-family: 'Outfit', sans-serif;
    letter-spacing: .02em;
}
.tab.active {
    background: var(--surface);
    color: var(--white);
    border: 1px solid var(--border);
    box-shadow: 0 1px 6px rgba(0,0,0,0.3);
}
.tab:hover:not(.active) { color: var(--white); }

.tab-panel { display: none; }
.tab-panel.active { display: block; animation: fadeUp .3s ease both; }

/* ── Tool selector (mobile) ── */
.tool-select-wrap {
    display: none;
    padding: 16px 20px;
    border-bottom: 1px solid var(--border);
    background: var(--surface);
}
.tool-select-wrap select { margin: 0; }

/* ── Animations ── */
@keyframes slideDown {
    from { opacity:0; transform: translateY(-20px); }
    to   { opacity:1; transform: translateY(0); }
}
@keyframes fadeUp {
    from { opacity:0; transform: translateY(20px); }
    to   { opacity:1; transform: translateY(0); }
}

/* ── Responsive ── */
@media (max-width: 768px) {
    .sidebar { display: none; }
    .main { margin-left: 0; }
    .topbar { padding: 0 20px; }
    .content { padding: 32px 20px 60px; }
    .row-2 { grid-template-columns: 1fr; }
    .key-display-row { grid-template-columns: 1fr; }
    .tool-select-wrap { display: block; }
    .id-detail { column-count: 1; }
}
</style>
</head>
<body>
<?php
// SVG icons for each tool (inline, inherits currentColor)
$svgIcons = [
    'caesar' => '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="M3 12a9 9 0 1 0 9-9 9.75 9.75 0 0 0-6.74 2.74L3 8"/><path d="M3 3v5h5"/></svg>',
    'xor'    => '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><line x1="12" y1="3" x2="12" y2="21"/><line x1="3" y1="12" x2="21" y2="12"/></svg>',
    'sha256' => '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="M4 7h16M4 12h16M4 17h10"/><circle cx="19" cy="17" r="2"/></svg>',
    'rsa'    => '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="M21 2l-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0 3 3L22 7l-3-3m-3.5 3.5L19 4"/></svg>',
    'sign'   => '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="M12 20h9"/><path d="M16.5 3.5a2.121 2.121 0 0 1 3 3L7 19l-4 1 1-4L16.5 3.5z"/></svg>',
];
$tools = [
    'caesar' => ['icon' => $svgIcons['caesar'], 'label' => 'Caesar'],
    'xor'    => ['icon' => $svgIcons['xor'],    'label' => 'XOR'],
    'sha256' => ['icon' => $svgIcons['sha256'],  'label' => 'SHA-256'],
    'rsa'    => ['icon' => $svgIcons['rsa'],     'label' => 'RSA'],
    'sign'   => ['icon' => $svgIcons['sign'],    'label' => 'Sign'],
];
$toolNames = [
    'caesar' => 'Caesar Cipher',
    'xor'    => 'XOR Cipher',
    'sha256' => 'SHA-256 Hash',
    'rsa'    => 'RSA Encrypt',
    'sign'   => 'Digital Signature',
];
?>

<!-- ── Sidebar ── -->
<nav class="sidebar">
    <div class="logo-mark">KL</div>
    <div class="nav-divider"></div>
    <?php foreach ($tools as $slug => $info): ?>
    <a href="?tool=<?= $slug ?>"
       class="nav-item <?= $tool === $slug ? 'active' : '' ?>"
       data-tip="<?= $toolNames[$slug] ?>">
        <?= $info['icon'] ?>
    </a>
    <?php endforeach; ?>
    <div class="nav-spacer"></div>
</nav>

<!-- ── Main ── -->
<main class="main">

    <!-- Top bar -->
    <div class="topbar">
        <span class="topbar-title">KRIPTOLAB</span>
        <span class="topbar-sep">/</span>
        <span class="topbar-current"><?= strtoupper($toolNames[$tool] ?? '') ?></span>
        <div class="topbar-spacer"></div>
        <div class="status-badge">
            <span class="status-dot"></span>
            SISTEM AKTIF
        </div>
    </div>

    <!-- Mobile tool selector -->
    <div class="tool-select-wrap">
        <select onchange="location.href='?tool='+this.value">
            <?php foreach ($toolNames as $slug => $name): ?>
            <option value="<?= $slug ?>" <?= $tool === $slug ? 'selected' : '' ?>><?= $name ?></option>
            <?php endforeach; ?>
        </select>
    </div>

    <div class="content">

<!-- ══════════════════════════════════════════════
     TOOL 1 — CAESAR CIPHER
══════════════════════════════════════════════ -->
<?php if ($tool === 'caesar'): ?>
<div class="page-header">
    <div class="page-num">01 — ENKRIPSI KLASIK</div>
    <h1 class="page-title">Caesar Cipher</h1>
    <p class="page-desc">Enkripsi dan dekripsi teks menggunakan pergeseran alfabet Caesar klasik dengan kunci bilangan bulat 1–25.</p>
    <div class="title-line"></div>
</div>

<form method="POST" action="?tool=caesar">
<input type="hidden" name="action" id="caesar_action" value="caesar_encrypt">

<div class="card">
    <div class="card-num">KONFIGURASI</div>
    <?php if ($error): ?>
    <div class="alert alert-error"><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="flex-shrink:0;margin-top:1px"><path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg> <?= htmlspecialchars($error) ?></div>
    <?php endif; ?>
    <div class="field">
        <label class="field-label">Teks Input</label>
        <textarea name="caesar_text" placeholder="Ketik plaintext atau ciphertext di sini..."><?= v('caesar_text') ?></textarea>
    </div>
    <div class="row-2">
        <div class="field">
            <label class="field-label">Kunci Pergeseran (1–25)</label>
            <input type="number" name="caesar_key" value="<?= v('caesar_key', '3') ?>" min="1" max="25" placeholder="3">
        </div>
        <div></div>
    </div>
    <div class="btn-row">
        <button type="submit" class="btn btn-primary"
            onclick="document.getElementById('caesar_action').value='caesar_encrypt'">
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><line x1="12" y1="19" x2="12" y2="5"/><polyline points="5 12 12 5 19 12"/></svg> Enkripsi
        </button>
        <button type="submit" class="btn btn-ghost"
            onclick="document.getElementById('caesar_action').value='caesar_decrypt'">
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><line x1="12" y1="5" x2="12" y2="19"/><polyline points="19 12 12 19 5 12"/></svg> Dekripsi
        </button>
    </div>
</div>
</form>

<?php if ($result !== null && !$error): ?>
<div class="card" style="animation-delay:.1s">
    <div class="result-wrap" style="margin:0;padding:0;border:none">
        <div class="result-header">
            <span class="result-tag">
                <?= ($_POST['action'] === 'caesar_encrypt') ? 'HASIL ENKRIPSI' : 'HASIL DEKRIPSI' ?>
                — CAESAR / SHIFT <?= htmlspecialchars($_POST['caesar_key'] ?? '3') ?>
            </span>
            <button class="result-copy" onclick="copyText('res_main')"><svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="13" height="13" rx="2" ry="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg> Salin</button>
        </div>
        <div class="result-box" id="res_main"><?= htmlspecialchars($result) ?></div>
    </div>
</div>
<?php endif; ?>

<!-- ══════════════════════════════════════════════
     TOOL 2 — XOR CIPHER
══════════════════════════════════════════════ -->
<?php elseif ($tool === 'xor'): ?>
<div class="page-header">
    <div class="page-num">02 — XOR CIPHER</div>
    <h1 class="page-title">XOR Cipher<br>+ Bin2Hex</h1>
    <p class="page-desc">Enkripsi menggunakan operasi XOR bit-per-bit dengan kunci string. Output ditampilkan dalam format hexadecimal.</p>
    <div class="title-line"></div>
</div>

<form method="POST" action="?tool=xor">
<input type="hidden" name="action" id="xor_action" value="xor_encrypt">

<div class="card">
    <div class="card-num">KONFIGURASI</div>
    <?php if ($error): ?>
    <div class="alert alert-error"><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="flex-shrink:0;margin-top:1px"><path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg> <?= htmlspecialchars($error) ?></div>
    <?php endif; ?>
    <div class="field">
        <label class="field-label">Input Teks / Hex Cipher</label>
        <textarea name="xor_text" placeholder="Plaintext untuk enkripsi, atau hex string untuk dekripsi..."><?= v('xor_text') ?></textarea>
    </div>
    <div class="row-2">
        <div class="field">
            <label class="field-label">Kunci (Key String)</label>
            <input type="text" name="xor_key" value="<?= v('xor_key') ?>" placeholder="Contoh: KUNCI123">
        </div>
        <div></div>
    </div>
    <div class="btn-row">
        <button type="submit" class="btn btn-primary"
            onclick="document.getElementById('xor_action').value='xor_encrypt'">
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><line x1="12" y1="19" x2="12" y2="5"/><polyline points="5 12 12 5 19 12"/></svg> Enkripsi → Hex
        </button>
        <button type="submit" class="btn btn-ghost"
            onclick="document.getElementById('xor_action').value='xor_decrypt'">
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><line x1="12" y1="5" x2="12" y2="19"/><polyline points="19 12 12 19 5 12"/></svg> Dekripsi Hex →
        </button>
    </div>
</div>
</form>

<?php if ($result !== null && !$error): ?>
<div class="card" style="animation-delay:.1s">
    <div class="result-wrap" style="margin:0;padding:0;border:none">
        <div class="result-header">
            <span class="result-tag">
                <?= ($_POST['action'] === 'xor_encrypt') ? 'HASIL ENKRIPSI (HEX)' : 'HASIL DEKRIPSI (PLAINTEXT)' ?>
            </span>
            <button class="result-copy" onclick="copyText('res_main')"><svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="13" height="13" rx="2" ry="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg> Salin</button>
        </div>
        <div class="result-box" id="res_main"><?= htmlspecialchars($result) ?></div>
    </div>
</div>
<?php endif; ?>

<!-- ══════════════════════════════════════════════
     TOOL 3 — SHA-256
══════════════════════════════════════════════ -->
<?php elseif ($tool === 'sha256'): ?>
<div class="page-header">
    <div class="page-num">03 — HASH KRIPTOGRAFI</div>
    <h1 class="page-title">SHA-256<br>Generator</h1>
    <p class="page-desc">Hasilkan hash 256-bit dari sembarang teks. Hash bersifat satu arah — tidak dapat didekripsi.</p>
    <div class="title-line"></div>
</div>

<form method="POST" action="?tool=sha256">
<input type="hidden" name="action" value="sha256">

<div class="card">
    <div class="card-num">INPUT</div>
    <?php if ($error): ?>
    <div class="alert alert-error"><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="flex-shrink:0;margin-top:1px"><path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg> <?= htmlspecialchars($error) ?></div>
    <?php endif; ?>
    <div class="field">
        <label class="field-label">Teks untuk Di-hash</label>
        <textarea name="sha_text" placeholder="Masukkan teks apapun untuk dihasilkan hash SHA-256-nya..."><?= v('sha_text') ?></textarea>
    </div>
    <div class="btn-row">
        <button type="submit" class="btn btn-primary"><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="4" y1="9" x2="20" y2="9"/><line x1="4" y1="15" x2="20" y2="15"/><line x1="10" y1="3" x2="8" y2="21"/><line x1="16" y1="3" x2="14" y2="21"/></svg> Generate Hash</button>
    </div>
</div>
</form>

<?php if ($result !== null && !$error): ?>
<div class="card" style="animation-delay:.1s">
    <div class="result-wrap" style="margin:0;padding:0;border:none">
        <div class="result-header">
            <span class="result-tag">SHA-256 HASH (256-BIT / 64 KARAKTER HEX)</span>
            <button class="result-copy" onclick="copyText('res_main')"><svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="13" height="13" rx="2" ry="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg> Salin</button>
        </div>
        <div class="result-box" id="res_main" style="font-size:.78rem;letter-spacing:.05em"><?= htmlspecialchars($result) ?></div>
    </div>
</div>
<?php endif; ?>

<!-- ══════════════════════════════════════════════
     TOOL 4 — RSA
══════════════════════════════════════════════ -->
<?php elseif ($tool === 'rsa'): ?>
<div class="page-header">
    <div class="page-num">04 — ENKRIPSI ASIMETRIS</div>
    <h1 class="page-title">RSA Generator<br>&amp; Encrypt</h1>
    <p class="page-desc">Generate keypair RSA 2048-bit, enkripsi dengan public key, dan dekripsi dengan private key menggunakan OpenSSL.</p>
    <div class="title-line"></div>
</div>

<?php
$rsaTab = $_GET['rsatab'] ?? 'generate';
?>

<div class="tabs">
    <button class="tab <?= $rsaTab==='generate'?'active':'' ?>" onclick="switchTab(this,'rsa-generate')"><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 2l-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0 3 3L22 7l-3-3m-3.5 3.5L19 4"/></svg> Generate Key</button>
    <button class="tab <?= $rsaTab==='encrypt'?'active':'' ?>"  onclick="switchTab(this,'rsa-encrypt')"><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><line x1="12" y1="19" x2="12" y2="5"/><polyline points="5 12 12 5 19 12"/></svg> Enkripsi</button>
    <button class="tab <?= $rsaTab==='decrypt'?'active':'' ?>"  onclick="switchTab(this,'rsa-decrypt')"><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><line x1="12" y1="5" x2="12" y2="19"/><polyline points="19 12 12 19 5 12"/></svg> Dekripsi</button>
</div>

<!-- Generate -->
<div class="tab-panel <?= $rsaTab==='generate'?'active':'' ?>" id="rsa-generate">
<form method="POST" action="?tool=rsa&rsatab=generate">
<input type="hidden" name="action" value="rsa_generate">
<div class="card">
    <div class="card-num">GENERATE RSA KEYPAIR 2048-BIT</div>
    <?php if ($error && $rsaTab==='generate'): ?>
    <div class="alert alert-error"><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="flex-shrink:0;margin-top:1px"><path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg> <?= htmlspecialchars($error) ?></div>
    <?php endif; ?>
    <p style="font-size:.85rem;color:var(--white-dim);line-height:1.7;margin-bottom:24px">
        Klik tombol di bawah untuk generate pasangan kunci RSA baru. <strong style="color:var(--white)">Private Key</strong> harus disimpan rahasia, <strong style="color:var(--white)">Public Key</strong> boleh dibagikan.
    </p>
    <div class="btn-row">
        <button type="submit" class="btn btn-primary"><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 2l-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0 3 3L22 7l-3-3m-3.5 3.5L19 4"/></svg> Generate Keypair</button>
    </div>
    <?php if ($rsaKeys): ?>
    <div class="key-display-row">
        <div class="key-block">
            <div class="key-block-label">
                PRIVATE KEY <small>(rahasia)</small>
                <button type="button" class="result-copy" onclick="copyText('rsa_priv')">Salin</button>
            </div>
            <textarea class="key-textarea" id="rsa_priv" readonly><?= htmlspecialchars($rsaKeys['private']) ?></textarea>
        </div>
        <div class="key-block">
            <div class="key-block-label">
                PUBLIC KEY <small>(boleh dibagikan)</small>
                <button type="button" class="result-copy" onclick="copyText('rsa_pub')">Salin</button>
            </div>
            <textarea class="key-textarea" id="rsa_pub" readonly><?= htmlspecialchars($rsaKeys['public']) ?></textarea>
        </div>
    </div>
    <?php endif; ?>
</div>
</form>
</div>

<!-- Encrypt -->
<div class="tab-panel <?= $rsaTab==='encrypt'?'active':'' ?>" id="rsa-encrypt">
<form method="POST" action="?tool=rsa&rsatab=encrypt">
<input type="hidden" name="action" value="rsa_encrypt">
<div class="card">
    <div class="card-num">ENKRIPSI DENGAN PUBLIC KEY</div>
    <?php if ($error && $rsaTab==='encrypt'): ?>
    <div class="alert alert-error"><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="flex-shrink:0;margin-top:1px"><path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg> <?= htmlspecialchars($error) ?></div>
    <?php endif; ?>
    <div class="field">
        <label class="field-label">Pesan Plaintext</label>
        <textarea name="rsa_text" placeholder="Masukkan pesan yang akan dienkripsi..."><?= v('rsa_text') ?></textarea>
    </div>
    <div class="field">
        <label class="field-label">Public Key (PEM)</label>
        <textarea name="rsa_pubkey" style="height:130px;font-size:.72rem" placeholder="-----BEGIN PUBLIC KEY-----&#10;...&#10;-----END PUBLIC KEY-----"><?= v('rsa_pubkey') ?></textarea>
    </div>
    <div class="btn-row">
        <button type="submit" class="btn btn-primary"><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><line x1="12" y1="19" x2="12" y2="5"/><polyline points="5 12 12 5 19 12"/></svg> Enkripsi</button>
    </div>
    <?php if ($result !== null && !$error && $rsaTab==='encrypt'): ?>
    <div class="result-wrap">
        <div class="result-header">
            <span class="result-tag">RSA CIPHERTEXT (BASE64)</span>
            <button class="result-copy" onclick="copyText('res_rsa')"><svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="13" height="13" rx="2" ry="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg> Salin</button>
        </div>
        <div class="result-box" id="res_rsa" style="font-size:.72rem"><?= htmlspecialchars($result) ?></div>
    </div>
    <?php endif; ?>
</div>
</form>
</div>

<!-- Decrypt -->
<div class="tab-panel <?= $rsaTab==='decrypt'?'active':'' ?>" id="rsa-decrypt">
<form method="POST" action="?tool=rsa&rsatab=decrypt">
<input type="hidden" name="action" value="rsa_decrypt">
<div class="card">
    <div class="card-num">DEKRIPSI DENGAN PRIVATE KEY</div>
    <?php if ($error && $rsaTab==='decrypt'): ?>
    <div class="alert alert-error"><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="flex-shrink:0;margin-top:1px"><path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg> <?= htmlspecialchars($error) ?></div>
    <?php endif; ?>
    <div class="field">
        <label class="field-label">Ciphertext (Base64)</label>
        <textarea name="rsa_cipher" placeholder="Paste Base64 ciphertext hasil enkripsi..."><?= v('rsa_cipher') ?></textarea>
    </div>
    <div class="field">
        <label class="field-label">Private Key (PEM)</label>
        <textarea name="rsa_privkey" style="height:130px;font-size:.72rem" placeholder="-----BEGIN PRIVATE KEY-----&#10;...&#10;-----END PRIVATE KEY-----"><?= v('rsa_privkey') ?></textarea>
    </div>
    <div class="btn-row">
        <button type="submit" class="btn btn-primary"><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><line x1="12" y1="5" x2="12" y2="19"/><polyline points="19 12 12 19 5 12"/></svg> Dekripsi</button>
    </div>
    <?php if ($result !== null && !$error && $rsaTab==='decrypt'): ?>
    <div class="result-wrap">
        <div class="result-header">
            <span class="result-tag">PLAINTEXT HASIL DEKRIPSI</span>
            <button class="result-copy" onclick="copyText('res_rsa')"><svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="13" height="13" rx="2" ry="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg> Salin</button>
        </div>
        <div class="result-box" id="res_rsa"><?= htmlspecialchars($result) ?></div>
    </div>
    <?php endif; ?>
</div>
</form>
</div>

<!-- ══════════════════════════════════════════════
     TOOL 5 — DIGITAL SIGNATURE
══════════════════════════════════════════════ -->
<?php elseif ($tool === 'sign'): ?>
<div class="page-header">
    <div class="page-num">05 — TANDA TANGAN DIGITAL</div>
    <h1 class="page-title">Digital Signature<br>Sign &amp; Verify</h1>
    <p class="page-desc">Tanda tangani dokumen menggunakan RSA + SHA-256, lalu verifikasi keaslian dan integritas dokumen tersebut.</p>
    <div class="title-line"></div>
</div>

<?php $dsTab = $_GET['dstab'] ?? 'generate'; ?>

<div class="tabs">
    <button class="tab <?= $dsTab==='generate'?'active':'' ?>" onclick="switchTab(this,'ds-generate')"><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 2l-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0 3 3L22 7l-3-3m-3.5 3.5L19 4"/></svg> Generate Key</button>
    <button class="tab <?= $dsTab==='sign'?'active':'' ?>"     onclick="switchTab(this,'ds-sign')"><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 20h9"/><path d="M16.5 3.5a2.121 2.121 0 0 1 3 3L7 19l-4 1 1-4L16.5 3.5z"/></svg> Sign</button>
    <button class="tab <?= $dsTab==='verify'?'active':'' ?>"   onclick="switchTab(this,'ds-verify')"><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"/></svg> Verify</button>
</div>

<!-- Generate -->
<div class="tab-panel <?= $dsTab==='generate'?'active':'' ?>" id="ds-generate">
<form method="POST" action="?tool=sign&dstab=generate">
<input type="hidden" name="action" value="ds_generate">
<div class="card">
    <div class="card-num">GENERATE RSA KEYPAIR UNTUK DIGITAL SIGNATURE</div>
    <?php if ($error && $dsTab==='generate'): ?>
    <div class="alert alert-error"><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="flex-shrink:0;margin-top:1px"><path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg> <?= htmlspecialchars($error) ?></div>
    <?php endif; ?>
    <p style="font-size:.85rem;color:var(--white-dim);line-height:1.7;margin-bottom:24px">
        Generate keypair RSA 2048-bit. Gunakan <strong style="color:var(--white)">Private Key</strong> untuk menandatangani dokumen, dan <strong style="color:var(--white)">Public Key</strong> untuk memverifikasi.
    </p>
    <div class="btn-row">
        <button type="submit" class="btn btn-primary"><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 20h9"/><path d="M16.5 3.5a2.121 2.121 0 0 1 3 3L7 19l-4 1 1-4L16.5 3.5z"/></svg> Generate Keypair</button>
    </div>
    <?php if ($dsKeys): ?>
    <div class="key-display-row">
        <div class="key-block">
            <div class="key-block-label">
                PRIVATE KEY <small>(untuk Sign)</small>
                <button type="button" class="result-copy" onclick="copyText('ds_priv')">Salin</button>
            </div>
            <textarea class="key-textarea" id="ds_priv" readonly><?= htmlspecialchars($dsKeys['private']) ?></textarea>
        </div>
        <div class="key-block">
            <div class="key-block-label">
                PUBLIC KEY <small>(untuk Verify)</small>
                <button type="button" class="result-copy" onclick="copyText('ds_pub')">Salin</button>
            </div>
            <textarea class="key-textarea" id="ds_pub" readonly><?= htmlspecialchars($dsKeys['public']) ?></textarea>
        </div>
    </div>
    <?php endif; ?>
</div>
</form>
</div>

<!-- Sign -->
<div class="tab-panel <?= $dsTab==='sign'?'active':'' ?>" id="ds-sign">
<form method="POST" action="?tool=sign&dstab=sign">
<input type="hidden" name="action" value="ds_sign">
<div class="card">
    <div class="card-num">TANDA TANGANI DOKUMEN (SIGN)</div>
    <?php if ($error && $dsTab==='sign'): ?>
    <div class="alert alert-error"><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="flex-shrink:0;margin-top:1px"><path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg> <?= htmlspecialchars($error) ?></div>
    <?php endif; ?>
    <div class="field">
        <label class="field-label">Isi Dokumen</label>
        <textarea name="ds_document" placeholder="Masukkan teks dokumen yang akan ditandatangani..."><?= v('ds_document') ?></textarea>
    </div>
    <div class="field">
        <label class="field-label">Private Key (PEM)</label>
        <textarea name="ds_privkey" style="height:130px;font-size:.72rem" placeholder="-----BEGIN PRIVATE KEY-----&#10;...&#10;-----END PRIVATE KEY-----"><?= v('ds_privkey') ?></textarea>
    </div>
    <div class="btn-row">
        <button type="submit" class="btn btn-primary"><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 20h9"/><path d="M16.5 3.5a2.121 2.121 0 0 1 3 3L7 19l-4 1 1-4L16.5 3.5z"/></svg> Tanda Tangani</button>
    </div>
    <?php if ($result !== null && !$error && $dsTab==='sign'): ?>
    <div class="result-wrap">
        <div class="result-header">
            <span class="result-tag">DIGITAL SIGNATURE (BASE64)</span>
            <button class="result-copy" onclick="copyText('res_ds')"><svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="13" height="13" rx="2" ry="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg> Salin</button>
        </div>
        <div class="result-box" id="res_ds" style="font-size:.72rem"><?= htmlspecialchars($result) ?></div>
    </div>
    <?php endif; ?>
</div>
</form>
</div>

<!-- Verify -->
<div class="tab-panel <?= $dsTab==='verify'?'active':'' ?>" id="ds-verify">
<form method="POST" action="?tool=sign&dstab=verify">
<input type="hidden" name="action" value="ds_verify">
<div class="card">
    <div class="card-num">VERIFIKASI KEASLIAN DOKUMEN</div>
    <?php if ($error && $dsTab==='verify'): ?>
    <div class="alert alert-error"><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="flex-shrink:0;margin-top:1px"><path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg> <?= htmlspecialchars($error) ?></div>
    <?php endif; ?>
    <div class="field">
        <label class="field-label">Isi Dokumen (yang ingin diverifikasi)</label>
        <textarea name="ds_document" placeholder="Paste teks dokumen asli yang sama seperti saat ditandatangani..."><?= v('ds_document') ?></textarea>
    </div>
    <div class="row-2">
        <div class="field">
            <label class="field-label">Signature (Base64)</label>
            <textarea name="ds_signature" placeholder="Paste signature Base64 di sini..."><?= v('ds_signature') ?></textarea>
        </div>
        <div class="field">
            <label class="field-label">Public Key (PEM)</label>
            <textarea name="ds_pubkey" style="font-size:.72rem" placeholder="-----BEGIN PUBLIC KEY-----&#10;...&#10;-----END PUBLIC KEY-----"><?= v('ds_pubkey') ?></textarea>
        </div>
    </div>
    <div class="btn-row">
        <button type="submit" class="btn btn-primary"><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"/></svg> Verifikasi</button>
    </div>
    <?php if ($result !== null && !$error && $dsTab==='verify'): ?>
    <?php
        $isValid   = ($result === 'valid');
        $isInvalid = ($result === 'invalid');
        $isErr     = str_starts_with($result, 'error:');
        $verMsg    = $isValid   ? 'DOKUMEN SAH — Signature valid, dokumen tidak dimodifikasi.'
                    : ($isInvalid ? 'TIDAK SAH — Signature tidak cocok atau dokumen telah diubah.'
                    : 'ERROR — ' . ltrim(substr($result, 6), ':'));
        $verClass  = $isValid ? 'result-box valid-sig' : ($isInvalid ? 'result-box invalid-sig' : 'result-box');
    ?>
    <div class="result-wrap">
        <div class="result-header">
            <span class="result-tag">HASIL VERIFIKASI</span>
        </div>
        <div class="<?= $verClass ?>">
            <?php if ($isValid): ?>
            <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" style="display:inline-block;vertical-align:middle;margin-right:8px;margin-top:-2px"><path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/><polyline points="22 4 12 14.01 9 11.01"/></svg>
            <?php elseif ($isInvalid): ?>
            <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" style="display:inline-block;vertical-align:middle;margin-right:8px;margin-top:-2px"><circle cx="12" cy="12" r="10"/><line x1="15" y1="9" x2="9" y2="15"/><line x1="9" y1="9" x2="15" y2="15"/></svg>
            <?php else: ?>
            <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="display:inline-block;vertical-align:middle;margin-right:8px;margin-top:-2px"><path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>
            <?php endif; ?>
            <?= htmlspecialchars($verMsg) ?>
        </div>
    </div>
    <?php endif; ?>
</div>
</form>
</div>

<?php endif; ?>

<!-- Identity card -->
<div class="identity-card" style="animation:fadeUp .5s .35s ease both">
    <div class="id-avatar"><svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2"/><circle cx="12" cy="7" r="4"/></svg></div>
    <div class="id-info">
        <div class="id-name">Identitas Akademik</div>
        <div class="id-sep"></div>
        <div class="id-detail">
            <span>Nama</span> : Muhammad Farhan Fauzi<br>
            <span>NIM</span> : 231220108<br>
            <span>Kelas</span> : TI-31<br>
            <span>Prodi</span> : Teknik Informatika<br>
            <span>Kampus</span> : UM Pontianak<br>
            <span>Matkul</span> : Kriptografi
        </div>
    </div>
</div>

    </div><!-- /content -->
</main><!-- /main -->

<script>
// ── Copy helper ──
function copyText(id) {
    const el = document.getElementById(id);
    if (!el) return;
    const text = el.tagName === 'TEXTAREA' ? el.value : el.innerText;
    navigator.clipboard.writeText(text).then(() => {
        const btns = document.querySelectorAll('.result-copy');
        btns.forEach(b => {
            if (b.getAttribute('onclick') && b.getAttribute('onclick').includes(id)) {
                const orig = b.innerHTML;
                b.innerHTML = '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"/></svg> Tersalin!';
                setTimeout(() => b.innerHTML = orig, 2000);
            }
        });
    });
}

// ── Tab switching ──
function switchTab(btn, panelId) {
    // Update tab buttons
    btn.closest('.tabs').querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
    btn.classList.add('active');
    // Update panels
    document.querySelectorAll('.tab-panel').forEach(p => p.classList.remove('active'));
    const panel = document.getElementById(panelId);
    if (panel) panel.classList.add('active');
}

// ── Init tabs based on URL param ──
(function() {
    const rsaTab = new URLSearchParams(location.search).get('rsatab');
    const dsTab  = new URLSearchParams(location.search).get('dstab');

    if (rsaTab) {
        const map = { generate:'rsa-generate', encrypt:'rsa-encrypt', decrypt:'rsa-decrypt' };
        const panel = document.getElementById(map[rsaTab]);
        if (panel) {
            document.querySelectorAll('.tab-panel').forEach(p => p.classList.remove('active'));
            panel.classList.add('active');
        }
    }
    if (dsTab) {
        const map = { generate:'ds-generate', sign:'ds-sign', verify:'ds-verify' };
        const panel = document.getElementById(map[dsTab]);
        if (panel) {
            document.querySelectorAll('.tab-panel').forEach(p => p.classList.remove('active'));
            panel.classList.add('active');
        }
    }
})();
</script>
</body>
</html>