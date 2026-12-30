<?php
/* VIONTRIX CMS API — content storage + admin authentication.
   Secrets live in ../../vx-config.php (outside the web root, never in Git). */
declare(strict_types=1);
header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store');
header('X-Content-Type-Options: nosniff');

$cfgFile = '';
foreach ([2, 3] as $up) { $f = dirname(__DIR__, $up) . '/vx-config.php'; if (is_file($f)) { $cfgFile = $f; break; } }
if ($cfgFile === '') { out(['ok' => false, 'err' => 'not_configured'], 503); }
$CFG = require $cfgFile;

session_name('vxs');
$https = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') || ($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '') === 'https' || ($_SERVER['SERVER_PORT'] ?? '') == '443';
session_set_cookie_params(['lifetime' => 0, 'path' => '/', 'secure' => $https, 'httponly' => true, 'samesite' => 'Strict']);
session_start();

function out(array $d, int $code = 200): void { http_response_code($code); echo json_encode($d, JSON_UNESCAPED_UNICODE); exit; }
function db(): PDO {
  static $p = null; global $CFG;
  if ($p) return $p;
  $p = new PDO('mysql:host=127.0.0.1;port=3306;dbname=' . $CFG['db_name'] . ';charset=utf8mb4', $CFG['db_user'], $CFG['db_pass'],
    [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC]);
  $p->exec('CREATE TABLE IF NOT EXISTS vx_kv (k VARCHAR(32) PRIMARY KEY, v LONGTEXT NOT NULL, updated_at DATETIME NOT NULL) CHARSET=utf8mb4');
  $p->exec('CREATE TABLE IF NOT EXISTS vx_rev (id INT AUTO_INCREMENT PRIMARY KEY, pub LONGTEXT, priv LONGTEXT, created_at DATETIME NOT NULL, by_user VARCHAR(64)) CHARSET=utf8mb4');
  $p->exec('CREATE TABLE IF NOT EXISTS vx_admin (id INT AUTO_INCREMENT PRIMARY KEY, user VARCHAR(64) UNIQUE NOT NULL, hash VARCHAR(255) NOT NULL, created_at DATETIME NOT NULL) CHARSET=utf8mb4');
  $p->exec('CREATE TABLE IF NOT EXISTS vx_fail (id INT AUTO_INCREMENT PRIMARY KEY, ip VARCHAR(64) NOT NULL, ts INT NOT NULL, INDEX(ip, ts)) CHARSET=utf8mb4');
  return $p;
}
function body(): array { $j = json_decode((string)file_get_contents('php://input'), true); return is_array($j) ? $j : []; }
function authed(): bool { return !empty($_SESSION['vx_uid']); }
function need_auth(): void { if (!authed()) out(['ok' => false, 'err' => 'auth'], 401); }
function same_origin(): void {
  // CSRF guard for state-changing calls: custom header + same-origin check
  if (($_SERVER['HTTP_X_VX'] ?? '') !== '1') out(['ok' => false, 'err' => 'csrf'], 403);
  $o = $_SERVER['HTTP_ORIGIN'] ?? '';
  if ($o !== '' && parse_url($o, PHP_URL_HOST) !== ($_SERVER['HTTP_HOST'] ?? '')) out(['ok' => false, 'err' => 'origin'], 403);
}
function ip(): string { return substr($_SERVER['REMOTE_ADDR'] ?? '0', 0, 64); }
function kv_get(string $k): ?array { $s = db()->prepare('SELECT v, updated_at FROM vx_kv WHERE k=?'); $s->execute([$k]); $r = $s->fetch(); return $r ?: null; }
function kv_set(string $k, string $v): void { db()->prepare('REPLACE INTO vx_kv (k, v, updated_at) VALUES (?, ?, NOW())')->execute([$k, $v]); }
function admins(): int { return (int)db()->query('SELECT COUNT(*) FROM vx_admin')->fetchColumn(); }

$a = $_GET['a'] ?? '';
$post = $_SERVER['REQUEST_METHOD'] === 'POST';
try {
  switch ($a) {
    case 'pub': {
      $r = kv_get('pub');
      out(['ok' => true, 'data' => $r ? json_decode($r['v'], true) : null, 't' => $r['updated_at'] ?? null]);
    }
    case 'me':
      out(['ok' => true, 'auth' => authed(), 'user' => $_SESSION['vx_user'] ?? null, 'setup' => admins() === 0]);
    case 'setup': {
      if (!$post) out(['ok' => false], 405);
      same_origin();
      if (admins() > 0) out(['ok' => false, 'err' => 'done'], 409);
      $b = body();
      if (empty($CFG['setup_token']) || !hash_equals((string)$CFG['setup_token'], (string)($b['token'] ?? ''))) out(['ok' => false, 'err' => 'token'], 403);
      $u = trim((string)($b['user'] ?? '')); $p = (string)($b['pass'] ?? '');
      if (!preg_match('/^[A-Za-z0-9._@-]{3,64}$/', $u) || strlen($p) < 10) out(['ok' => false, 'err' => 'weak'], 422);
      db()->prepare('INSERT INTO vx_admin (user, hash, created_at) VALUES (?, ?, NOW())')->execute([$u, password_hash($p, PASSWORD_DEFAULT)]);
      out(['ok' => true]);
    }
    case 'login': {
      if (!$post) out(['ok' => false], 405);
      same_origin();
      $pdo = db();
      $pdo->prepare('DELETE FROM vx_fail WHERE ts < ?')->execute([time() - 86400]);
      $s = $pdo->prepare('SELECT COUNT(*) FROM vx_fail WHERE ip=? AND ts>?'); $s->execute([ip(), time() - 900]);
      if ((int)$s->fetchColumn() >= 6) out(['ok' => false, 'err' => 'locked'], 429);
      $b = body();
      $s = $pdo->prepare('SELECT id, user, hash FROM vx_admin WHERE user=?'); $s->execute([trim((string)($b['user'] ?? ''))]);
      $r = $s->fetch();
      if (!$r || !password_verify((string)($b['pass'] ?? ''), $r['hash'])) {
        $pdo->prepare('INSERT INTO vx_fail (ip, ts) VALUES (?, ?)')->execute([ip(), time()]);
        usleep(400000);
        out(['ok' => false, 'err' => 'bad'], 401);
      }
      session_regenerate_id(true);
      $_SESSION['vx_uid'] = (int)$r['id']; $_SESSION['vx_user'] = $r['user'];
      out(['ok' => true, 'user' => $r['user']]);
    }
    case 'logout':
      same_origin(); $_SESSION = []; session_destroy(); out(['ok' => true]);
    case 'priv': {
      need_auth(); $r = kv_get('priv');
      out(['ok' => true, 'data' => $r ? json_decode($r['v'], true) : null]);
    }
    case 'save': {
      if (!$post) out(['ok' => false], 405);
      same_origin(); need_auth();
      $raw = (string)file_get_contents('php://input');
      if (strlen($raw) > 20 * 1024 * 1024) out(['ok' => false, 'err' => 'too_big'], 413);
      $b = json_decode($raw, true);
      if (!is_array($b) || !is_array($b['pub'] ?? null)) out(['ok' => false, 'err' => 'bad_body'], 400);
      $pub = json_encode($b['pub'], JSON_UNESCAPED_UNICODE);
      $priv = json_encode(is_array($b['priv'] ?? null) ? $b['priv'] : new stdClass, JSON_UNESCAPED_UNICODE);
      $pdo = db(); $pdo->beginTransaction();
      kv_set('pub', $pub); kv_set('priv', $priv);
      $pdo->prepare('INSERT INTO vx_rev (pub, priv, created_at, by_user) VALUES (?, ?, NOW(), ?)')->execute([$pub, $priv, $_SESSION['vx_user'] ?? '']);
      $pdo->exec('DELETE FROM vx_rev WHERE id NOT IN (SELECT id FROM (SELECT id FROM vx_rev ORDER BY id DESC LIMIT 40) t)');
      $pdo->commit();
      out(['ok' => true, 't' => date('c')]);
    }
    case 'revs': {
      need_auth();
      out(['ok' => true, 'revs' => db()->query('SELECT id, created_at, by_user, LENGTH(pub) AS size FROM vx_rev ORDER BY id DESC LIMIT 40')->fetchAll()]);
    }
    case 'restore': {
      if (!$post) out(['ok' => false], 405);
      same_origin(); need_auth();
      $s = db()->prepare('SELECT pub, priv FROM vx_rev WHERE id=?'); $s->execute([(int)(body()['id'] ?? 0)]);
      $r = $s->fetch(); if (!$r) out(['ok' => false, 'err' => 'none'], 404);
      kv_set('pub', $r['pub']); kv_set('priv', $r['priv'] ?? '{}');
      out(['ok' => true]);
    }
    case 'pass': {
      if (!$post) out(['ok' => false], 405);
      same_origin(); need_auth();
      $b = body(); $s = db()->prepare('SELECT hash FROM vx_admin WHERE id=?'); $s->execute([$_SESSION['vx_uid']]);
      $h = (string)$s->fetchColumn();
      if (!password_verify((string)($b['old'] ?? ''), $h)) out(['ok' => false, 'err' => 'bad'], 401);
      if (strlen((string)($b['new'] ?? '')) < 10) out(['ok' => false, 'err' => 'weak'], 422);
      db()->prepare('UPDATE vx_admin SET hash=? WHERE id=?')->execute([password_hash((string)$b['new'], PASSWORD_DEFAULT), $_SESSION['vx_uid']]);
      out(['ok' => true]);
    }
    default: out(['ok' => false, 'err' => 'unknown'], 404);
  }
} catch (Throwable $e) {
  error_log('vx-api: ' . $e->getMessage());
  out(['ok' => false, 'err' => 'server'], 500);
}
