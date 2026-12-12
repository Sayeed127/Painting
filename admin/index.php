<?php
/* Zestwell admin panel. Open /admin in a browser. The first visit asks you to create a password. */
declare(strict_types=1);
ini_set('display_errors', '0');
session_name('zw_admin');
session_set_cookie_params(['httponly' => true, 'samesite' => 'Strict', 'secure' => !empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off', 'path' => '/']);
session_start();
header('X-Frame-Options: DENY');
header('X-Content-Type-Options: nosniff');
header('Referrer-Policy: same-origin');

$ROOT = dirname(__DIR__);
$DATA_FILE = $ROOT . '/data/site.json';
$BACKUP_DIR = $ROOT . '/data/backups';
$UPLOAD_DIR = $ROOT . '/uploads';
$PASS_FILE = __DIR__ . '/.pass.php';
const MAX_UPLOAD = 12 * 1024 * 1024;

if (empty($_SESSION['csrf'])) $_SESSION['csrf'] = bin2hex(random_bytes(16));
$csrf = $_SESSION['csrf'];
$action = (string)($_GET['action'] ?? '');
$method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
$hasPass = is_file($PASS_FILE);
$msg = '';

function out(array $a, int $code = 200): void {
  http_response_code($code); header('Content-Type: application/json; charset=utf-8'); header('Cache-Control: no-store');
  echo json_encode($a, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES); exit;
}
function csrf_ok(string $t): bool { return isset($_SESSION['csrf']) && hash_equals($_SESSION['csrf'], $t); }
function go(): void { header('Location: ./'); exit; }
function h(string $s): string { return htmlspecialchars($s, ENT_QUOTES, 'UTF-8'); }
function write_json(string $file, array $d): bool {
  $json = json_encode($d, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
  if ($json === false) return false;
  $tmp = $file . '.tmp';
  if (@file_put_contents($tmp, $json . "\n", LOCK_EX) === false) return false;
  return @rename($tmp, $file);
}
function backup(string $file, string $dir): void {
  if (!is_file($file)) return;
  if (!is_dir($dir)) @mkdir($dir, 0755, true);
  @copy($file, $dir . '/site-' . date('Ymd-His') . '-' . bin2hex(random_bytes(2)) . '.json');
  $all = glob($dir . '/site-*.json') ?: [];
  rsort($all);
  foreach (array_slice($all, 30) as $old) @unlink($old);
}

/* ---------- create password (first visit only) ---------- */
if ($method === 'POST' && $action === 'setup' && !$hasPass) {
  $p = (string)($_POST['password'] ?? ''); $p2 = (string)($_POST['password2'] ?? '');
  if (!csrf_ok((string)($_POST['csrf'] ?? ''))) $msg = 'Your session expired. Please try again.';
  elseif (strlen($p) < 8) $msg = 'Please use at least 8 characters.';
  elseif ($p !== $p2) $msg = 'The two passwords do not match.';
  elseif (@file_put_contents($PASS_FILE, "<?php\nreturn " . var_export(password_hash($p, PASSWORD_DEFAULT), true) . ";\n", LOCK_EX) === false)
    $msg = 'Could not save the password. Make sure the admin folder can be written to.';
  else { session_regenerate_id(true); $_SESSION['zw_ok'] = true; go(); }
}
/* ---------- log in / out ---------- */
if ($method === 'POST' && $action === 'login' && $hasPass) {
  if (!csrf_ok((string)($_POST['csrf'] ?? ''))) $msg = 'Your session expired. Please try again.';
  else {
    $hash = include $PASS_FILE;
    if (is_string($hash) && password_verify((string)($_POST['password'] ?? ''), $hash)) { session_regenerate_id(true); $_SESSION['zw_ok'] = true; go(); }
    sleep(1); $msg = 'That password is not right.';
  }
}
if ($action === 'logout') { $_SESSION = []; session_destroy(); go(); }
$authed = !empty($_SESSION['zw_ok']);

/* ---------- API for the editor ---------- */
if (in_array($action, ['save', 'upload', 'backups', 'restore'], true)) {
  if (!$authed) out(['error' => 'You were logged out. Reload the page and log in again.'], 401);
  $tok = (string)($_SERVER['HTTP_X_CSRF'] ?? ($_POST['csrf'] ?? ''));
  if ($method !== 'POST' || !csrf_ok($tok)) out(['error' => 'Your session expired. Reload the page.'], 403);

  if ($action === 'save') {
    $raw = (string)file_get_contents('php://input');
    if (strlen($raw) > 2000000) out(['error' => 'The content is too large to save.'], 413);
    $d = json_decode($raw, true);
    if (!is_array($d) || !isset($d['prints']) || !is_array($d['prints']) || count($d['prints']) < 1) out(['error' => 'Keep at least one print before saving.'], 400);
    foreach ($d['prints'] as $i => $p) {
      if (!is_array($p)) { unset($d['prints'][$i]); continue; }
      $img = (string)($p['image'] ?? '');
      if ($img !== '' && !preg_match('~^uploads/[\w.\-]+$~', $img)) $d['prints'][$i]['image'] = '';
    }
    $d['prints'] = array_values($d['prints']);
    if (isset($d['text']['navExtra']) && is_array($d['text']['navExtra'])) {
      foreach ($d['text']['navExtra'] as $i => $l)
        if (is_array($l) && preg_match('~^\s*(javascript|data|vbscript):~i', (string)($l['url'] ?? ''))) $d['text']['navExtra'][$i]['url'] = '#';
    }
    backup($DATA_FILE, $BACKUP_DIR);
    if (!write_json($DATA_FILE, $d)) out(['error' => 'Could not write data/site.json. Make sure the data folder can be written to.'], 500);
    out(['ok' => true, 'saved' => date('H:i')]);
  }

  if ($action === 'upload') {
    $f = $_FILES['file'] ?? null;
    $errs = [UPLOAD_ERR_INI_SIZE => 'This image is larger than your hosting allows.', UPLOAD_ERR_FORM_SIZE => 'This image is too large.',
      UPLOAD_ERR_PARTIAL => 'The upload was interrupted. Try again.', UPLOAD_ERR_NO_FILE => 'No image was chosen.'];
    if (!$f || !isset($f['error'])) out(['error' => 'No image was chosen.'], 400);
    if ($f['error'] !== UPLOAD_ERR_OK) out(['error' => $errs[$f['error']] ?? 'The upload failed.'], 400);
    if ($f['size'] > MAX_UPLOAD) out(['error' => 'Please use an image under 12 MB.'], 400);
    $info = @getimagesize($f['tmp_name']);
    $types = [IMAGETYPE_JPEG => 'jpg', IMAGETYPE_PNG => 'png', IMAGETYPE_WEBP => 'webp', IMAGETYPE_GIF => 'gif'];
    if (!$info || !isset($types[$info[2]])) out(['error' => 'Please upload a JPG, PNG, WebP or GIF image.'], 400);
    if (!is_dir($UPLOAD_DIR)) @mkdir($UPLOAD_DIR, 0755, true);
    $name = date('Ymd-His') . '-' . bin2hex(random_bytes(4)) . '.' . $types[$info[2]];
    if (!@move_uploaded_file($f['tmp_name'], $UPLOAD_DIR . '/' . $name)) out(['error' => 'Could not store the image. Make sure the uploads folder can be written to.'], 500);
    @chmod($UPLOAD_DIR . '/' . $name, 0644);
    out(['url' => 'uploads/' . $name, 'w' => $info[0], 'h' => $info[1]]);
  }

  if ($action === 'backups') {
    $all = glob($BACKUP_DIR . '/site-*.json') ?: [];
    rsort($all);
    out(['backups' => array_map(fn($f) => ['name' => basename($f), 'time' => date('j M Y, H:i', (int)filemtime($f))], $all)]);
  }

  if ($action === 'restore') {
    $name = (string)($_POST['name'] ?? '');
    if (!preg_match('~^site-[\w\-]+\.json$~', $name) || !is_file($BACKUP_DIR . '/' . $name)) out(['error' => 'That backup was not found.'], 404);
    $d = json_decode((string)file_get_contents($BACKUP_DIR . '/' . $name), true);
    if (!is_array($d)) out(['error' => 'That backup file is damaged.'], 400);
    backup($DATA_FILE, $BACKUP_DIR);
    if (!write_json($DATA_FILE, $d)) out(['error' => 'Could not write data/site.json.'], 500);
    out(['ok' => true, 'data' => $d]);
  }
}

$data = null;
if ($authed) {
  $data = is_file($DATA_FILE) ? json_decode((string)file_get_contents($DATA_FILE), true) : null;
  if (!is_array($data)) $msg = 'data/site.json is missing or damaged. Upload it again from the original files.';
}
header('Cache-Control: no-store');
?><!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<title>Zestwell admin</title>
<style>
:root{--bg:#F4F3F0;--card:#FFFFFF;--ink:#2B2838;--ink2:#6B6879;--line:#E3E1DC;--accent:#3A3550;--hi:#FCEB93;--ok:#2E7D4F;--bad:#B3261E;color-scheme:light}
*{box-sizing:border-box;min-width:0}
body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
button,input,textarea,select{font:inherit;color:inherit}
button{cursor:pointer}
.auth{min-height:100vh;display:grid;place-items:center;padding:24px}
.auth form{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:32px;width:min(400px,100%)}
.auth h1{margin:0 0 6px;font-size:24px}
.auth p{margin:0 0 20px;color:var(--ink2)}
label{display:block;font-weight:600;font-size:13px;margin:14px 0 6px}
input[type=text],input[type=password],input[type=number],input[type=url],textarea,select{width:100%;padding:10px 12px;border:1px solid var(--line);border-radius:8px;background:#fff;font-size:16px}
input:focus,textarea:focus,select:focus{outline:2px solid var(--accent);outline-offset:1px;border-color:transparent}
textarea{min-height:96px;resize:vertical}
.btn{display:inline-flex;align-items:center;justify-content:center;gap:6px;min-height:40px;padding:0 16px;border-radius:8px;border:1px solid var(--line);background:#fff;font-weight:600;white-space:nowrap;text-decoration:none;color:var(--ink)}
.btn:hover{border-color:var(--ink2)}
.btn.primary{background:var(--accent);border-color:var(--accent);color:#fff}
.btn.primary:disabled{opacity:.45;cursor:default}
.btn.danger{color:var(--bad)}
.btn.small{min-height:34px;padding:0 12px;font-size:13px}
.auth .btn{width:100%;margin-top:20px;min-height:46px}
.msg{margin:14px 0 0;padding:10px 12px;border-radius:8px;background:#FDECEA;color:var(--bad);font-size:14px}
.top{position:sticky;top:0;z-index:10;background:var(--card);border-bottom:1px solid var(--line)}
.bar{display:flex;align-items:center;gap:12px;padding:12px max(4vw,16px);flex-wrap:wrap}
.brand{font-weight:700;font-size:17px;margin-right:auto}
.brand span{color:var(--ink2);font-weight:500}
#status{font-size:13px;color:var(--ink2)}
#status.dirty{color:#9A6400}
#status.ok{color:var(--ok)}
#status.bad{color:var(--bad)}
.tabs{display:flex;gap:4px;padding:0 max(4vw,16px);overflow-x:auto}
.tab{border:0;background:none;padding:10px 14px;border-bottom:3px solid transparent;font-weight:600;color:var(--ink2);white-space:nowrap}
.tab.on{color:var(--ink);border-bottom-color:var(--accent)}
main{padding:24px max(4vw,16px) 80px;max-width:1240px;margin:0 auto}
.intro{margin:0 0 20px;color:var(--ink2);max-width:70ch}
.panel{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:20px 22px;margin-bottom:18px}
.panel h2{margin:0 0 4px;font-size:18px}
.panel .sub{margin:0 0 8px;color:var(--ink2);font-size:14px}
.grid2{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:0 20px}
.hint{font-weight:400;color:var(--ink2);font-size:12px;margin-left:6px}
.prints{display:grid;grid-template-columns:repeat(auto-fill,minmax(min(100%,520px),1fr));gap:18px}
.pcard{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:18px;display:grid;grid-template-columns:150px minmax(0,1fr);gap:18px}
.thumb{width:150px;aspect-ratio:567/763;border-radius:4px;background:#EEE center/cover no-repeat;box-shadow:0 0 0 6px #F6EAD8,0 2px 10px 6px rgba(0,0,0,.06);margin:6px}
.pnum{font-size:12px;font-weight:700;color:var(--ink2);margin-top:14px;text-align:center}
.imgtools{display:flex;flex-direction:column;gap:8px;margin-top:16px}
.row3{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:0 12px}
.pact{display:flex;gap:8px;flex-wrap:wrap;margin-top:14px}
.list .li{display:grid;grid-template-columns:minmax(0,1fr) auto;gap:10px;align-items:end;padding:10px 0;border-bottom:1px solid var(--line)}
.list .li:last-child{border-bottom:0}
.li .ctrl{display:flex;gap:6px}
.li label{margin-top:0}
.li2{grid-template-columns:minmax(0,1fr) 140px auto!important}
.icon{width:34px;height:34px;padding:0;border:1px solid var(--line);border-radius:8px;background:#fff;display:grid;place-items:center;font-size:15px}
.icon:hover{border-color:var(--ink2)}
.colors{display:grid;grid-template-columns:repeat(auto-fill,minmax(260px,1fr));gap:14px}
.col{display:grid;grid-template-columns:52px minmax(0,1fr);gap:12px;align-items:center;padding:12px;border:1px solid var(--line);border-radius:10px}
.col input[type=color]{width:52px;height:52px;border:1px solid var(--line);border-radius:8px;padding:2px;background:#fff}
.col label{margin:0 0 4px}
.size{display:grid;grid-template-columns:minmax(0,1fr) 110px;gap:16px;align-items:center;padding:12px 0;border-bottom:1px solid var(--line)}
.size:last-child{border-bottom:0}
.size label{margin:0}
.size input[type=range]{width:100%;margin-top:8px}
.bk{display:flex;justify-content:space-between;align-items:center;gap:12px;padding:10px 0;border-bottom:1px solid var(--line)}
.toast{position:fixed;left:50%;bottom:24px;transform:translateX(-50%);background:var(--ink);color:#fff;padding:12px 18px;border-radius:10px;font-weight:600;opacity:0;transition:opacity .2s;pointer-events:none;z-index:50;max-width:90vw}
.toast.show{opacity:1}
@media(max-width:700px){.grid2,.row3{grid-template-columns:minmax(0,1fr)}.pcard{grid-template-columns:minmax(0,1fr)}.thumb{width:140px}.li2{grid-template-columns:minmax(0,1fr) 100px auto!important}.size{grid-template-columns:minmax(0,1fr) 90px}}
</style>
</head>
<body>
<?php if (!$hasPass): ?>
<div class="auth"><form method="post" action="?action=setup">
  <h1>Create your admin password</h1>
  <p>This is the first visit. Choose a password you will use every time you open /admin.</p>
  <input type="hidden" name="csrf" value="<?= h($csrf) ?>">
  <label for="pw">Password <span class="hint">at least 8 characters</span></label>
  <input type="password" id="pw" name="password" autocomplete="new-password" required minlength="8">
  <label for="pw2">Type it again</label>
  <input type="password" id="pw2" name="password2" autocomplete="new-password" required minlength="8">
  <?php if ($msg): ?><div class="msg"><?= h($msg) ?></div><?php endif; ?>
  <button class="btn primary">Create password and open admin</button>
</form></div>
<?php elseif (!$authed): ?>
<div class="auth"><form method="post" action="?action=login">
  <h1>Zestwell admin</h1>
  <p>Enter your password to edit the site.</p>
  <input type="hidden" name="csrf" value="<?= h($csrf) ?>">
  <label for="pw">Password</label>
  <input type="password" id="pw" name="password" autocomplete="current-password" required autofocus>
  <?php if ($msg): ?><div class="msg"><?= h($msg) ?></div><?php endif; ?>
  <button class="btn primary">Log in</button>
</form></div>
<?php elseif (!is_array($data)): ?>
<div class="auth"><div class="panel"><h2>Something is missing</h2><p class="sub"><?= h($msg) ?></p><a class="btn" href="?action=logout">Log out</a></div></div>
<?php else: ?>
<header class="top">
  <div class="bar">
    <div class="brand">Zestwell <span>admin</span></div>
    <span id="status">All changes saved</span>
    <a class="btn" href="../" target="_blank" rel="noopener">View site ↗</a>
    <button class="btn primary" id="saveBtn" disabled>Save changes</button>
    <a class="btn" href="?action=logout">Log out</a>
  </div>
  <nav class="tabs" id="tabs"></nav>
</header>
<main id="main"></main>
<div class="toast" id="toast"></div>
<input type="file" id="filePick" accept="image/jpeg,image/png,image/webp,image/gif" hidden>
<script>
let DATA = <?= json_encode($data, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_UNESCAPED_UNICODE) ?>;
const CSRF = <?= json_encode($csrf) ?>;
</script>
<script>
{
const SW = 1744, SH = 2336;
const COLS = [[0,575],[585,1158],[1168,1743]], ROWS = [[0,769],[779,1545],[1555,2335]];
function makeSheet() {
  const TAU = Math.PI * 2, cv = document.createElement('canvas'); cv.width = SW; cv.height = SH;
  const x = cv.getContext('2d'); x.fillStyle = '#fff'; x.fillRect(0, 0, SW, SH);
  let seed = 11; const rnd = () => (seed = seed * 16807 % 2147483647) / 2147483647;
  const ell = (cx, cy, rx, ry, col, rot = 0) => { x.beginPath(); x.ellipse(cx, cy, rx, ry, rot, 0, TAU); x.fillStyle = col; x.fill(); };
  const shadow = (cx, cy, rx, ry) => ell(cx, cy, rx, ry, 'rgba(70,45,20,.16)');
  const gingham = (X, Y, w, h, col, s) => { x.fillStyle = '#FBF7EE'; x.fillRect(X, Y, w, h); x.globalAlpha = .5; x.fillStyle = col;
    for (let i = X; i < X + w; i += 2 * s) x.fillRect(i, Y, s, h); for (let j = Y; j < Y + h; j += 2 * s) x.fillRect(X, j, w, s); x.globalAlpha = 1; };
  const stripesV = (X, Y, w, h, c1, c2, s) => { x.fillStyle = c1; x.fillRect(X, Y, w, h); x.fillStyle = c2; for (let i = X; i < X + w; i += 2 * s) x.fillRect(i, Y, s, h); };
  const stripesH = (X, Y, w, h, c1, c2, s) => { x.fillStyle = c1; x.fillRect(X, Y, w, h); x.fillStyle = c2; for (let j = Y; j < Y + h; j += 2 * s) x.fillRect(X, j, w, s); };
  function lemon(cx, cy, s, rot) {
    x.save(); x.translate(cx, cy); x.rotate(rot);
    x.beginPath(); x.moveTo(-s * 1.15, 0); x.bezierCurveTo(-s, -s * .85, s, -s * .85, s * 1.15, 0); x.bezierCurveTo(s, s * .85, -s, s * .85, -s * 1.15, 0);
    x.fillStyle = '#F5CF2E'; x.fill(); x.save(); x.clip();
    ell(s * .25, s * .5, s * 1.1, s * .42, 'rgba(205,140,15,.45)'); ell(-s * .35, -s * .3, s * .35, s * .16, 'rgba(255,250,205,.75)', -.15);
    x.restore(); x.restore();
  }
  function orange(cx, cy, r, base = '#EE8A22', shade = 'rgba(200,85,10,.45)') {
    ell(cx, cy, r, r, base); x.save(); x.beginPath(); x.arc(cx, cy, r, 0, TAU); x.clip();
    ell(cx + r * .35, cy + r * .4, r * .95, r * .9, shade); ell(cx - r * .35, cy - r * .35, r * .28, r * .18, 'rgba(255,225,170,.6)', -.5);
    x.restore(); ell(cx + r * .12, cy - r * .78, r * .09, r * .07, '#5C7A2E');
  }
  function leaf(cx, cy, len, ang, col = '#5E8F3A') {
    x.save(); x.translate(cx, cy); x.rotate(ang); x.beginPath(); x.moveTo(0, 0);
    x.quadraticCurveTo(len * .5, -len * .3, len, 0); x.quadraticCurveTo(len * .5, len * .3, 0, 0); x.fillStyle = col; x.fill();
    x.strokeStyle = 'rgba(255,255,220,.35)'; x.lineWidth = Math.max(1.5, len * .03); x.beginPath(); x.moveTo(len * .08, 0); x.lineTo(len * .9, 0); x.stroke(); x.restore();
  }
  function jug(cx, base, w, h, stripe, body = '#FBF7EE', handle = true) {
    const top = base - h;
    if (handle) { x.beginPath(); x.moveTo(cx - w * .3, top + h * .22); x.bezierCurveTo(cx - w * .85, top + h * .18, cx - w * .82, top + h * .72, cx - w * .44, top + h * .74);
      x.lineWidth = w * .075; x.strokeStyle = body; x.lineCap = 'round'; x.stroke(); }
    x.beginPath(); x.moveTo(cx - w * .28, top); x.lineTo(cx + w * .22, top); x.lineTo(cx + w * .36, top - h * .05);
    x.quadraticCurveTo(cx + w * .3, top + h * .12, cx + w * .26, top + h * .2);
    x.bezierCurveTo(cx + w * .64, top + h * .38, cx + w * .58, base - h * .08, cx + w * .36, base); x.lineTo(cx - w * .36, base);
    x.bezierCurveTo(cx - w * .58, base - h * .08, cx - w * .64, top + h * .38, cx - w * .26, top + h * .2);
    x.quadraticCurveTo(cx - w * .3, top + h * .1, cx - w * .28, top); x.closePath();
    x.fillStyle = body; x.fill(); x.save(); x.clip();
    x.fillStyle = stripe; for (let i = cx - w * .62; i < cx + w * .62; i += w * .15) x.fillRect(i, top - h * .1, w * .065, h * 1.2);
    ell(cx + w * .42, base - h * .4, w * .28, h * .6, 'rgba(40,35,70,.14)');
    ell(cx - w * .2, top + h * .45, w * .06, h * .2, 'rgba(255,255,255,.35)');
    x.restore(); ell(cx - w * .03, top + h * .01, w * .25, h * .025, 'rgba(60,45,35,.35)');
  }
  function bowlFront(cx, cy, rx, ry, paint) {
    x.save(); x.beginPath(); x.ellipse(cx, cy, rx, ry, 0, 0, Math.PI); x.closePath(); x.clip(); paint();
    ell(cx + rx * .45, cy + ry * .5, rx * .7, ry * .8, 'rgba(40,30,60,.13)'); x.restore();
    x.fillStyle = 'rgba(60,40,30,.2)'; x.fillRect(cx - rx * .3, cy + ry - 2, rx * .6, ry * .12);
  }
  function half(cx, cy, rx, ry, rind, flesh, n = 10) {
    ell(cx, cy, rx, ry, rind); ell(cx, cy, rx * .86, ry * .86, flesh);
    x.strokeStyle = 'rgba(255,240,230,.55)'; x.lineWidth = Math.max(2, rx * .035);
    for (let k = 0; k < n; k++) { const a = k / n * TAU; x.beginPath(); x.moveTo(cx, cy); x.lineTo(cx + Math.cos(a) * rx * .84, cy + Math.sin(a) * ry * .84); x.stroke(); }
    ell(cx, cy, rx * .12, ry * .12, 'rgba(255,240,230,.8)');
  }
  function bloom(cx, cy, r) { ell(cx, cy, r, r * .92, '#E9789C'); ell(cx - r * .05, cy - r * .06, r * .74, r * .66, '#F39BB8'); ell(cx, cy - r * .1, r * .46, r * .4, '#E1648C'); ell(cx - r * .04, cy - r * .14, r * .2, r * .17, '#FBC8D6'); }
  function daisy(cx, cy, r) {
    for (let k = 0; k < 14; k++) { const a = k / 14 * TAU; ell(cx + Math.cos(a) * r * .55, cy + Math.sin(a) * r * .55, r * .5, r * .14, k % 2 ? '#FFFFFF' : '#F4F1EA', a); }
    ell(cx, cy, r * .28, r * .28, '#F2B92C'); ell(cx + r * .07, cy + r * .08, r * .18, r * .16, 'rgba(190,110,10,.45)');
  }
  function stem(x0, y0, x1, y1, bend, col = '#5E8F3A', lw = 5) { x.beginPath(); x.moveTo(x0, y0); x.quadraticCurveTo((x0 + x1) / 2 + bend, (y0 + y1) / 2, x1, y1); x.strokeStyle = col; x.lineWidth = lw; x.lineCap = 'round'; x.stroke(); }

  const PAINT = [
    (W, H) => { // 0 Lemons on Gingham
      x.fillStyle = '#F7E3A1'; x.fillRect(0, 0, W, H); ell(W * .8, H * .16, W * .22, W * .22, 'rgba(255,247,215,.75)');
      gingham(0, H * .6, W, H * .4, '#3F6FB5', 26);
      shadow(W * .38, H * .665, W * .24, H * .03); jug(W * .38, H * .665, W * .44, H * .42, '#3F6FB5');
      [[.64, .72, .11, -.2], [.82, .79, .1, .35], [.28, .83, .12, .1], [.55, .87, .105, -.4]].forEach(([a, b, s, r]) => { shadow(W * a + 6, H * b + W * s * .6, W * s * 1.1, W * s * .25); lemon(W * a, H * b, W * s, r); });
      leaf(W * .66, H * .9, W * .18, .45);
    },
    (W, H) => { // 1 Oranges & Stripe
      x.fillStyle = '#BFD8C4'; x.fillRect(0, 0, W, H); stripesV(0, H * .62, W, H * .38, '#FCEDE6', '#E8577A', 22);
      const cx = W * .48, cy = H * .6; shadow(cx, cy + H * .17, W * .34, H * .035); ell(cx, cy, W * .32, H * .045, '#A63A35');
      [[-.15, -.02], [.15, -.02], [0, -.05], [-.07, -.13], [.08, -.135], [.005, -.215]].forEach(([a, b]) => orange(cx + W * a, cy + H * b, W * .105));
      bowlFront(cx, cy, W * .32, H * .17, () => stripesH(cx - W * .33, cy, W * .66, H * .18, '#FFF8EE', '#D9423B', 13));
      shadow(W * .82, H * .89, W * .1, H * .018); orange(W * .8, H * .85, W * .085); leaf(W * .68, H * .9, W * .14, -.3);
    },
    (W, H) => { // 2 Pink Blooms
      x.fillStyle = '#F6CF45'; x.fillRect(0, 0, W, H); x.fillStyle = '#F3E6CC'; x.fillRect(0, H * .76, W, H * .24);
      shadow(W * .5, H * .815, W * .2, H * .025);
      [[-.2, -.75], [.15, -.6], [-.05, -.9], [.25, -.4], [-.3, -.4], [.02, -.25]].forEach(([b, a]) => leaf(W * .5, H * .47, W * .2, a + b, '#4E8B47'));
      [[.3, .3, .09], [.5, .21, .1], [.7, .3, .095], [.42, .38, .085], [.6, .4, .09], [.24, .45, .075], [.77, .46, .075], [.52, .3, .07]].forEach(([a, b, r]) => bloom(W * a, H * b, W * r));
      jug(W * .5, H * .815, W * .42, H * .36, '#2747A8');
    },
    (W, H) => { // 3 Citrus Jug
      x.fillStyle = '#CFE3EC'; x.fillRect(0, 0, W, H);
      x.fillStyle = 'rgba(255,253,235,.45)'; x.beginPath(); x.moveTo(W * .55, 0); x.lineTo(W, 0); x.lineTo(W, H * .5); x.lineTo(W * .2, H * .72); x.closePath(); x.fill();
      x.fillStyle = '#F2D9A9'; x.fillRect(0, H * .72, W, H * .28); shadow(W * .5, H * .8, W * .22, H * .028);
      const bx = W * .5, by = H * .45;
      [[-.32, .1, -60], [.3, .06, 70], [-.12, -.32, -30], [.14, -.3, 40], [-.4, -.18, -20], [.38, -.16, 30]].forEach(([a, b, bend], k) => {
        const ex = bx + W * a, ey = by + H * b; stem(bx, by + 10, ex, ey, bend, '#6B5A35', 4);
        for (let t = .3; t < 1; t += .22) { const px = bx + (ex - bx) * t, py = by + (ey - by) * t; leaf(px, py, W * .1, Math.atan2(ey - by, ex - bx) + (t * 10 % 2 > 1 ? .9 : -.9), k % 2 ? '#4F8A4B' : '#3E7440'); }
        if (k < 4) lemon(ex, ey + W * .05, W * .055, .6 + k);
      });
      jug(W * .5, H * .8, W * .44, H * .38, '#4F8A5B');
    },
    (W, H) => { // 4 Teacup & Lemon
      x.fillStyle = '#FBF0D9'; x.fillRect(0, 0, W, H); x.fillStyle = 'rgba(255,255,255,.5)'; x.fillRect(W * .1, H * .08, W * .34, H * .36);
      x.fillStyle = '#BFD7EA'; x.fillRect(0, H * .58, W, H * .42);
      const cx = W * .44, y0 = H * .55, y1 = H * .72, rx = W * .21;
      shadow(cx + 10, H * .76, W * .33, H * .05); ell(cx, H * .74, W * .31, H * .055, '#FFFFFF'); ell(cx, H * .74, W * .22, H * .035, '#E9F0F7');
      x.beginPath(); x.ellipse(cx + rx * .95, H * .63, W * .09, H * .04, .2, 0, TAU); x.lineWidth = W * .028; x.strokeStyle = '#FFFFFF'; x.stroke();
      x.beginPath(); x.moveTo(cx - rx, y0); x.bezierCurveTo(cx - rx, y0 + (y1 - y0) * .8, cx - W * .14, y1, cx, y1); x.bezierCurveTo(cx + W * .14, y1, cx + rx, y0 + (y1 - y0) * .8, cx + rx, y0); x.closePath();
      x.fillStyle = '#FFFFFF'; x.fill(); x.save(); x.clip(); x.fillStyle = '#2F5DA8'; x.fillRect(cx - rx, y0 + H * .022, rx * 2, H * .016);
      for (let i = -4; i <= 4; i++) for (let j = 0; j < 3; j++) ell(cx + i * rx * .23 + (j % 2) * rx * .11, y0 + H * .065 + j * H * .028, W * .012, W * .012, '#2F5DA8');
      ell(cx + rx * .55, y0 + H * .09, rx * .5, H * .12, 'rgba(40,40,80,.1)'); x.restore();
      ell(cx, y0, rx, H * .03, '#F2EEE6'); ell(cx, y0 + 2, rx * .9, H * .024, '#B5722E');
      const sx = W * .7, sy = H * .735; ell(sx, sy, W * .085, H * .045, '#F2C52A'); ell(sx, sy, W * .072, H * .037, '#FBEFA8');
      x.strokeStyle = '#F2C52A'; x.lineWidth = 2.5; for (let k = 0; k < 8; k++) { const a = k / 8 * TAU; x.beginPath(); x.moveTo(sx, sy); x.lineTo(sx + Math.cos(a) * W * .068, sy + Math.sin(a) * H * .034); x.stroke(); }
      shadow(W * .84, H * .9, W * .1, H * .02); lemon(W * .82, H * .87, W * .085, -.3);
    },
    (W, H) => { // 5 Blood Orange Bowl
      x.fillStyle = '#1E3B7D'; x.fillRect(0, 0, W, H); x.fillStyle = '#16306A'; x.fillRect(0, H * .64, W, H * .36); x.fillStyle = 'rgba(255,255,255,.08)'; x.fillRect(0, H * .64, W, 4);
      const cx = W * .5, cy = H * .58; shadow(cx, cy + H * .17, W * .36, H * .035); ell(cx, cy, W * .34, H * .055, '#DCD8D0');
      [[-.15, -.02, .12], [.14, -.03, .115], [-.01, -.08, .11], [.03, .01, .1]].forEach(([a, b, s]) => half(cx + W * a, cy + H * b, W * s, W * s * .8, '#E0702A', '#B3122E'));
      bowlFront(cx, cy, W * .34, H * .17, () => { x.fillStyle = '#FAF8F2'; x.fillRect(cx - W * .35, cy, W * .7, H * .18); x.fillStyle = '#2F5DA8'; x.fillRect(cx - W * .35, cy + H * .025, W * .7, 5); });
      shadow(W * .28, H * .88, W * .13, H * .02); half(W * .27, H * .86, W * .12, W * .095, '#E0702A', '#A80F2A');
      shadow(W * .78, H * .88, W * .09, H * .018); orange(W * .77, H * .84, W * .085, '#D95B2A', 'rgba(140,20,30,.5)');
    },
    (W, H) => { // 6 Lemon Tree, Window
      x.fillStyle = '#F6D3B8'; x.fillRect(0, 0, W, H);
      const wx = W * .16, wy = H * .08, ww = W * .68, wh = H * .5; x.fillStyle = '#FFFDF7'; x.fillRect(wx - 14, wy - 14, ww + 28, wh + 28);
      const sky = x.createLinearGradient(0, wy, 0, wy + wh); sky.addColorStop(0, '#8DC1E6'); sky.addColorStop(1, '#D6EAF3'); x.fillStyle = sky; x.fillRect(wx, wy, ww, wh);
      x.save(); x.beginPath(); x.rect(wx, wy, ww, wh); x.clip(); ell(wx + ww * .3, wy + wh * 1.05, ww * .6, wh * .3, '#8BBF6A'); ell(wx + ww * .85, wy + wh * 1.08, ww * .5, wh * .28, '#79AE5C'); x.restore();
      x.fillStyle = '#FFFDF7'; x.fillRect(wx + ww / 2 - 6, wy, 12, wh); x.fillRect(wx, wy + wh * .48, ww, 12);
      gingham(0, H * .68, W, H * .32, '#E9B730', 24);
      const cx = W * .5; shadow(cx, H * .845, W * .2, H * .025);
      stem(cx, H * .72, cx - 6, H * .38, -10, '#6B4E2E', 10);
      for (let k = 0; k < 80; k++) { const a = rnd() * TAU, d = Math.sqrt(rnd()) * W * .24; leaf(cx + Math.cos(a) * d, H * .34 + Math.sin(a) * d * .85, W * (.07 + rnd() * .04), rnd() * TAU, rnd() < .5 ? '#4F8A4B' : '#3A6E3E'); }
      [[-.12, .3], [.1, .27], [-.02, .37], [.16, .38], [-.17, .4], [.05, .21], [-.08, .23]].forEach(([a, b], k) => lemon(cx + W * a, H * b, W * .04, k));
      x.fillStyle = '#C8643B'; x.beginPath(); x.moveTo(cx - W * .15, H * .7); x.lineTo(cx + W * .15, H * .7); x.lineTo(cx + W * .11, H * .845); x.lineTo(cx - W * .11, H * .845); x.closePath(); x.fill();
      x.fillStyle = '#B0532E'; x.fillRect(cx - W * .16, H * .69, W * .32, H * .03); ell(cx + W * .06, H * .78, W * .06, H * .05, 'rgba(80,30,20,.18)');
    },
    (W, H) => { // 7 Grapefruit Halves
      x.fillStyle = '#CFE5D1'; x.fillRect(0, 0, W, H); x.fillStyle = '#F4EDE0'; x.fillRect(0, H * .48, W, H * .52);
      const cx = W * .5, cy = H * .7, rx = W * .42, ry = H * .18; shadow(cx + 8, cy + 12, rx, ry);
      ell(cx, cy, rx, ry, '#FFFFFF'); x.save(); x.beginPath(); x.ellipse(cx, cy, rx, ry, 0, 0, TAU); x.ellipse(cx, cy, rx * .72, ry * .72, 0, 0, TAU); x.clip('evenodd');
      const s = 22; x.fillStyle = '#D84A4A'; for (let i = 0; i * s < W; i++) for (let j = 0; j * s < H; j++) if ((i + j) % 2) x.fillRect(i * s, cy - ry + j * s, s, s); x.restore();
      ell(cx, cy, rx * .72, ry * .72, '#FFFDF8');
      half(cx - W * .14, cy - H * .015, W * .15, H * .09, '#F4A64C', '#F2737A', 12); half(cx + W * .15, cy + H * .02, W * .15, H * .09, '#F4A64C', '#EE6670', 12);
      leaf(W * .12, H * .55, W * .15, .4); leaf(W * .86, H * .93, W * .12, -2.6);
    },
    (W, H) => { // 8 Daisies in Stripes
      x.fillStyle = '#F4C5C8'; x.fillRect(0, 0, W, H); x.fillStyle = '#F9E8D8'; x.fillRect(0, H * .8, W, H * .2);
      const cx = W * .5, base = H * .87, top = base - H * .48; shadow(cx, base, W * .2, H * .025);
      const heads = [[.28, .2], [.5, .12], [.72, .2], [.38, .3], [.62, .29], [.2, .36], [.8, .36], [.5, .24], [.33, .14], [.67, .13]];
      heads.forEach(([a, b], k) => { stem(cx, top + 20, W * a, H * b, (a - .5) * -80, '#5E8F3A', 4); if (k % 2) leaf(cx + (W * a - cx) * .5, top - 30 - k * 4, W * .09, a < .5 ? -2.5 : -.6); });
      heads.forEach(([a, b], k) => daisy(W * a, H * b, W * (.075 + (k % 3) * .01)));
      jug(cx, base, W * .36, H * .48, '#F2C230', '#FFFDF6');
    }
  ];
  PAINT.forEach((paint, i) => {
    const c = COLS[i % 3], r = ROWS[Math.floor(i / 3)], W = c[1] - c[0], H = r[1] - r[0];
    x.save(); x.translate(c[0], r[0]); x.beginPath(); x.rect(0, 0, W, H); x.clip(); paint(W, H);
    for (let k = 0; k < 9000; k++) { x.fillStyle = rnd() < .5 ? 'rgba(255,255,255,.08)' : 'rgba(70,45,25,.06)'; x.fillRect(rnd() * W, rnd() * H, 2, 2); }
    x.restore();
  });
  return cv;
}

const SAMPLE_NAMES = ['Lemons on Gingham','Oranges & Stripe','Pink Blooms','Citrus Jug','Teacup & Lemon','Blood Orange Bowl','Lemon Tree, Window','Grapefruit Halves','Daisies in Stripes'];
let sampleThumbs = null;
function samples() {
  if (sampleThumbs) return sampleThumbs;
  const sheet = makeSheet();
  sampleThumbs = SAMPLE_NAMES.map((_, i) => {
    const c = COLS[i % 3], r = ROWS[Math.floor(i / 3)], cv = document.createElement('canvas'); cv.width = 300; cv.height = 404;
    cv.getContext('2d').drawImage(sheet, c[0] + 6, r[0] + 6, c[1] - c[0] - 12, r[1] - r[0] - 12, 0, 0, 300, 404);
    return cv.toDataURL('image/jpeg', .85);
  });
  return sampleThumbs;
}

const $ = s => document.querySelector(s);
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;' }[c]));
const isObj = v => v && typeof v === 'object' && !Array.isArray(v);

/* make sure every part exists so each field has a home */
DATA.text = isObj(DATA.text) ? DATA.text : {};
DATA.colors = isObj(DATA.colors) ? DATA.colors : {};
DATA.sizes = isObj(DATA.sizes) ? DATA.sizes : {};
DATA.prints = Array.isArray(DATA.prints) ? DATA.prints : [];
DATA.options = isObj(DATA.options) ? DATA.options : {};
DATA.accordion = Array.isArray(DATA.accordion) ? DATA.accordion : [];
if (!Array.isArray(DATA.text.navExtra)) DATA.text.navExtra = [];
['paper','size','signature','frame'].forEach(k => { if (!isObj(DATA.options[k])) DATA.options[k] = { label: k, values: [] }; if (!Array.isArray(DATA.options[k].values)) DATA.options[k].values = []; });
DATA.options.size.values = DATA.options.size.values.map(v => isObj(v) ? v : { name: String(v), extra: 0 });

const TEXT_GROUPS = [
  ['Browser tab and top bar', [['pageTitle','Browser tab title'],['logo','Logo text'],['navIndex','Menu link to the gallery'],['navShop','Menu link to the shop list'],['search','Search box text'],['currency','Currency label in the top bar'],['currencySymbol','Currency symbol in prices']]],
  ['Gallery screen', [['kicker','Small line above the headline'],['headline1','Headline, first word'],['headline2','Headline, second word'],['enter','Link beside the headline'],['hintWalk1','Help line 1 (walking)'],['hintWalk2','Help line 2 (walking)'],['hintFocus1','Help line 1 (looking at a print)'],['hintFocus2','Help line 2 (looking at a print)'],['toggleGallery','Switch button: gallery'],['toggleList','Switch button: list'],['pill','Label shown over a print']]],
  ['Print page and list', [['listTitle','List page title'],['collectionTitle','Collection row title'],['tax','Tax and shipping line'],['viewInRoom','"View in room" label'],['addToBag','Add to bag button']]],
  ['Bag', [['bagTitle','Bag title'],['bagEmpty','Empty bag message'],['subtotal','Subtotal label'],['checkout','Checkout button']]]
];
const COLORS = [['wall','Gallery room colour','Tints the 3D walls, floor, ceiling and fog','#FFF9EC'],['page','Print page and list background','','#FFF9EF'],['ink','Text and outlines','All text, borders and icons','#3A3550'],
  ['chipOn','Selected option','Fill of the chosen paper, size and frame','#FCEB93'],['drawer','Bag panel','','#F9E3DF'],['band','Collection row background','','#FBF3E4'],
  ['mat','Mat around prints','The pale border around each image','#F6EAD8'],['frame','3D frame colour','The wooden frames on the gallery walls','#D3AA72'],['button','Buttons','Add to bag and Checkout','#3A3550'],['buttonText','Button text','','#FFFFFF']];
const SIZES = [['headline','Big headline size','170 is the original', 40, 400, 1, 170],['pageTitle','Print page title size','46 is the original', 16, 120, 1, 46],
  ['bodyText','Description text size','14.5 is the original', 11, 24, .5, 14.5],['cardWidth','Card width in the list and collection row','168 is the original', 100, 320, 1, 168],
  ['printWidth','Painting width on the 3D walls (metres)','1.36 is the original', .5, 2.6, .01, 1.36]];
const OPTION_GROUPS = [['paper','Paper choices'],['size','Size choices'],['signature','Signature choices'],['frame','Frame choices']];
const TABS = [['prints','Prints'],['text','Words'],['colors','Colours'],['sizes','Sizes'],['options','Print options'],['info','Info sections'],['backups','Backups']];
let tab = 'prints', dirty = false;

/* ---------- helpers ---------- */
function getPath(path) { return path.split('.').reduce((o, k) => o == null ? undefined : o[k], DATA); }
function setPath(path, v) { const ks = path.split('.'), last = ks.pop(); const o = ks.reduce((o, k) => o[k], DATA); o[last] = v; }
function markDirty() { dirty = true; $('#saveBtn').disabled = false; status('You have unsaved changes', 'dirty'); }
function status(t, cls = '') { const s = $('#status'); s.textContent = t; s.className = cls; }
let toastT; function toast(t) { const el = $('#toast'); el.textContent = t; el.classList.add('show'); clearTimeout(toastT); toastT = setTimeout(() => el.classList.remove('show'), 2600); }
const field = (path, label, opts = {}) => {
  const v = getPath(path) ?? '', id = 'f_' + path.replace(/\./g, '_'), hint = opts.hint ? `<span class="hint">${esc(opts.hint)}</span>` : '';
  const inp = opts.area ? `<textarea id="${id}" data-path="${path}">${esc(v)}</textarea>`
    : `<input type="${opts.type || 'text'}" id="${id}" data-path="${path}" value="${esc(v)}"${opts.type === 'number' ? ` data-num step="${opts.step || 1}"` : ''}${opts.ph ? ` placeholder="${esc(opts.ph)}"` : ''}>`;
  return `<div><label for="${id}">${esc(label)}${hint}</label>${inp}</div>`;
};
const moveBtns = (list, i, n) => `<div class="ctrl"><button class="icon" data-act="up" data-list="${list}" data-i="${i}" aria-label="Move up" ${i === 0 ? 'disabled' : ''}>↑</button><button class="icon" data-act="down" data-list="${list}" data-i="${i}" aria-label="Move down" ${i === n - 1 ? 'disabled' : ''}>↓</button><button class="icon" data-act="del" data-list="${list}" data-i="${i}" aria-label="Remove" title="Remove">✕</button></div>`;

/* ---------- tabs ---------- */
function renderTabs() { $('#tabs').innerHTML = TABS.map(([k, l]) => `<button class="tab${k === tab ? ' on' : ''}" data-tab="${k}">${l}</button>`).join(''); }
function render() {
  renderTabs();
  const m = $('#main');
  if (tab === 'prints') {
    const th = samples();
    m.innerHTML = `<p class="intro">Each print hangs in the 3D gallery and appears in the shop. Upload your own image, or keep one of the built-in sample paintings. Images are cropped to a portrait 3:4 shape automatically.</p>
      <div class="prints">${DATA.prints.map((p, i) => {
        const src = p.image ? '../' + p.image : th[((p.sample ?? i) % 9 + 9) % 9];
        return `<div class="pcard"><div>
          <div class="thumb" style="background-image:url('${esc(src)}')"></div>
          <div class="pnum">Print ${i + 1} of ${DATA.prints.length}</div>
          <div class="imgtools">
            <button class="btn small" data-act="upload" data-i="${i}">${p.image ? 'Replace image' : 'Upload image'}</button>
            ${p.image ? `<button class="btn small" data-act="noimg" data-i="${i}">Use sample painting</button>`
              : `<select data-path="prints.${i}.sample" data-num aria-label="Sample painting">${SAMPLE_NAMES.map((n, k) => `<option value="${k}"${k === ((p.sample ?? i) % 9) ? ' selected' : ''}>Sample: ${esc(n)}</option>`).join('')}</select>`}
          </div></div>
          <div>
            ${field(`prints.${i}.title`, 'Title')}
            ${field(`prints.${i}.artist`, 'Artist')}
            <div class="row3">${field(`prints.${i}.year`, 'Year')}${field(`prints.${i}.price`, 'Price', { type: 'number', step: '0.01' })}<div></div></div>
            ${field(`prints.${i}.description`, 'Description', { area: true })}
            <div class="pact"><button class="btn small" data-act="up" data-list="prints" data-i="${i}" ${i === 0 ? 'disabled' : ''}>↑ Move earlier</button>
            <button class="btn small" data-act="down" data-list="prints" data-i="${i}" ${i === DATA.prints.length - 1 ? 'disabled' : ''}>↓ Move later</button>
            <button class="btn small danger" data-act="del" data-list="prints" data-i="${i}">Delete print</button></div>
          </div></div>`;
      }).join('')}</div>
      <p style="margin-top:20px"><button class="btn primary" data-act="addprint">+ Add a new print</button></p>`;
  }
  if (tab === 'text') {
    m.innerHTML = TEXT_GROUPS.map(([g, fs], gi) => `<section class="panel"><h2>${g}</h2><div class="grid2">${fs.map(([k, l]) => field('text.' + k, l)).join('')}</div>
      ${gi === 0 ? `<h2 style="margin-top:22px">Extra menu links</h2><p class="sub">Shown after the gallery and shop links. Use a full web address (https://…) or # for none.</p>
      <div class="list">${DATA.text.navExtra.map((l, i) => `<div class="li li2" style="grid-template-columns:minmax(0,1fr) minmax(0,1.4fr) auto!important">${field(`text.navExtra.${i}.label`, 'Label')}${field(`text.navExtra.${i}.url`, 'Link', { ph: 'https://…' })}${moveBtns('text.navExtra', i, DATA.text.navExtra.length)}</div>`).join('')}</div>
      <button class="btn small" data-act="add" data-list="text.navExtra">+ Add menu link</button>` : ''}</section>`).join('');
  }
  if (tab === 'colors') {
    m.innerHTML = `<section class="panel"><h2>Colours</h2><p class="sub">Click a swatch to pick a colour, or type a code like #3A3550.</p><div class="colors">${COLORS.map(([k, l, h, d]) => {
      const v = /^#[0-9a-f]{6}$/i.test(DATA.colors[k] || '') ? DATA.colors[k] : d;
      return `<div class="col"><input type="color" value="${esc(v)}" data-color="${k}" aria-label="${esc(l)}"><div><label for="c_${k}">${esc(l)}</label><input type="text" id="c_${k}" data-path="colors.${k}" value="${esc(DATA.colors[k] ?? d)}">${h ? `<div class="hint" style="margin:4px 0 0">${esc(h)}</div>` : ''}</div></div>`;
    }).join('')}</div><p style="margin-top:16px"><button class="btn small" data-act="resetcolors">Reset all colours to the original</button></p></section>`;
  }
  if (tab === 'sizes') {
    m.innerHTML = `<section class="panel"><h2>Sizes</h2><p class="sub">Drag a slider or type a number.</p>${SIZES.map(([k, l, h, lo, hi, st, d]) => {
      const v = DATA.sizes[k] ?? d;
      return `<div class="size"><div><label for="s_${k}">${esc(l)}<span class="hint">${esc(h)}</span></label><input type="range" min="${lo}" max="${hi}" step="${st}" value="${esc(v)}" data-range="${k}" aria-label="${esc(l)}"></div>
        <input type="number" id="s_${k}" min="${lo}" max="${hi}" step="${st}" value="${esc(v)}" data-path="sizes.${k}" data-num></div>`;
    }).join('')}</section>`;
  }
  if (tab === 'options') {
    m.innerHTML = `<p class="intro">These are the choices on each print page. The first choice in each group is selected by default. A size can add to the print's price.</p>` +
      OPTION_GROUPS.map(([k, l]) => {
        const g = DATA.options[k], vals = g.values;
        return `<section class="panel"><h2>${l}</h2>${field(`options.${k}.label`, 'Group name shown on the page')}
          <div class="list" style="margin-top:8px">${vals.map((v, i) => k === 'size'
            ? `<div class="li li2">${field(`options.size.values.${i}.name`, 'Size name')}${field(`options.size.values.${i}.extra`, 'Extra price', { type: 'number', step: '0.01' })}${moveBtns(`options.size.values`, i, vals.length)}</div>`
            : `<div class="li">${field(`options.${k}.values.${i}`, 'Choice ' + (i + 1))}${moveBtns(`options.${k}.values`, i, vals.length)}</div>`).join('')}</div>
          <button class="btn small" data-act="add" data-list="options.${k}.values">+ Add choice</button>
          ${k === 'frame' ? '<p class="sub" style="margin-top:10px">The small preview cycles through three styles: plain, wooden frame, black frame.</p>' : ''}</section>`;
      }).join('');
  }
  if (tab === 'info') {
    m.innerHTML = `<section class="panel"><h2>Info sections</h2><p class="sub">The fold-out sections under the Add to bag button.</p>
      <div class="list">${DATA.accordion.map((a, i) => `<div class="li"><div>${field(`accordion.${i}.title`, 'Heading')}${field(`accordion.${i}.body`, 'Text', { area: true })}</div>${moveBtns('accordion', i, DATA.accordion.length)}</div>`).join('')}</div>
      <button class="btn small" data-act="add" data-list="accordion">+ Add section</button></section>`;
  }
  if (tab === 'backups') {
    m.innerHTML = `<section class="panel"><h2>Backups</h2><p class="sub">A copy is kept every time you save (the latest 30). Restoring puts the site back to that version straight away.</p><div id="bkList"><p class="sub">Loading…</p></div></section>`;
    loadBackups();
  }
}

/* ---------- editing ---------- */
document.addEventListener('input', e => {
  const t = e.target;
  if (t.dataset.path) {
    let v = t.value;
    if (t.hasAttribute('data-num')) { v = parseFloat(v); if (!Number.isFinite(v)) v = 0; }
    setPath(t.dataset.path, v); markDirty();
    if (t.dataset.path.startsWith('colors.') && /^#[0-9a-f]{6}$/i.test(t.value)) { const sw = document.querySelector(`[data-color="${t.dataset.path.slice(7)}"]`); if (sw) sw.value = t.value; }
    if (t.dataset.path.startsWith('sizes.')) { const r = document.querySelector(`[data-range="${t.dataset.path.slice(6)}"]`); if (r) r.value = t.value; }
    if (/^prints\.\d+\.sample$/.test(t.dataset.path)) render();
  } else if (t.dataset.color) {
    DATA.colors[t.dataset.color] = t.value.toUpperCase(); $('#c_' + t.dataset.color).value = t.value.toUpperCase(); markDirty();
  } else if (t.dataset.range) {
    DATA.sizes[t.dataset.range] = parseFloat(t.value); $('#s_' + t.dataset.range).value = t.value; markDirty();
  }
});
const delArm = new Map();
let uploadIdx = -1;
document.addEventListener('click', e => {
  const tb = e.target.closest('[data-tab]');
  if (tb) { tab = tb.dataset.tab; render(); scrollTo(0, 0); return; }
  const b = e.target.closest('[data-act]'); if (!b || b.disabled) return;
  const act = b.dataset.act, i = +b.dataset.i, list = b.dataset.list ? getPath(b.dataset.list) : null;
  if (act === 'up' && i > 0) { [list[i - 1], list[i]] = [list[i], list[i - 1]]; markDirty(); render(); }
  if (act === 'down' && i < list.length - 1) { [list[i + 1], list[i]] = [list[i], list[i + 1]]; markDirty(); render(); }
  if (act === 'del') {
    if (b.dataset.list === 'prints' && DATA.prints.length <= 1) { toast('The gallery needs at least one print.'); return; }
    const key = b.dataset.list + i;
    if (!delArm.get(key)) { delArm.set(key, true); const old = b.textContent; b.textContent = b.classList.contains('icon') ? '?' : 'Click again to delete';
      b.title = 'Click again to remove'; setTimeout(() => { delArm.delete(key); if (b.isConnected) b.textContent = old; }, 3000); return; }
    delArm.delete(key); list.splice(i, 1); markDirty(); render();
  }
  if (act === 'add') {
    const L = b.dataset.list;
    list.push(L === 'text.navExtra' ? { label: 'New link', url: '#' } : L === 'accordion' ? { title: 'New section', body: '' } : L === 'options.size.values' ? { name: 'New size', extra: 0 } : 'New choice');
    markDirty(); render();
  }
  if (act === 'addprint') {
    const n = DATA.prints.length;
    DATA.prints.push({ title: 'New print', artist: 'Artist name', year: new Date().getFullYear(), price: 50, description: '', image: '', sample: n % 9 });
    markDirty(); render(); setTimeout(() => { const cards = document.querySelectorAll('.pcard'); cards[cards.length - 1]?.scrollIntoView({ behavior: 'smooth', block: 'center' }); }, 50);
  }
  if (act === 'noimg') { DATA.prints[i].image = ''; markDirty(); render(); }
  if (act === 'upload') { uploadIdx = i; $('#filePick').value = ''; $('#filePick').click(); }
  if (act === 'resetcolors') { COLORS.forEach(([k, , , d]) => { DATA.colors[k] = d; }); markDirty(); render(); }
  if (act === 'restore') restoreBackup(b);
});

/* ---------- image upload (big photos are shrunk in the browser first) ---------- */
async function shrink(file) {
  if (file.type === 'image/gif') return file;
  try {
    const bmp = await createImageBitmap(file), max = 2400, k = Math.min(1, max / Math.max(bmp.width, bmp.height));
    if (k === 1 && file.size < 2.5e6) return file;
    const cv = document.createElement('canvas'); cv.width = Math.round(bmp.width * k); cv.height = Math.round(bmp.height * k);
    cv.getContext('2d').drawImage(bmp, 0, 0, cv.width, cv.height);
    let blob = await new Promise(r => cv.toBlob(r, 'image/webp', .9));
    if (!blob || blob.type !== 'image/webp') blob = await new Promise(r => cv.toBlob(r, 'image/jpeg', .9));
    return blob ? new File([blob], 'image.' + (blob.type === 'image/webp' ? 'webp' : 'jpg'), { type: blob.type }) : file;
  } catch (e) { return file; }
}
$('#filePick').addEventListener('change', async e => {
  const file = e.target.files[0], i = uploadIdx; if (!file || i < 0) return;
  const btn = document.querySelector(`[data-act="upload"][data-i="${i}"]`); if (btn) { btn.disabled = true; btn.textContent = 'Uploading…'; }
  try {
    const fd = new FormData(); fd.append('file', await shrink(file)); fd.append('csrf', CSRF);
    const r = await fetch('?action=upload', { method: 'POST', body: fd, headers: { 'X-CSRF': CSRF } });
    const j = await r.json().catch(() => ({ error: 'The server did not answer properly.' }));
    if (!r.ok || !j.url) throw new Error(j.error || 'Upload failed.');
    DATA.prints[i].image = j.url; markDirty(); render(); toast('Image uploaded. Press Save changes to publish it.');
  } catch (err) { toast(err.message); if (btn) { btn.disabled = false; btn.textContent = 'Upload image'; } }
});

/* ---------- save ---------- */
async function save() {
  if (!dirty) return;
  const btn = $('#saveBtn'); btn.disabled = true; status('Saving…');
  try {
    const r = await fetch('?action=save', { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-CSRF': CSRF }, body: JSON.stringify(DATA) });
    const j = await r.json().catch(() => ({ error: 'The server did not answer properly.' }));
    if (!r.ok) throw new Error(j.error || 'Save failed.');
    dirty = false; status('Saved at ' + j.saved, 'ok'); toast('Saved. Reload the site to see your changes.');
  } catch (err) { btn.disabled = false; status(err.message, 'bad'); toast(err.message); }
}
$('#saveBtn').addEventListener('click', save);
addEventListener('keydown', e => { if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 's') { e.preventDefault(); save(); } });
addEventListener('beforeunload', e => { if (dirty) { e.preventDefault(); e.returnValue = ''; } });

/* ---------- backups ---------- */
async function api(action, body) {
  const fd = new FormData(); fd.append('csrf', CSRF); Object.entries(body || {}).forEach(([k, v]) => fd.append(k, v));
  const r = await fetch('?action=' + action, { method: 'POST', body: fd, headers: { 'X-CSRF': CSRF } });
  const j = await r.json().catch(() => ({ error: 'The server did not answer properly.' }));
  if (!r.ok) throw new Error(j.error || 'Something went wrong.'); return j;
}
async function loadBackups() {
  try {
    const j = await api('backups'), el = $('#bkList'); if (!el) return;
    el.innerHTML = j.backups.length ? j.backups.map(b => `<div class="bk"><span>${esc(b.time)}</span><button class="btn small" data-act="restore" data-name="${esc(b.name)}">Restore this version</button></div>`).join('')
      : '<p class="sub">No backups yet. One is made each time you save.</p>';
  } catch (err) { const el = $('#bkList'); if (el) el.innerHTML = `<p class="sub">${esc(err.message)}</p>`; }
}
async function restoreBackup(b) {
  if (!b.dataset.armed) { b.dataset.armed = '1'; b.textContent = 'Click again to restore'; setTimeout(() => { if (b.isConnected) { delete b.dataset.armed; b.textContent = 'Restore this version'; } }, 3000); return; }
  try { await api('restore', { name: b.dataset.name }); dirty = false; location.reload(); }
  catch (err) { toast(err.message); }
}

render();
}
</script>
<?php endif; ?>
</body>
</html>
