<?php
// 3D SPACE — серверна частина (PHP + SQLite). Замінює Supabase:
// вхід/реєстрація, керування учнями, права доступу до уроків і файлів, завантаження файлів.
// Паролі зберігаються лише як хеш (password_hash), у відкритому вигляді — ніде.
declare(strict_types=1);
@ini_set('display_errors', '0');

$CFG = require __DIR__ . '/config.php';
$DATA = rtrim((string)($CFG['data_dir'] ?? (__DIR__ . '/data')), '/\\');
$HTTPS = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') || (($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '') === 'https');

/* ---------- таблиці: дозволені колонки та типи ---------- */
$T = [
    'profiles'        => ['cols' => []],
    'courses'         => ['id' => 1, 'cols' => ['n', 'title', 'description', 'cover_path', 'is_open', 'archived'], 'bool' => ['is_open', 'archived'], 'int' => ['n']],
    'groups'          => ['id' => 1, 'cols' => ['course_id', 'name', 'start_date', 'telegram_url', 'zoom_url', 'archived'], 'bool' => ['archived']],
    'enrollments'     => ['id' => 1, 'cols' => ['student_id', 'group_id', 'course_id'], 'ts' => 'created_at'],
    'lessons'         => ['id' => 1, 'cols' => ['course_id', 'n', 'title', 'description', 'goal', 'tools', 'materials', 'video_short', 'video_short_path', 'video_main', 'video_main_path', 'task', 'extra', 'refs', 'open_all'], 'bool' => ['open_all'], 'json' => ['refs'], 'int' => ['n']],
    'lesson_access'   => ['cols' => ['lesson_id', 'group_id', 'student_id']],
    'schedule'        => ['id' => 1, 'cols' => ['title', 'description', 'starts_at', 'zoom_url', 'cancelled'], 'bool' => ['cancelled']],
    'schedule_groups' => ['cols' => ['schedule_id', 'group_id']],
    'resources'       => ['id' => 1, 'cols' => ['title', 'description', 'category', 'subcategory', 'preview_path', 'file_path', 'file_name', 'format', 'size_bytes', 'lesson_id', 'course_id'], 'int' => ['size_bytes'], 'ts' => 'created_at'],
    'resource_groups' => ['cols' => ['resource_id', 'group_id']],
    'progress'        => ['cols' => ['student_id', 'lesson_id'], 'ts' => 'completed_at'],
];

/* Права доступу учня (аналог RLS у Supabase). :me — id поточного користувача. */
$VIS = [
    'profiles'        => 'id=:me',
    'courses'         => 'is_open=1 AND id IN (SELECT course_id FROM enrollments WHERE student_id=:me)',
    'groups'          => 'id IN (SELECT group_id FROM enrollments WHERE student_id=:me)',
    'enrollments'     => 'student_id=:me',
    'lessons'         => 'id IN (SELECT le.id FROM lessons le JOIN courses c ON c.id=le.course_id JOIN enrollments e ON e.course_id=le.course_id AND e.student_id=:me WHERE c.is_open=1 AND (le.open_all=1 OR EXISTS(SELECT 1 FROM lesson_access a WHERE a.lesson_id=le.id AND (a.student_id=:me OR a.group_id=e.group_id))))',
    'lesson_access'   => '0',
    'schedule'        => 'id IN (SELECT sg.schedule_id FROM schedule_groups sg WHERE sg.group_id IN (SELECT group_id FROM enrollments WHERE student_id=:me))',
    'schedule_groups' => 'group_id IN (SELECT group_id FROM enrollments WHERE student_id=:me)',
    'resources'       => 'id IN (SELECT x.id FROM resources x JOIN enrollments e ON e.student_id=:me AND (x.course_id IS NULL OR x.course_id=e.course_id) WHERE (NOT EXISTS(SELECT 1 FROM resource_groups g WHERE g.resource_id=x.id) OR EXISTS(SELECT 1 FROM resource_groups g WHERE g.resource_id=x.id AND g.group_id=e.group_id)))',
    'resource_groups' => '0',
    'progress'        => 'student_id=:me',
];

/* ---------- відповіді ---------- */
function out($data = null, int $code = 200): void
{
    http_response_code($code);
    header('Content-Type: application/json; charset=utf-8');
    header('Cache-Control: no-store');
    echo json_encode(['data' => $data], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    exit;
}
function fail(string $msg, int $code = 400): void
{
    http_response_code($code);
    header('Content-Type: application/json; charset=utf-8');
    header('Cache-Control: no-store');
    echo json_encode(['error' => $msg], JSON_UNESCAPED_UNICODE);
    exit;
}
function now_iso(): string { return gmdate('Y-m-d\TH:i:s') . '.000Z'; }
function uuid(): string
{
    $d = random_bytes(16);
    $d[6] = chr((ord($d[6]) & 0x0f) | 0x40);
    $d[8] = chr((ord($d[8]) & 0x3f) | 0x80);
    return vsprintf('%s%s-%s-%s-%s-%s%s%s', str_split(bin2hex($d), 4));
}
function is_list(array $a): bool { return array_values($a) === $a; }
function cut(string $s, int $n): string { return function_exists('mb_substr') ? mb_substr($s, 0, $n) : substr($s, 0, $n); }

/* ---------- база даних ---------- */
function db(): PDO
{
    global $DATA;
    static $pdo = null;
    if ($pdo) return $pdo;
    if (!is_dir($DATA)) @mkdir($DATA, 0750, true);
    if (!is_dir($DATA . '/uploads')) @mkdir($DATA . '/uploads', 0750, true);
    if (!is_file($DATA . '/.htaccess')) {
        @file_put_contents($DATA . '/.htaccess', "<IfModule mod_authz_core.c>\nRequire all denied\n</IfModule>\n<IfModule !mod_authz_core.c>\nOrder deny,allow\nDeny from all\n</IfModule>\n");
        @file_put_contents($DATA . '/index.html', '');
    }
    $pdo = new PDO('sqlite:' . $DATA . '/app.sqlite');
    $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
    $pdo->setAttribute(PDO::ATTR_DEFAULT_FETCH_MODE, PDO::FETCH_ASSOC);
    $pdo->exec('PRAGMA foreign_keys=ON');
    $pdo->exec('PRAGMA busy_timeout=5000');
    $has = $pdo->query("SELECT name FROM sqlite_master WHERE type='table' AND name='profiles'")->fetch();
    if (!$has) init_schema($pdo);
    return $pdo;
}

function init_schema(PDO $pdo): void
{
    $sql = <<<'SQL'
CREATE TABLE profiles(
  id TEXT PRIMARY KEY, login TEXT UNIQUE NOT NULL, full_name TEXT NOT NULL DEFAULT '',
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'student' CHECK (role IN ('admin','student')),
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('pending','active','paused','blocked')),
  last_seen TEXT, created_at TEXT NOT NULL);
CREATE TABLE courses(
  id TEXT PRIMARY KEY, n INTEGER NOT NULL, title TEXT NOT NULL, description TEXT DEFAULT '',
  cover_path TEXT, is_open INTEGER NOT NULL DEFAULT 0, archived INTEGER NOT NULL DEFAULT 0);
CREATE TABLE "groups"(
  id TEXT PRIMARY KEY, course_id TEXT NOT NULL REFERENCES courses(id) ON DELETE CASCADE,
  name TEXT NOT NULL, start_date TEXT, telegram_url TEXT, zoom_url TEXT, archived INTEGER NOT NULL DEFAULT 0);
CREATE TABLE enrollments(
  id TEXT PRIMARY KEY,
  student_id TEXT NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
  group_id TEXT NOT NULL REFERENCES "groups"(id) ON DELETE CASCADE,
  course_id TEXT NOT NULL REFERENCES courses(id) ON DELETE CASCADE,
  created_at TEXT NOT NULL, UNIQUE(student_id, group_id));
CREATE TABLE lessons(
  id TEXT PRIMARY KEY, course_id TEXT NOT NULL REFERENCES courses(id) ON DELETE CASCADE,
  n INTEGER NOT NULL DEFAULT 1, title TEXT NOT NULL, description TEXT DEFAULT '', goal TEXT DEFAULT '', tools TEXT DEFAULT '',
  materials TEXT DEFAULT '', video_short TEXT, video_short_path TEXT, video_main TEXT, video_main_path TEXT,
  task TEXT DEFAULT '', extra TEXT DEFAULT '', refs TEXT NOT NULL DEFAULT '[]', open_all INTEGER NOT NULL DEFAULT 0);
CREATE TABLE lesson_access(
  lesson_id TEXT NOT NULL REFERENCES lessons(id) ON DELETE CASCADE,
  group_id TEXT REFERENCES "groups"(id) ON DELETE CASCADE,
  student_id TEXT REFERENCES profiles(id) ON DELETE CASCADE,
  CHECK ((group_id IS NULL) <> (student_id IS NULL)));
CREATE TABLE schedule(
  id TEXT PRIMARY KEY, title TEXT NOT NULL, description TEXT DEFAULT '',
  starts_at TEXT NOT NULL, zoom_url TEXT, cancelled INTEGER NOT NULL DEFAULT 0);
CREATE TABLE schedule_groups(
  schedule_id TEXT NOT NULL REFERENCES schedule(id) ON DELETE CASCADE,
  group_id TEXT NOT NULL REFERENCES "groups"(id) ON DELETE CASCADE,
  PRIMARY KEY(schedule_id, group_id));
CREATE TABLE resources(
  id TEXT PRIMARY KEY, title TEXT NOT NULL, description TEXT DEFAULT '',
  category TEXT NOT NULL, subcategory TEXT, preview_path TEXT, file_path TEXT NOT NULL, file_name TEXT,
  format TEXT, size_bytes INTEGER, lesson_id TEXT REFERENCES lessons(id) ON DELETE SET NULL,
  course_id TEXT REFERENCES courses(id) ON DELETE CASCADE, created_at TEXT NOT NULL);
CREATE TABLE resource_groups(
  resource_id TEXT NOT NULL REFERENCES resources(id) ON DELETE CASCADE,
  group_id TEXT NOT NULL REFERENCES "groups"(id) ON DELETE CASCADE,
  PRIMARY KEY(resource_id, group_id));
CREATE TABLE progress(
  student_id TEXT NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
  lesson_id TEXT NOT NULL REFERENCES lessons(id) ON DELETE CASCADE,
  completed_at TEXT NOT NULL, PRIMARY KEY(student_id, lesson_id));
CREATE TABLE sessions(
  token TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES profiles(id) ON DELETE CASCADE, expires_at INTEGER NOT NULL);
CREATE TABLE throttle(kind TEXT NOT NULL, ip TEXT NOT NULL, ts INTEGER NOT NULL);
CREATE INDEX throttle_i ON throttle(kind, ip, ts);
SQL;
    $pdo->exec($sql);
    $st = $pdo->prepare('INSERT INTO courses(id,n,title) VALUES(?,?,?)');
    for ($i = 1; $i <= 10; $i++) $st->execute([uuid(), $i, 'Курс ' . $i]);
}

function run(string $sql, array $par = []): PDOStatement
{
    // передаємо лише ті параметри, що реально є в запиті
    preg_match_all('/:[A-Za-z_][A-Za-z0-9_]*/', $sql, $m);
    $used = array_flip($m[0]);
    foreach ($par as $k => $v) if (!isset($used[$k])) unset($par[$k]);
    $st = db()->prepare($sql);
    $st->execute($par);
    return $st;
}

/* ---------- обмеження частоти (захист від підбору паролів і спаму) ---------- */
function ip(): string { return substr((string)($_SERVER['REMOTE_ADDR'] ?? '0'), 0, 64); }
function throttle_check(string $kind, int $max, int $window): void
{
    $n = (int)run('SELECT COUNT(*) FROM throttle WHERE kind=:k AND ip=:i AND ts>:t', [':k' => $kind, ':i' => ip(), ':t' => time() - $window])->fetchColumn();
    if ($n >= $max) fail('Забагато спроб. Спробуйте пізніше.', 429);
}
function throttle_hit(string $kind): void
{
    run('DELETE FROM throttle WHERE ts<:t', [':t' => time() - 86400]);
    run('INSERT INTO throttle(kind,ip,ts) VALUES(:k,:i,:t)', [':k' => $kind, ':i' => ip(), ':t' => time()]);
}

/* ---------- сесії ---------- */
function start_session(string $uid): void
{
    global $HTTPS;
    $tok = bin2hex(random_bytes(32));
    $exp = time() + 30 * 86400;
    run('DELETE FROM sessions WHERE expires_at<:t', [':t' => time()]);
    run('INSERT INTO sessions(token,user_id,expires_at) VALUES(:t,:u,:e)', [':t' => hash('sha256', $tok), ':u' => $uid, ':e' => $exp]);
    setcookie('sid', $tok, ['expires' => $exp, 'path' => '/', 'httponly' => true, 'samesite' => 'Lax', 'secure' => $HTTPS]);
}
function end_session(): void
{
    global $HTTPS;
    if (!empty($_COOKIE['sid'])) run('DELETE FROM sessions WHERE token=:t', [':t' => hash('sha256', (string)$_COOKIE['sid'])]);
    setcookie('sid', '', ['expires' => time() - 3600, 'path' => '/', 'httponly' => true, 'samesite' => 'Lax', 'secure' => $HTTPS]);
}
function current_user(): ?array
{
    if (empty($_COOKIE['sid']) || !is_string($_COOKIE['sid'])) return null;
    $r = run('SELECT p.id,p.login,p.full_name,p.role,p.status,p.last_seen,p.created_at FROM sessions s JOIN profiles p ON p.id=s.user_id WHERE s.token=:t AND s.expires_at>:n',
        [':t' => hash('sha256', $_COOKIE['sid']), ':n' => time()])->fetch();
    if (!$r) return null;
    if ($r['status'] === 'blocked') { end_session(); return null; } // заблокований одразу втрачає сесію
    return $r;
}
function is_admin(?array $u): bool { return $u && $u['role'] === 'admin' && $u['status'] === 'active'; }
function need_admin(?array $u): void { if (!is_admin($u)) fail('Лише для адміністратора', 403); }

function valid_login(string $l): bool { return (bool)preg_match('/^[a-z0-9._-]{3,30}$/', $l); }
function valid_pass(string $p, int $min = 6): bool { return strlen($p) >= $min && strlen($p) <= 128; }

/* ---------- права доступу ---------- */
function vis_where(string $t, array $me): string
{
    global $VIS;
    if (is_admin($me)) return '1';
    if (!isset($VIS[$t])) return '0';
    if ($me['status'] !== 'active' && $t !== 'profiles' && $t !== 'enrollments') return '0';
    return $VIS[$t];
}

function col_ok(string $t, string $c): bool
{
    global $T;
    return $c === 'id' ? !empty($T[$t]['id']) : in_array($c, $T[$t]['cols'], true);
}

function to_db(string $t, string $c, $v)
{
    global $T;
    if (in_array($c, $T[$t]['bool'] ?? [], true)) return $v ? 1 : 0;
    if (in_array($c, $T[$t]['json'] ?? [], true)) return json_encode(is_array($v) ? array_values($v) : [], JSON_UNESCAPED_UNICODE);
    if (is_array($v)) return null;
    return $v;
}
function from_db(string $t, array $r): array
{
    global $T;
    $m = $T[$t];
    foreach ($m['bool'] ?? [] as $c) if (array_key_exists($c, $r)) $r[$c] = (bool)$r[$c];
    foreach ($m['json'] ?? [] as $c) if (array_key_exists($c, $r)) { $d = json_decode((string)$r[$c], true); $r[$c] = is_array($d) ? $d : []; }
    foreach ($m['int'] ?? [] as $c) if (array_key_exists($c, $r) && $r[$c] !== null) $r[$c] = (int)$r[$c];
    return $r;
}

/* WHERE з фільтрів клієнта (eq / in) + права доступу */
function build_where(string $t, array $filters, array $me, array &$par): string
{
    $w = ['(' . vis_where($t, $me) . ')'];
    $par[':me'] = $me['id'];
    foreach ($filters as $i => $f) {
        if (!is_array($f) || count($f) !== 3) fail('Некоректний фільтр');
        [$c, $op, $v] = array_values($f);
        if (!is_string($c) || !col_ok($t, $c)) fail('Некоректний фільтр');
        if ($op === 'eq') {
            if (!is_scalar($v)) fail('Некоректний фільтр');
            $w[] = '"' . $c . '"=:f' . $i;
            $par[':f' . $i] = $v;
        } elseif ($op === 'in') {
            if (!is_array($v) || !$v) { $w[] = '0'; continue; }
            $ph = [];
            foreach (array_values($v) as $j => $x) {
                if (!is_scalar($x)) fail('Некоректний фільтр');
                $ph[] = ':f' . $i . '_' . $j;
                $par[':f' . $i . '_' . $j] = $x;
            }
            $w[] = '"' . $c . '" IN (' . implode(',', $ph) . ')';
        } else fail('Некоректний фільтр');
    }
    return implode(' AND ', $w);
}

function db_error(PDOException $e): void
{
    $m = $e->getMessage();
    error_log('3dspace db: ' . $m);
    if (strpos($m, 'profiles.login') !== false) fail('Такий логін уже зайнятий');
    if (strpos($m, 'UNIQUE') !== false || strpos($m, 'PRIMARY KEY') !== false) fail('Такий запис уже існує');
    if (strpos($m, 'FOREIGN KEY') !== false) fail('Пов’язаний запис не знайдено');
    if (strpos($m, 'NOT NULL') !== false) fail('Заповніть обов’язкові поля');
    fail('Помилка бази даних', 500);
}

/* ---------- файли ---------- */
function file_allowed(array $me, string $p): bool
{
    global $VIS;
    if (is_admin($me)) return true;
    if ($me['status'] !== 'active') return false;
    $par = [':me' => $me['id'], ':p' => $p];
    if (run('SELECT 1 FROM courses WHERE cover_path=:p AND (' . $VIS['courses'] . ') LIMIT 1', $par)->fetch()) return true;
    if (run('SELECT 1 FROM resources WHERE (file_path=:p OR preview_path=:p) AND (' . $VIS['resources'] . ') LIMIT 1', $par)->fetch()) return true;
    $rows = run('SELECT video_short_path,video_main_path,refs FROM lessons WHERE (video_short_path=:p OR video_main_path=:p OR refs LIKE :l) AND (' . $VIS['lessons'] . ')',
        $par + [':l' => '%"' . $p . '"%'])->fetchAll();
    foreach ($rows as $r) {
        if ($r['video_short_path'] === $p || $r['video_main_path'] === $p) return true;
        $refs = json_decode((string)$r['refs'], true);
        if (is_array($refs) && in_array($p, $refs, true)) return true;
    }
    return false;
}

function serve_file(string $path, string $dl): void
{
    $inline = ['jpg' => 'image/jpeg', 'jpeg' => 'image/jpeg', 'png' => 'image/png', 'gif' => 'image/gif', 'webp' => 'image/webp', 'avif' => 'image/avif',
        'mp4' => 'video/mp4', 'm4v' => 'video/mp4', 'webm' => 'video/webm', 'mov' => 'video/quicktime', 'mp3' => 'audio/mpeg'];
    $ext = strtolower(pathinfo($path, PATHINFO_EXTENSION));
    $mime = $inline[$ext] ?? 'application/octet-stream';
    $attach = $dl !== '' || !isset($inline[$ext]);
    $name = $dl !== '' ? $dl : basename($path);
    $ascii = preg_replace('/[^\x20-\x7e]|["\\\\]/', '_', $name);
    $size = filesize($path);
    $start = 0; $end = $size - 1; $code = 200;
    if ($size > 0 && isset($_SERVER['HTTP_RANGE']) && preg_match('/bytes=(\d*)-(\d*)/', $_SERVER['HTTP_RANGE'], $m)) {
        if ($m[1] === '' && $m[2] !== '') $start = max(0, $size - (int)$m[2]);
        elseif ($m[1] !== '') { $start = (int)$m[1]; if ($m[2] !== '') $end = min($end, (int)$m[2]); }
        if ($start > $end || $start >= $size) { http_response_code(416); header('Content-Range: bytes */' . $size); exit; }
        $code = 206;
        header('Content-Range: bytes ' . $start . '-' . $end . '/' . $size);
    }
    @ini_set('zlib.output_compression', '0');
    while (ob_get_level()) ob_end_clean();
    @set_time_limit(0);
    http_response_code($code);
    header('Content-Type: ' . $mime);
    header('Content-Length: ' . ($size > 0 ? $end - $start + 1 : 0));
    header('Accept-Ranges: bytes');
    header('Cache-Control: private, max-age=3600');
    header('X-Content-Type-Options: nosniff');
    header("Content-Security-Policy: sandbox");
    header('Content-Disposition: ' . ($attach ? 'attachment' : 'inline') . '; filename="' . $ascii . '"; filename*=UTF-8\'\'' . rawurlencode($name));
    $fp = fopen($path, 'rb');
    if ($size > 0) {
        fseek($fp, $start);
        $left = $end - $start + 1;
        while ($left > 0 && !feof($fp)) {
            $chunk = fread($fp, min(131072, $left));
            if ($chunk === false) break;
            echo $chunk;
            $left -= strlen($chunk);
            flush();
        }
    }
    fclose($fp);
    exit;
}

/* ============================ ТОЧКА ВХОДУ ============================ */
try {
    $me = current_user();

    // --- завантаження файлу за посиланням api.php?f=ім'я[&dl=назва] ---
    if ($_SERVER['REQUEST_METHOD'] === 'GET' && isset($_GET['f'])) {
        $p = (string)$_GET['f'];
        if (!$me || !preg_match('/^[A-Za-z0-9._-]{1,200}$/', $p) || !file_allowed($me, $p)) { http_response_code(403); exit('Forbidden'); }
        $path = $DATA . '/uploads/' . $p;
        if (!is_file($path)) { http_response_code(404); exit('Not found'); }
        serve_file($path, isset($_GET['dl']) ? (string)$_GET['dl'] : '');
    }

    if ($_SERVER['REQUEST_METHOD'] !== 'POST') fail('Метод не підтримується', 405);
    if (($_SERVER['HTTP_X_REQUESTED_WITH'] ?? '') !== '3dspace') fail('Заборонено', 403); // захист від CSRF

    // --- завантаження файлу (multipart) ---
    if (isset($_POST['a']) && $_POST['a'] === 'upload') {
        need_admin($me);
        if (empty($_FILES['file']) || !is_array($_FILES['file'])) fail('Файл не отримано');
        $f = $_FILES['file'];
        if ($f['error'] === UPLOAD_ERR_INI_SIZE || $f['error'] === UPLOAD_ERR_FORM_SIZE)
            fail('Файл завеликий для налаштувань хостингу (ліміт ' . ini_get('upload_max_filesize') . '). Для великих відео дайте посилання.');
        if ($f['error'] !== UPLOAD_ERR_OK || !is_uploaded_file($f['tmp_name'])) fail('Не вдалося завантажити файл');
        $orig = (string)$f['name'];
        $safe = preg_replace('/[^A-Za-z0-9._-]/', '_', basename($orig));
        $safe = substr(ltrim($safe, '.'), -100);
        if ($safe === '' || $safe === false) $safe = 'file';
        $ext = strtolower(pathinfo($safe, PATHINFO_EXTENSION));
        if (in_array($ext, ['php', 'phtml', 'phar', 'php3', 'php4', 'php5', 'php7', 'phps', 'pht', 'pl', 'cgi', 'asp', 'aspx', 'jsp', 'sh', 'htaccess'], true)) $safe .= '.bin';
        $name = bin2hex(random_bytes(8)) . '-' . $safe;
        if (!move_uploaded_file($f['tmp_name'], $DATA . '/uploads/' . $name)) fail('Не вдалося зберегти файл на сервері', 500);
        out(['p' => $name, 'n' => $orig, 's' => (int)$f['size']]);
    }

    $in = json_decode((string)file_get_contents('php://input'), true);
    if (!is_array($in)) fail('Некоректний запит');
    $a = (string)($in['a'] ?? '');

    /* --- стан сесії --- */
    if ($a === 'me') {
        $needs = !run("SELECT 1 FROM profiles WHERE role='admin' LIMIT 1")->fetch();
        out(['user' => $me, 'needsSetup' => $needs]);
    }

    /* --- перший адміністратор / скидання пароля адміністратора (за кодом із config.php) --- */
    if ($a === 'setup') {
        $key = (string)($CFG['setup_key'] ?? '');
        if ($key === '' || $key === 'CHANGE-ME' || strlen($key) < 8) fail('Спочатку задайте setup_key (мінімум 8 символів) у файлі config.php');
        throttle_check('setup', 10, 900);
        if (!hash_equals($key, (string)($in['key'] ?? ''))) { throttle_hit('setup'); fail('Невірний код встановлення', 403); }
        $login = strtolower(trim((string)($in['login'] ?? '')));
        $pass = (string)($in['password'] ?? '');
        if (!valid_login($login)) fail('Логін: 3–30 символів a-z, 0-9, . _ -');
        if (!valid_pass($pass, 8)) fail('Пароль адміністратора — щонайменше 8 символів');
        $hash = password_hash($pass, PASSWORD_DEFAULT);
        $ex = run('SELECT id,role FROM profiles WHERE login=:l', [':l' => $login])->fetch();
        if ($ex && $ex['role'] !== 'admin') fail('Цей логін зайнятий учнем');
        if ($ex) {
            run("UPDATE profiles SET password_hash=:h,status='active' WHERE id=:i", [':h' => $hash, ':i' => $ex['id']]);
            run('DELETE FROM sessions WHERE user_id=:i', [':i' => $ex['id']]);
            $uid = $ex['id'];
        } else {
            $uid = uuid();
            run("INSERT INTO profiles(id,login,full_name,password_hash,role,status,created_at) VALUES(:i,:l,'Адміністратор',:h,'admin','active',:c)",
                [':i' => $uid, ':l' => $login, ':h' => $hash, ':c' => now_iso()]);
        }
        start_session($uid);
        out(['ok' => true]);
    }

    /* --- реєстрація учня (статус «Очікує підтвердження») --- */
    if ($a === 'signup') {
        throttle_check('signup', 5, 3600);
        $login = strtolower(trim((string)($in['login'] ?? '')));
        $pass = (string)($in['password'] ?? '');
        $fn = trim((string)($in['full_name'] ?? ''));
        if ($fn === '') fail('Вкажіть прізвище та ім’я');
        if (!valid_login($login)) fail('Логін: 3–30 символів a-z, 0-9, . _ -');
        if (!valid_pass($pass)) fail('Пароль щонайменше 6 символів');
        if (run('SELECT 1 FROM profiles WHERE login=:l', [':l' => $login])->fetch()) fail('Такий логін уже зайнятий');
        $uid = uuid();
        run("INSERT INTO profiles(id,login,full_name,password_hash,role,status,created_at) VALUES(:i,:l,:f,:h,'student','pending',:c)",
            [':i' => $uid, ':l' => $login, ':f' => cut($fn, 120), ':h' => password_hash($pass, PASSWORD_DEFAULT), ':c' => now_iso()]);
        throttle_hit('signup');
        start_session($uid);
        out(['ok' => true]);
    }

    /* --- вхід --- */
    if ($a === 'login') {
        throttle_check('login', 10, 900);
        $login = strtolower(trim((string)($in['login'] ?? '')));
        $pass = (string)($in['password'] ?? '');
        $r = run('SELECT id,password_hash,status FROM profiles WHERE login=:l', [':l' => $login])->fetch();
        $ok = $r ? password_verify($pass, $r['password_hash']) : false;
        if (!$r || !$ok) { throttle_hit('login'); fail('Невірний логін або пароль', 401); }
        if ($r['status'] === 'blocked') fail('Обліковий запис заблоковано. Зверніться до адміністратора.', 403);
        if (password_needs_rehash($r['password_hash'], PASSWORD_DEFAULT))
            run('UPDATE profiles SET password_hash=:h WHERE id=:i', [':h' => password_hash($pass, PASSWORD_DEFAULT), ':i' => $r['id']]);
        start_session($r['id']);
        out(['ok' => true]);
    }

    if ($a === 'logout') { end_session(); out(['ok' => true]); }

    // далі — лише для авторизованих
    if (!$me) fail('Потрібен вхід', 401);

    /* --- керування учнями (лише адміністратор) --- */
    if ($a === 'admin') {
        need_admin($me);
        $act = (string)($in['action'] ?? '');
        if ($act === 'create') {
            $login = strtolower(trim((string)($in['login'] ?? '')));
            $pass = (string)($in['password'] ?? '');
            if (!valid_login($login)) fail('Логін: 3–30 символів a-z, 0-9, . _ -');
            if (!valid_pass($pass)) fail('Пароль щонайменше 6 символів');
            if (run('SELECT 1 FROM profiles WHERE login=:l', [':l' => $login])->fetch()) fail('Такий логін уже зайнятий');
            $fn = trim((string)($in['full_name'] ?? ''));
            $uid = uuid();
            run("INSERT INTO profiles(id,login,full_name,password_hash,role,status,created_at) VALUES(:i,:l,:f,:h,'student','active',:c)",
                [':i' => $uid, ':l' => $login, ':f' => cut($fn !== '' ? $fn : $login, 120), ':h' => password_hash($pass, PASSWORD_DEFAULT), ':c' => now_iso()]);
            out(['id' => $uid]);
        }
        $id = (string)($in['id'] ?? '');
        if ($act === 'reset') {
            if (!valid_pass((string)($in['password'] ?? ''))) fail('Пароль щонайменше 6 символів');
            run('UPDATE profiles SET password_hash=:h WHERE id=:i', [':h' => password_hash((string)$in['password'], PASSWORD_DEFAULT), ':i' => $id]);
            if ($id !== $me['id']) run('DELETE FROM sessions WHERE user_id=:i', [':i' => $id]);
            out(['ok' => true]);
        }
        if ($act === 'status') {
            $s = (string)($in['status'] ?? '');
            if (!in_array($s, ['pending', 'active', 'paused', 'blocked'], true)) fail('Невідомий статус');
            run("UPDATE profiles SET status=:s WHERE id=:i AND role='student'", [':s' => $s, ':i' => $id]);
            if ($s === 'blocked') run('DELETE FROM sessions WHERE user_id=:i', [':i' => $id]);
            out(['ok' => true]);
        }
        if ($act === 'delete') {
            run("DELETE FROM profiles WHERE id=:i AND role='student'", [':i' => $id]);
            out(['ok' => true]);
        }
        fail('Невідома дія');
    }

    /* --- «функції бази»: підрахунки та позначка активності --- */
    if ($a === 'rpc') {
        $fn = (string)($in['fn'] ?? '');
        if ($fn === 'touch') { run('UPDATE profiles SET last_seen=:n WHERE id=:i', [':n' => now_iso(), ':i' => $me['id']]); out(null); }
        if ($fn === 'my_totals') {
            if ($me['status'] !== 'active') out([]);
            $rows = run('SELECT l.course_id AS course_id, COUNT(*) AS total FROM lessons l WHERE l.course_id IN (SELECT course_id FROM enrollments WHERE student_id=:me) GROUP BY l.course_id', [':me' => $me['id']])->fetchAll();
            foreach ($rows as &$r) $r['total'] = (int)$r['total'];
            out($rows);
        }
        fail('Невідома функція');
    }

    /* --- універсальні запити до таблиць --- */
    $t = (string)($in['t'] ?? '');
    if (!isset($T[$t])) fail('Невідома таблиця');
    $filters = is_array($in['f'] ?? null) ? $in['f'] : [];

    if ($a === 'select') {
        $par = [];
        $where = build_where($t, $filters, $me, $par);
        $cols = $t === 'profiles' ? 'id,login,full_name,role,status,last_seen,created_at' : '*';
        $sql = 'SELECT ' . $cols . ' FROM "' . $t . '" WHERE ' . $where . ' ORDER BY rowid';
        if (is_array($in['r'] ?? null) && count($in['r']) === 2) {
            $from = max(0, (int)$in['r'][0]);
            $to = max($from, (int)$in['r'][1]);
            $sql .= ' LIMIT ' . ($to - $from + 1) . ' OFFSET ' . $from;
        } else $sql .= ' LIMIT 5000';
        $rows = run($sql, $par)->fetchAll();
        out(array_map(function ($r) use ($t) { return from_db($t, $r); }, $rows));
    }

    // учень може лише позначати пройдені уроки
    if ($a === 'insert' && $t === 'progress' && !is_admin($me)) {
        $lid = (string)((is_array($in['d'] ?? null) && !is_list($in['d'])) ? ($in['d']['lesson_id'] ?? '') : '');
        if ($me['status'] !== 'active') fail('Доступ закрито', 403);
        $par = [];
        $w = build_where('lessons', [['id', 'eq', $lid]], $me, $par);
        if (!run('SELECT 1 FROM lessons WHERE ' . $w, $par)->fetch()) fail('Урок недоступний', 403);
        run('INSERT OR IGNORE INTO progress(student_id,lesson_id,completed_at) VALUES(:s,:l,:c)', [':s' => $me['id'], ':l' => $lid, ':c' => now_iso()]);
        out(null);
    }

    need_admin($me);
    if ($t === 'profiles') fail('Облікові записи змінюються лише через розділ «Учні»', 403);
    $pdo = db();

    if ($a === 'insert') {
        $rows = $in['d'] ?? null;
        if (!is_array($rows) || !$rows) fail('Немає даних');
        if (!is_list($rows)) $rows = [$rows];
        $ids = [];
        $pdo->beginTransaction();
        try {
            foreach ($rows as $row) {
                if (!is_array($row)) fail('Некоректні дані');
                $cols = []; $vals = [];
                foreach ($row as $c => $v) {
                    if (!is_string($c) || !in_array($c, $T[$t]['cols'], true)) continue;
                    $cols[] = $c; $vals[':' . $c] = to_db($t, $c, $v);
                }
                if (!empty($T[$t]['id'])) { $id = uuid(); $cols[] = 'id'; $vals[':id'] = $id; $ids[] = $id; }
                if (!empty($T[$t]['ts'])) { $cols[] = $T[$t]['ts']; $vals[':' . $T[$t]['ts']] = now_iso(); }
                $sql = 'INSERT INTO "' . $t . '"(' . implode(',', array_map(function ($c) { return '"' . $c . '"'; }, $cols)) . ') VALUES(' . implode(',', array_keys($vals)) . ')';
                run($sql, $vals);
            }
            $pdo->commit();
        } catch (PDOException $e) { if ($pdo->inTransaction()) $pdo->rollBack(); throw $e; }
        if (!empty($in['ret']) && $ids) {
            $ph = []; $par = [];
            foreach ($ids as $j => $id) { $ph[] = ':i' . $j; $par[':i' . $j] = $id; }
            $got = run('SELECT * FROM "' . $t . '" WHERE id IN (' . implode(',', $ph) . ')', $par)->fetchAll();
            out(array_map(function ($r) use ($t) { return from_db($t, $r); }, $got));
        }
        out(null);
    }

    if ($a === 'update') {
        if (!$filters) fail('Потрібен фільтр');
        $d = $in['d'] ?? null;
        if (!is_array($d)) fail('Немає даних');
        $set = []; $par = [];
        foreach ($d as $c => $v) {
            if (!is_string($c) || !in_array($c, $T[$t]['cols'], true)) continue;
            $set[] = '"' . $c . '"=:u_' . $c;
            $par[':u_' . $c] = to_db($t, $c, $v);
        }
        if (!$set) out(null);
        $where = build_where($t, $filters, $me, $par);
        run('UPDATE "' . $t . '" SET ' . implode(',', $set) . ' WHERE ' . $where, $par);
        out(null);
    }

    if ($a === 'delete') {
        if (!$filters) fail('Потрібен фільтр');
        $par = [];
        $where = build_where($t, $filters, $me, $par);
        run('DELETE FROM "' . $t . '" WHERE ' . $where, $par);
        out(null);
    }

    fail('Невідома дія');
} catch (PDOException $e) {
    db_error($e);
} catch (Throwable $e) {
    error_log('3dspace: ' . $e->getMessage());
    fail('Помилка сервера', 500);
}
