<?php
/**
 * 任务管理 + 限流 + 复用 + 统计
 */
require_once __DIR__ . '/../config.php';

function jobId(): string { return bin2hex(random_bytes(8)); }

function jobDir(string $id): string {
    global $JOB_DIR;
    if (!preg_match('/^[a-f0-9]{16}$/', $id)) throw new RuntimeException('bad job id');
    return $JOB_DIR . '/' . $id;
}

function ensureDirs() {
    global $JOB_DIR, $UPLOAD_DIR, $RATE_DIR;
    foreach ([$JOB_DIR, $UPLOAD_DIR, $RATE_DIR] as $d) if (!is_dir($d)) @mkdir($d, 0775, true);
}

function jobCreate(array $meta = []): string {
    ensureDirs();
    $id = jobId();
    $d = jobDir($id);
    @mkdir($d, 0775, true);
    file_put_contents($d . '/status.json', json_encode(['state' => 'uploaded'] + $meta));
    return $id;
}

function jobMeta(string $id): array {
    $f = jobDir($id) . '/status.json';
    if (!is_file($f)) return [];
    $j = json_decode((string)@file_get_contents($f), true);
    return is_array($j) ? $j : [];
}

function jobSetStatus(string $id, array $st) {
    $cur = jobMeta($id);
    file_put_contents(jobDir($id) . '/status.json', json_encode(array_merge($cur, $st), JSON_UNESCAPED_UNICODE));
}

function jobStatus(string $id): array { return jobMeta($id) ?: ['state' => 'unknown']; }

function jobLog(string $id, int $maxBytes = 20000): string {
    $f = jobDir($id) . '/log.txt';
    if (!is_file($f)) return '';
    $sz = filesize($f);
    $s = (string)@file_get_contents($f, false, null, max(0, $sz - $maxBytes));
    return $s;
}

function runningCount(): int {
    global $JOB_DIR;
    $n = 0;
    foreach (glob($JOB_DIR . '/*/status.json') ?: [] as $f) {
        $j = json_decode((string)@file_get_contents($f), true);
        if (in_array($j['state'] ?? '', ['running', 'queued'], true)) $n++;
    }
    return $n;
}

function looksLikeApk(string $path): bool {
    if (!is_file($path) || filesize($path) < 1024) return false;
    $fh = fopen($path, 'rb');
    $head = fread($fh, 4); fclose($fh);
    return $head === "PK\x03\x04" || $head === "PK\x05\x06";
}

/** IP 限流（每小时） */
function rateCheck(string $ip): bool {
    global $RATE_DIR, $RATE_LIMIT_MIN;
    if ($RATE_LIMIT_MIN <= 0) return true;
    ensureDirs();
    $f = $RATE_DIR . '/' . sha1($ip) . '.json';
    $now = time();
    $arr = is_file($f) ? (json_decode((string)@file_get_contents($f), true) ?: []) : [];
    $arr = array_values(array_filter($arr, fn($t) => $now - $t < 3600));
    if (count($arr) >= $RATE_LIMIT_MIN) return false;
    $arr[] = $now;
    file_put_contents($f, json_encode($arr));
    return true;
}

function clientIp(): string {
    return $_SERVER['HTTP_X_FORWARDED_FOR'] ?? $_SERVER['REMOTE_ADDR'] ?? '0.0.0.0';
}

/** 同一 APK + 同选项 -> 复用上次产物 */
function jobFindReusable(string $md5, string $mode, bool $sigcheck): ?string {
    global $JOB_DIR, $REUSE_SAME_APK;
    if (!$REUSE_SAME_APK) return null;
    $key = $md5 . ':' . $mode . ':' . ($sigcheck ? '1' : '0');
    foreach (glob($JOB_DIR . '/*/status.json') ?: [] as $f) {
        $d = dirname($f);
        $j = json_decode((string)@file_get_contents($f), true);
        if (!is_array($j)) continue;
        if (($j['state'] ?? '') !== 'done') continue;
        if (($j['opt_key'] ?? '') !== $key) continue;
        if (!is_file($d . '/out.apk')) continue;
        if (time() - (int)($j['done_at'] ?? 0) > 6 * 3600) continue;
        return basename($d);
    }
    return null;
}

/** 启动后台 java 任务 */
function jobStart(string $id, array $opts): bool {
    global $JAVA_BIN, $JAVA_MEM, $JAR_PATH, $ENGINE_DIR, $SIGN_KS, $SIGN_ALIAS, $SIGN_PASS, $MAX_CONCURRENT, $JOB_TIMEOUT;
    if (runningCount() >= $MAX_CONCURRENT) return false;
    $d = jobDir($id);
    $in  = $d . '/in.apk';
    $out = $d . '/out.apk';
    if (!is_file($in)) return false;
    @unlink($out);

    $mode = $opts['mode'] ?? 'oncreate';
    $args = [
        $JAVA_BIN, '-Xmx' . $JAVA_MEM, '-Dfile.encoding=UTF-8', '-jar', $JAR_PATH,
        'vmp', $in, '--out', $out, '--mode', $mode,
        '--engine-dir', $ENGINE_DIR,
        '--ks', $SIGN_KS, '--alias', $SIGN_ALIAS, '--ks-pass', $SIGN_PASS,
        '--inproc-sign',
    ];
    if (!empty($opts['rules']))   { file_put_contents($d . '/rules.txt', $opts['rules']); $args[] = '--rules'; $args[] = $d . '/rules.txt'; }
    if (!empty($opts['classes'])) { $args[] = '--classes'; $args[] = $opts['classes']; }
    if (!empty($opts['sigcheck'])) { $args[] = '--sigcheck'; }

    // 每包现编壳 so（服务器模式）
    global $SHELL_SRC, $SHELL_CC, $SHELL_SYSROOT, $SHELL_RES, $SHELL_OBF;
    $buildLog = '';
    if (!empty($SHELL_SRC) && is_file($SHELL_SRC . '/build.sh')) {
        $args[] = '--shell-build'; $args[] = $SHELL_SRC;
        if (!empty($SHELL_CC))      { $args[] = '--cc'; $args[] = $SHELL_CC; }
        if (!empty($SHELL_SYSROOT)) { $args[] = '--sysroot'; $args[] = $SHELL_SYSROOT; }
        if (!empty($SHELL_OBF))     { $args[] = '--obf'; $args[] = $SHELL_OBF; }
        $buildLog = ' (每包现编壳)';
    }

    jobSetStatus($id, [
        'state' => 'running', 'mode' => $mode, 'shell_compile' => $buildLog !== '',
        'started_at' => time(),
        'opt_key' => ($opts['md5'] ?? '') . ':' . $mode . ':' . (!empty($opts['sigcheck']) ? '1' : '0'),
    ]);

    $cmd = 'cd ' . escapeshellarg($d) . ' && timeout -s TERM ' . (int)$JOB_TIMEOUT . ' ';
    $cmd .= 'nohup setsid ' . implode(' ', array_map('escapeshellarg', $args)) . ' > log.txt 2>&1 < /dev/null &';
    exec($cmd);
    return true;
}

function jobRefresh(string $id): array {
    $d = jobDir($id);
    $st = jobStatus($id);
    if (($st['state'] ?? '') === 'running') {
        if (is_file($d . '/out.apk') && filesize($d . '/out.apk') > 1024) {
            $st = ['state' => 'done', 'size' => filesize($d . '/out.apk'), 'done_at' => time()];
            jobSetStatus($id, $st);
            $st = jobStatus($id);
        } else {
            $log = jobLog($id, 4000);
            if (strpos($log, '错误:') !== false || strpos($log, 'Exception') !== false || strpos($log, '结果: 签名校验失败') !== false) {
                jobSetStatus($id, ['state' => 'error']);
                $st = jobStatus($id);
            }
        }
    }
    return $st;
}

/** 统计（后台用） */
function stats(): array {
    global $JOB_DIR;
    $out = ['total' => 0, 'running' => 0, 'done' => 0, 'error' => 0, 'bytes_in' => 0, 'bytes_out' => 0];
    foreach (glob($JOB_DIR . '/*/status.json') ?: [] as $f) {
        $j = json_decode((string)@file_get_contents($f), true);
        if (!is_array($j)) continue;
        $out['total']++;
        $s = $j['state'] ?? 'unknown';
        if (isset($out[$s])) $out[$s]++;
        $d = dirname($f);
        if (is_file($d . '/in.apk'))  $out['bytes_in']  += filesize($d . '/in.apk');
        if (is_file($d . '/out.apk')) $out['bytes_out'] += filesize($d . '/out.apk');
    }
    return $out;
}

function jobsList(int $limit = 200): array {
    global $JOB_DIR;
    $rows = [];
    foreach (glob($JOB_DIR . '/*/status.json') ?: [] as $f) {
        $d = dirname($f);
        $j = json_decode((string)@file_get_contents($f), true);
        if (!is_array($j)) continue;
        $rows[] = [
            'id' => basename($d),
            'state' => $j['state'] ?? 'unknown',
            'mode' => $j['mode'] ?? '-',
            'size' => is_file($d . '/out.apk') ? filesize($d . '/out.apk') : 0,
            'ts' => filemtime($f) ?: 0,
            'ip' => $j['ip'] ?? '-',
        ];
    }
    usort($rows, fn($a, $b) => $b['ts'] <=> $a['ts']);
    return array_slice($rows, 0, $limit);
}

function jobGC() {
    global $JOB_DIR, $JOB_KEEP_HOURS;
    foreach (glob($JOB_DIR . '/*', GLOB_ONLYDIR) ?: [] as $d) {
        $t = @filemtime($d . '/status.json') ?: @filemtime($d);
        if ($t && (time() - $t) > $JOB_KEEP_HOURS * 3600) {
            foreach (glob($d . '/*') ?: [] as $f) @unlink($f);
            @rmdir($d);
        }
    }
}

function humanSize(int $n): string {
    if ($n >= 1048576) return round($n / 1048576, 1) . ' MB';
    if ($n >= 1024) return round($n / 1024) . ' KB';
    return $n . ' B';
}
