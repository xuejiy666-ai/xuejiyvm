<?php
require_once __DIR__ . '/../lib/app.php';

header('Content-Type: application/json; charset=utf-8');

$action = $_GET['action'] ?? $_POST['action'] ?? '';

try {
    switch ($action) {
        case 'upload': {
            if (!rateCheck(clientIp())) throw new RuntimeException('提交太频繁，请稍后再试');
            if (empty($_FILES['file'])) throw new RuntimeException('没有文件');
            $f = $_FILES['file'];
            if ($f['error'] !== UPLOAD_ERR_OK) throw new RuntimeException('上传失败 code=' . $f['error']);
            $max = $GLOBALS['MAX_UPLOAD_MB'] * 1024 * 1024;
            if ($f['size'] > $max) throw new RuntimeException('文件超过 ' . $GLOBALS['MAX_UPLOAD_MB'] . ' MB');
            if (!looksLikeApk($f['tmp_name'])) throw new RuntimeException('不是有效的 APK');

            $md5 = md5_file($f['tmp_name']);
            $id = jobCreate(['ip' => clientIp(), 'md5' => $md5]);
            $d = jobDir($id);
            if (!move_uploaded_file($f['tmp_name'], $d . '/in.apk')) throw new RuntimeException('保存失败');
            jobSetStatus($id, ['state' => 'uploaded', 'size' => filesize($d . '/in.apk')]);
            echo json_encode(['ok' => true, 'job' => $id, 'size' => filesize($d . '/in.apk'), 'md5' => $md5]);
            break;
        }

        case 'start': {
            $id = $_POST['job'] ?? '';
            $d = jobDir($id);
            if (!is_file($d . '/in.apk')) throw new RuntimeException('任务不存在');

            $mode = $_POST['mode'] ?? 'oncreate';
            $allowed = ['oncreate', 'all', 'package', 'axml', 'manual', 'custom'];
            if (!in_array($mode, $allowed, true)) throw new RuntimeException('模式非法');
            $sig = !empty($_POST['sigcheck']);
            $meta = jobMeta($id);

            // 同一个 APK + 同选项 -> 复用
            $reuse = jobFindReusable($meta['md5'] ?? '', $mode, $sig);
            if ($reuse && $reuse !== $id) {
                jobSetStatus($id, ['state' => 'done', 'reuse' => $reuse, 'size' => filesize(jobDir($reuse) . '/out.apk')]);
                echo json_encode(['ok' => true, 'reuse' => $reuse]);
                break;
            }

            $ok = jobStart($id, [
                'mode' => $mode,
                'rules' => $_POST['rules'] ?? '',
                'classes' => $_POST['classes'] ?? '',
                'sigcheck' => $sig,
                'md5' => $meta['md5'] ?? '',
            ]);
            if (!$ok) throw new RuntimeException('启动失败：并发已满，稍后再试');
            echo json_encode(['ok' => true]);
            break;
        }

        case 'status': {
            jobGC();
            $id = $_GET['job'] ?? '';
            $st = jobRefresh($id);
            $st['log'] = substr(jobLog($id, 6000), -6000);
            echo json_encode($st, JSON_UNESCAPED_UNICODE);
            break;
        }

        case 'lookup': {
            $id = trim($_GET['job'] ?? $_POST['job'] ?? '');
            if (!preg_match('/^[a-f0-9]{16}$/', $id)) throw new RuntimeException('ID 格式不对（16 位十六进制）');
            $st = jobRefresh($id);
            if (($st['state'] ?? '') === 'unknown') throw new RuntimeException('任务不存在或已过期');
            $d = jobDir($id);
            $st['id'] = $id;
            $st['has_out'] = is_file($d . '/out.apk');
            $st['age_min'] = is_file($d . '/status.json') ? (int)((time() - filemtime($d . '/status.json')) / 60) : 0;
            $st['log'] = substr(jobLog($id, 4000), -4000);
            echo json_encode($st, JSON_UNESCAPED_UNICODE);
            break;
        }

        case 'download': {
            $id = $_GET['job'] ?? '';
            $st = jobRefresh($id);
            // 复用任务 -> 跳到真正产物
            $real = $st['reuse'] ?? $id;
            $f = jobDir($real) . '/out.apk';
            if (!is_file($f)) { http_response_code(404); echo '{"ok":false}'; break; }
            $name = 'xuejiyvm-' . substr($real, 0, 8) . '.apk';
            header('Content-Type: application/vnd.android.package-archive');
            header('Content-Disposition: attachment; filename="' . $name . '"');
            header('Content-Length: ' . filesize($f));
            header('X-Accel-Buffering: no');
            readfile($f);
            exit;
        }

        case 'stats': {
            $s = stats();
            $s['concurrent_max'] = $GLOBALS['MAX_CONCURRENT'];
            echo json_encode($s);
            break;
        }

        default:
            throw new RuntimeException('未知操作');
    }
} catch (Throwable $e) {
    http_response_code(400);
    echo json_encode(['ok' => false, 'error' => $e->getMessage()], JSON_UNESCAPED_UNICODE);
}
