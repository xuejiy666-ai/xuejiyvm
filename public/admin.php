<?php
require_once __DIR__ . '/../lib/app.php';
session_start();

if (is_file(__DIR__ . '/../data/admin_pass.php')) include __DIR__ . '/../data/admin_pass.php';

// ---- 首次使用：设置密码 ----
if ($ADMIN_PASS_HASH === '') {
    if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['setup_pass'])) {
        $hash = password_hash((string)$_POST['setup_pass'], PASSWORD_DEFAULT);
        file_put_contents(__DIR__ . '/../data/admin_pass.php', "<?php\n\$ADMIN_PASS_HASH = '$hash';\n");
        $_SESSION['admin'] = true;
        header('Location: admin.php'); exit;
    }
    ?><!doctype html><meta charset="utf-8"><title>设置后台密码</title>
    <link rel="stylesheet" href="assets/style.css">
    <div class="wrap"><section class="card" style="margin-top:40px">
    <div class="card-head"><div class="ico">#</div><div><h2>首次使用 · 设置后台密码</h2>
    <p class="sub">设置后会写入 data/admin_pass.php</p></div></div>
    <form method="post"><input class="idin" type="password" name="setup_pass" placeholder="输入后台密码" style="width:100%">
    <button class="btn primary big" style="margin-top:12px">保存并进入</button></form>
    </section></div><?php exit;
}
// ---- 登录 ----
if (($_GET['do'] ?? '') === 'logout') { session_destroy(); header('Location: admin.php'); exit; }
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['user'])) {
    if ($_POST['user'] === $ADMIN_USER && password_verify((string)$_POST['pass'], $ADMIN_PASS_HASH)) {
        $_SESSION['admin'] = true; header('Location: admin.php'); exit;
    }
    $loginErr = '账号或密码不对';
}
if (empty($_SESSION['admin'])) {
    ?><!doctype html><meta charset="utf-8"><title>后台登录</title>
    <link rel="stylesheet" href="assets/style.css">
    <div class="wrap"><section class="card" style="margin-top:40px">
    <div class="card-head"><div class="ico">#</div><div><h2>后台登录</h2>
    <p class="sub"><?= htmlspecialchars($SITE_TITLE) ?></p></div></div>
    <form method="post">
      <input class="idin" name="user" placeholder="账号" style="width:100%;margin-bottom:8px" value="admin">
      <input class="idin" name="pass" type="password" placeholder="密码" style="width:100%">
      <button class="btn primary big" style="margin-top:12px">登录</button>
      <?php if (!empty($loginErr)): ?><div class="hint" style="color:#FF4D5A"><?= $loginErr ?></div><?php endif; ?>
    </form></section></div><?php exit;
}

// ---- 操作 ----
$msg = '';
if (($_GET['do'] ?? '') === 'delete') {
    $id = $_GET['job'] ?? '';
    try {
        $d = jobDir($id);
        foreach (glob($d . '/*') ?: [] as $f) @unlink($f);
        @rmdir($d);
        $msg = "已删除任务 " . substr($id, 0, 8);
    } catch (Throwable $e) { $msg = '删除失败: ' . $e->getMessage(); }
}
jobGC();
$s = stats();
$rows = jobsList(300);
?>
<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>后台 · <?= htmlspecialchars($SITE_TITLE) ?></title>
<link rel="stylesheet" href="assets/style.css">
</head><body>
<header class="topbar">
  <div class="brand"><?= htmlspecialchars($SITE_TITLE) ?><span>后台 v<?= htmlspecialchars($SITE_VERSION) ?></span></div>
  <div class="badge"><a href="admin.php?do=logout" style="color:inherit;text-decoration:none">退出</a></div>
</header>
<main class="wrap">
  <?php if ($msg): ?><div class="card" style="padding:12px 16px"><div class="hint" style="margin:0"><?= htmlspecialchars($msg) ?></div></div><?php endif; ?>

  <section class="card">
    <div class="card-head"><div class="ico">#</div><div><h2>运行状态</h2>
    <p class="sub">并发上限 <?= (int)$MAX_CONCURRENT ?> · 任务保留 <?= (int)$JOB_KEEP_HOURS ?> 小时</p></div></div>
    <div class="statgrid">
      <div class="stat"><b><?= (int)$s['total'] ?></b><span>任务总数</span></div>
      <div class="stat"><b style="color:#2F6BFF"><?= (int)$s['running'] ?></b><span>运行/排队</span></div>
      <div class="stat"><b style="color:#0FB981"><?= (int)$s['done'] ?></b><span>已完成</span></div>
      <div class="stat"><b style="color:#FF4D5A"><?= (int)$s['error'] ?></b><span>失败</span></div>
      <div class="stat"><b><?= humanSize((int)$s['bytes_in']) ?></b><span>累计上传</span></div>
      <div class="stat"><b><?= humanSize((int)$s['bytes_out']) ?></b><span>累计产物</span></div>
    </div>
  </section>

  <section class="card">
    <div class="card-head"><div class="ico">#</div><div><h2>任务列表</h2>
    <p class="sub">点 ID 可取回 / 下载；删除会清掉中间文件</p></div></div>
    <div class="joblist">
      <div class="jobrow head"><span>任务 ID</span><span>状态</span><span>模式</span><span>产物</span><span>时间</span><span>操作</span></div>
      <?php foreach ($rows as $r): ?>
      <div class="jobrow">
        <span class="mono"><?= htmlspecialchars($r['id']) ?></span>
        <span class="st st-<?= htmlspecialchars($r['state']) ?>"><?= htmlspecialchars($r['state']) ?></span>
        <span><?= htmlspecialchars($r['mode']) ?></span>
        <span><?= $r['size'] ? humanSize($r['size']) : '-' ?></span>
        <span><?= date('m-d H:i', $r['ts']) ?></span>
        <span class="ops">
          <?php if ($r['size']): ?><a href="api.php?action=download&job=<?= $r['id'] ?>">下载</a><?php endif; ?>
          <a href="admin.php?do=delete&job=<?= $r['id'] ?>" onclick="return confirm('删除该任务？')">删除</a>
        </span>
      </div>
      <?php endforeach; ?>
      <?php if (!$rows): ?><div class="hint">还没有任务</div><?php endif; ?>
    </div>
  </section>
</main>
<footer class="foot"><?= htmlspecialchars($SITE_TITLE) ?> · 后台</footer>
</body></html>
