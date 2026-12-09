<?php
require_once __DIR__ . '/../lib/app.php';
jobGC();
$S = stats();
$online = (int)$S['running'] > 0;
?><!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, maximum-scale=1">
<title><?= htmlspecialchars($SITE_TITLE) ?></title>
<link rel="stylesheet" href="assets/style.css">
</head>
<body>
<header class="topbar">
  <div class="brand"><?= htmlspecialchars($SITE_TITLE) ?><span>v<?= htmlspecialchars($SITE_VERSION) ?> · 在线 <?= (int)$S['running'] ?> 个任务</span></div>
  <div class="badge"><a href="admin.php" style="color:inherit;text-decoration:none">后台</a></div>
</header>

<main class="wrap">
  <!-- 0. 凭任务ID取回 -->
  <section class="card" id="cardResume">
    <div class="card-head">
      <div class="ico">#</div>
      <div>
        <h2>已有任务？凭 ID 取回</h2>
        <p class="sub">关掉页面也不影响，任务在服务器上跑完等你（保留 72 小时）</p>
      </div>
    </div>
    <div class="idrow">
      <input id="lookupId" class="idin" placeholder="输入 16 位任务 ID，例如 8a4380e8c8768bfa" maxlength="16" autocomplete="off">
      <button class="btn ghost" id="lookupBtn">查询</button>
    </div>
    <div class="hint" id="lookupHint"></div>
  </section>
  <!-- 1. 上传 -->
  <section class="card" id="cardUpload">
    <div class="card-head">
      <div class="ico">1</div>
      <div>
        <h2>选择目标 APK</h2>
        <p class="sub">支持最大 <?= (int)$MAX_UPLOAD_MB ?> MB · 已完成 <?= (int)$S['done'] ?> 个任务</p>
      </div>
    </div>
    <label class="drop" id="drop">
      <input type="file" id="file" accept=".apk,application/vnd.android.package-archive" hidden>
      <div class="drop-ico">⬆</div>
      <div class="drop-main">点击选择 APK<span>或把文件拖到这里</span></div>
    </label>
    <div class="file-row" id="fileRow" hidden>
      <div class="file-ico">APK</div>
      <div class="file-meta"><b id="fileName">-</b><span id="fileSize">-</span></div>
      <button class="btn ghost" id="rePick">重新选择</button>
    </div>
    <div class="bar" id="upBar" hidden><i id="upFill"></i></div>
    <div class="hint" id="upHint"></div>
  </section>

  <!-- 2. 规则 -->
  <section class="card" id="cardRules">
    <div class="card-head">
      <div class="ico">2</div>
      <div>
        <h2>抽取规则</h2>
        <p class="sub">方法体将被搬进 VMP 虚拟机</p>
      </div>
    </div>
    <div class="modes" id="modes">
      <label class="mode on"><input type="radio" name="mode" value="oncreate" checked><b>只抽 onCreate</b><span>体积最小 · 兼容最好</span></label>
      <label class="mode"><input type="radio" name="mode" value="all"><b>全部方法</b><span>保护最强 · 体积最大</span></label>
      <label class="mode"><input type="radio" name="mode" value="package"><b>本包名下全部</b><span>自动跳过三方 SDK</span></label>
      <label class="mode"><input type="radio" name="mode" value="axml"><b>Manifest 声明的类</b><span>只处理组件类</span></label>
      <label class="mode"><input type="radio" name="mode" value="manual"><b>手动选类</b><span>下面填类名</span></label>
      <label class="mode"><input type="radio" name="mode" value="custom"><b>自定义规则</b><span>写 class 规则</span></label>
    </div>
    <textarea id="rules" class="code" rows="4" placeholder="仅手动/自定义模式需要:&#10;class * { onCreate; }&#10;class com.a.** { *; }"></textarea>
    <div class="hint">手动选类: 一行一个类名，如 <code>com.a.MainActivity</code></div>
    <div class="switch-row">
      <div><b>签名校验</b><span>产物证书必须与原包一致（需用原包 key 重签）</span></div>
      <label class="sw"><input type="checkbox" id="sigcheck"><i></i></label>
    </div>
  </section>

  <!-- 3. 处理 -->
  <section class="card" id="cardGo">
    <div class="card-head">
      <div class="ico">3</div>
      <div>
        <h2>开始处理</h2>
        <p class="sub">服务器排队执行 · 完成后直接下载</p>
      </div>
    </div>
    <div class="idrow" id="idRow" hidden>
      <div class="idbox"><span>任务 ID</span><b id="jobIdText">-</b></div>
      <button class="btn ghost" id="copyId">复制</button>
    </div>
    <button class="btn primary big" id="go">开始加固</button>
    <div class="bar" id="jobBar" hidden><i id="jobFill"></i></div>
    <div class="state" id="stateLine"></div>
    <pre class="log" id="log"></pre>
    <button class="btn ok big" id="dl" hidden>下载加固后的 APK</button>
  </section>
</main>

<footer class="foot"><?= htmlspecialchars($SITE_TITLE) ?> · 任务保留 <?= (int)$JOB_KEEP_HOURS ?> 小时 · 并发上限 <?= (int)$MAX_CONCURRENT ?></footer>
<script src="assets/app.js"></script>
</body>
</html>
