<?php
/**
 * 配置模板：复制成 config.php 后按实际环境改。
 * install-bt.sh 会自动生成 config.php 并填好路径，一般不用手工复制。
 */

// ---------- Java / 引擎 ----------
$JAVA_BIN      = '/usr/bin/java';
$JAVA_MEM      = '1200m';                       // 4G 内存建议 1200~1500m
$JAR_PATH      = __DIR__ . '/bin/nmmpkt.jar';
$ENGINE_DIR    = __DIR__ . '/bin/engines';

// ---------- 每包现编壳（可选） ----------
// 留空 = 直接用 engines/ 里的预编译壳；填 bin/shell-src = 每个任务单独编一次壳
$SHELL_SRC     = '';
$SHELL_CC      = '/opt/ollvm23/bin/clang';
$SHELL_SYSROOT = '/opt/ndk-arm64/toolchains/llvm/prebuilt/linux-x86_64/sysroot';
$SHELL_RES     = '/opt/cxx/usr/lib/llvm-18/lib/clang/18';
$SHELL_OBF     = 'max';                         // lite / mid / max

// ---------- 产物签名 ----------
// 首次部署跑 bash bin/gen-sign.sh 生成，别把私钥提交进仓库
$SIGN_KS       = __DIR__ . '/bin/sign.jks';
$SIGN_ALIAS    = 'CHANGE_ME';
$SIGN_PASS     = 'CHANGE_ME';

// ---------- 目录 ----------
$DATA_DIR      = __DIR__ . '/data';
$JOB_DIR       = $DATA_DIR . '/jobs';
$UPLOAD_DIR    = $DATA_DIR . '/uploads';
$RATE_DIR      = $DATA_DIR . '/rate';

// ---------- 限制 ----------
$MAX_UPLOAD_MB   = 300;
$JOB_KEEP_HOURS  = 72;
$MAX_CONCURRENT  = 2;          // 4 核建议 2
$JOB_TIMEOUT     = 1800;
$RATE_LIMIT_MIN  = 10;
$REUSE_SAME_APK  = true;

// ---------- 后台 ----------
$ADMIN_USER      = 'admin';
$ADMIN_PASS_HASH = '';         // 留空 = 首次打开 admin.php 时设置
$SITE_TITLE      = '魔改nmmp · 云端加固';
$SITE_VERSION    = '2.0';

date_default_timezone_set('Asia/Shanghai');
