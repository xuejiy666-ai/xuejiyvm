<?php
/**
 * 魔改nmmp · 云端加固（xuejiyvm-web）配置
 * —— 改完直接生效，不用重启
 */

// ---------- Java / 引擎 ----------
$JAVA_BIN      = '/usr/bin/java';                 // which java
$JAVA_MEM      = '1200m';                         // 4H4G 建议 1200~1500m
$JAR_PATH      = __DIR__ . '/bin/nmmpkt.jar';
$ENGINE_DIR    = __DIR__ . '/bin/engines';        // 4 ABI 壳模板
// ---------- 每包现编壳 so（服务器模式：唯一性最高） ----------
$SHELL_SRC     = __DIR__ . '/bin/shell-src';      // 有 build.sh 就启用; 留空则用 engines 预编译池
$SHELL_CC      = '/opt/ollvm23/bin/clang';        // OLLVM clang (没有就填 NDK clang)
$SHELL_SYSROOT = '/opt/ndk-arm64/toolchains/llvm/prebuilt/linux-x86_64/sysroot';
$SHELL_RES     = '/opt/cxx/usr/lib/llvm-18/lib/clang/18';
$SHELL_OBF     = 'max';                           // lite / mid / max

// ---------- 产物签名 ----------
$SIGN_KS       = __DIR__ . '/bin/sign.jks';
$SIGN_ALIAS    = 'CHANGE_ME';   // 由 bin/gen-sign.sh 生成
$SIGN_PASS     = 'CHANGE_ME';   // 由 bin/gen-sign.sh 生成

// ---------- 目录 ----------
$DATA_DIR      = __DIR__ . '/data';
$JOB_DIR       = $DATA_DIR . '/jobs';
$UPLOAD_DIR    = $DATA_DIR . '/uploads';
$RATE_DIR      = $DATA_DIR . '/rate';

// ---------- 限制 ----------
$MAX_UPLOAD_MB   = 300;
$JOB_KEEP_HOURS  = 72;         // 凭 ID 取回的时间窗
$MAX_CONCURRENT  = 2;          // 4 核建议 2
$JOB_TIMEOUT     = 1800;       // 30 分钟硬超时
$RATE_LIMIT_MIN  = 10;         // 每个 IP 每小时最多提交任务数
$REUSE_SAME_APK  = true;       // 同一个 APK（同 md5 + 同选项）直接复用上次产物

// ---------- 后台 ----------
$ADMIN_USER      = 'admin';
$ADMIN_PASS_HASH = '';         // 留空 = 首次访问 admin.php 时设置；或填 password_hash('你的密码', PASSWORD_DEFAULT)
$SITE_TITLE      = '魔改nmmp 云端加固';
$SITE_VERSION    = '2.0';

date_default_timezone_set('Asia/Shanghai');
