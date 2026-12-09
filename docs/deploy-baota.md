# 魔改nmmp 云端加固 · 宝塔面板部署（IP 直接访问）

> 服务器：4H4G / x86_64 或 arm64 / 宝塔面板 + Nginx + PHP 8.x
> 用 IP 访问完全没问题（域名同理，只是绑个域名而已）

---

## 0. 上传

把 `魔改nmmp-web.zip` 上传到 `/www/wwwroot/` 并解压，得到：

```
/www/wwwroot/xuejiyvm-web/
```

---

## 1. 终端跑一键装（宝塔 → 终端）

```bash
cd /www/wwwroot/xuejiyvm-web
bash install-bt.sh
```

它做 5 件事：

| 步骤 | 内容 |
|---|---|
| 1 | 装 `openjdk-17-jre-headless` / `p7zip-full` / `unzip` |
| 2 | 装 **OLLVM 23.1.4** 到 `/opt/ollvm23`（按你的 CPU 架构自动选 amd64 / arm64 包） |
| 3 | 装 **NDK r27c** 到 `/opt/ndk`（含 riscv64，700MB，慢点正常） |
| 4 | 自动探测 `SHELL_CC` / `SHELL_SYSROOT` |
| 5 | 把路径写进 `config.php` |

跑完会看到：

```
== 系统架构: x86_64 ==
  java: openjdk version "17.x"
  clang: clang version 23.1.4
  NDK: /opt/ndk
  SHELL_CC/SHELL_SYSROOT 已写入
```

> NDK 下不动也没关系：会自动回落到 `bin/engines` 预编译池（唯一性从"每包现编"降级成"8 选 1"，功能一样）

---

## 2. 宝塔建站（IP 访问）

宝塔 → **网站** → **添加站点**：

| 项 | 填什么 |
|---|---|
| 域名 | 你的服务器 **IP**（或域名） |
| 根目录 | `/www/wwwroot/xuejiyvm-web/public` ← **一定要带 /public** |
| PHP 版本 | 8.0 ~ 8.3 任选 |
| 数据库 | 不创建 |

---

## 3. 宝塔里必须改的两处（不改直接 500）

### 3.1 解除 PHP 禁用函数

宝塔 → **软件商店 → PHP-8.x → 设置 → 禁用函数**，把这三个**删掉**：

```
exec
shell_exec
proc_open
```

> 我们的 Worker 要用 `exec()` 起 `java`，宝塔默认禁了它。

### 3.2 目录权限

宝塔 → **文件** → 右键 `xuejiyvm-web/data` → **权限**：

```
所有者: www
权限: 775
应用到子目录: 勾选
```

或者终端：

```bash
chown -R www:www /www/wwwroot/xuejiyvm-web/data
chmod -R 775 /www/wwwroot/xuejiyvm-web/data
```

---

## 4. Nginx 配置（宝塔 → 网站 → 设置 → 配置文件）

在 `server { }` 里加：

```nginx
client_max_body_size 320m;
client_body_timeout 300s;
send_timeout 300s;

# 上传/轮询接口不要 gzip，省 CPU
location ~ ^/(api|admin|index)\.php$ {
    gzip off;
    fastcgi_read_timeout 300s;
}

# 可选：产物下载走 X-Accel（大文件更快，PHP 不占内存）
location /__files/ {
    internal;
    alias /www/wwwroot/xuejiyvm-web/data/;
}
```

PHP 设置（宝塔 → PHP → 设置 → 配置修改）：

```ini
max_execution_time = 300
max_input_time = 300
post_max_size = 320M
upload_max_filesize = 320M
memory_limit = 256M
```

> Java 的内存不归 PHP 管，是 `config.php` 里的 `JAVA_MEM = 1200m`。

---

## 5. 验证

浏览器打开：

```
http://你的IP/           ← 前台
http://你的IP/admin.php  ← 后台（首次会让设密码）
```

终端快速自检：

```bash
cd /www/wwwroot/xuejiyvm-web

# java 能不能跑 jar
java -jar bin/nmmpkt.jar 2>&1 | head -5

# 引擎有没有 4 个 ABI
ls bin/engines/*/

# 壳源码能不能编（这个最慢，约 10 秒出 4 个 so）
NMMP_OUT=/tmp/shelltest NMMP_CC=/opt/ollvm23/bin/clang \
  NMMP_SYSROOT=/opt/ndk/toolchains/llvm/prebuilt/linux-x86_64/sysroot \
  bash bin/shell-src/build.sh
ls -l /tmp/shelltest/*/stub_v0.so
```

再上传一个小 APK 走一遍（前台点「开始加固」），看 `data/jobs/<id>/log.txt`。

---

## 6. 用 IP 访问要注意的

| 项 | 说明 |
|---|---|
| 上传大小 | 先在宝塔把 `client_max_body_size` 改到 320m，否则传大包会 413 |
| 下载中断 | 20M 带宽下 30MB 产物约 12 秒；Nginx 的 `send_timeout` 建议 300s |
| HTTPS | 用 IP 就没法签证书；想上 HTTPS 就绑个域名（宝塔一键 Let's Encrypt） |
| 端口 | 宝塔默认 80/443；如果改过端口，记得在安全组放行 |
| 后台密码 | 首次访问 `admin.php` 自己设，存 `data/admin_pass.php`（忘了就删这个文件重设） |

---

## 7. 常见问题

| 现象 | 原因 | 解决 |
|---|---|---|
| 点开始加固 → `启动失败：并发已满` | `MAX_CONCURRENT=2` 且已有 2 个在跑 | 等，或调大（4 核别超过 3） |
| status 一直 running | 看 `data/jobs/<id>/log.txt` | 常见是 `JAVA_MEM` 太大 OOM、或 NDK 路径错 |
| `壳编译失败` | `/opt/ollvm23/bin/clang` 路径不对 | 改 `config.php` 的 `SHELL_CC`，或留空用预编译池 |
| 上传 413 | Nginx 限制 | `client_max_body_size 320m;` |
| 500 错误 | `exec` 被禁用 / data 不可写 | 见第 3 节 |
| 下载 404 | 任务过期（72 小时） | 调 `JOB_KEEP_HOURS` |

---

## 8. 建议的 crontab 清理（可选）

宝塔 → 计划任务 → Shell 脚本（每天 4 点）：

```bash
find /www/wwwroot/xuejiyvm-web/data/jobs -maxdepth 1 -type d -mmin +4320 -exec rm -rf {} +
find /www/wwwroot/xuejiyvm-web/data/rate -type f -mmin +180 -delete
```
