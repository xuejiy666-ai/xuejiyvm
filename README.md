# xuejiyvm · 魔改 nmmp 云端加固

把 APK 的 Java 方法体搬进 native 层执行的 VMP 加固方案，带一个可直接部署的网页端：上传 APK、选加固模式、下载加固后的包。

引擎是开源 **NMPP** 的改动版（打包为 `bin/nmmpkt.jar`），本仓库提供的是 Web 端、任务调度、4 ABI 壳模板与壳源码、以及每包现编壳的流水线。服务器**只依赖 Java 17**，不需要 Android SDK 或 build-tools —— 对齐和签名都在 jar 内用 apksig 完成。

> 这是保护自己应用的工具，不是破解工具。只对自己拥有版权的应用使用。

## 它做了什么

| 阶段 | 处理 |
|---|---|
| 取方法 | 遍历 DEX，按模式挑出要保护的方法（全部 / 指定类 / 指定方法 / `onCreate` 等） |
| 抽取 | 方法体编译成自定义 VM 字节码，原方法只留一个 native 声明 |
| 打包 | 每个方法独立 opcode 表、操作数加扰、逐方法 XOR、半数指令字节逆序、记录头单独加密 |
| 装壳 | 注入 `<clinit>` 里的 `System.loadLibrary("xuejiyvm")`，壳 so 名为 `lib/<abi>/libxuejiyvm.so` |
| 收尾 | zip 对齐（apksig）并签名（v1 + v2 + v3） |

壳运行时带 anti-frida / anti-xposed / anti-dump / 自校验，字符串三层混淆（倒序 + 每串独立 XOR 流），用到才解到栈上。

## 一台 4H4G 能跑多快

| 项 | 实测口径 |
|---|---|
| 上传 100 MB APK | 约 40~50 秒（20 Mbps 线路，受线路影响） |
| 小包加固 | 2~5 秒 |
| 30 MB 多 dex 包 | 20~60 秒 |
| 并发 | 默认 2（4 核建议 2，再多互相拖慢） |
| 内存 | `JAVA_MEM = 1200m`，超大包可临时给到 1500m |

## 部署

### 宝塔面板

```bash
cd /www/wwwroot/xuejiyvm-web
bash install-bt.sh          # 装 JDK17 / OLLVM / NDK，探测路径并写进 config.php
bash bin/gen-sign.sh        # 生成产物签名密钥（首次必做）
```

站点根目录指向 **`public/`**，`config.php`、`lib/`、`bin/`、`data/` 都不能对外。Nginx 关键项：

```nginx
client_max_body_size 320m;
client_body_timeout 300s;
client_body_buffer_size 1m;
location ~ ^/(api\.php|index\.php)$ { gzip off; }
```

完整步骤（含 OLLVM/NDK 安装、权限、常见报错）见 [docs/deploy-baota.md](docs/deploy-baota.md)。

### 裸机

```bash
apt install -y openjdk-17-jre-headless php-fpm php-cli nginx
cp config.example.php config.php     # 按需改路径与限制
bash bin/gen-sign.sh
chmod -R 775 data && chown -R www-data:www-data data
```

PHP ≥ 8.0，`public/` 为唯一对外目录。

## 配置

全在 `config.php`，改完立即生效，不用重启。

| 变量 | 默认 | 说明 |
|---|---|---|
| `$JAVA_BIN` | `/usr/bin/java` | JDK 17 路径 |
| `$JAVA_MEM` | `1200m` | 单任务堆上限 |
| `$ENGINE_DIR` | `bin/engines` | 4 ABI 预编译壳池 |
| `$SHELL_SRC` | `bin/shell-src` | 填上则每个任务单独编壳，留空用壳池 |
| `$SHELL_OBF` | `max` | OLLVM 强度：`lite` / `mid` / `max` |
| `$SIGN_KS` | `bin/sign.jks` | 签名密钥，由 `bin/gen-sign.sh` 生成 |
| `$MAX_CONCURRENT` | `2` | 同时处理任务数 |
| `$JOB_TIMEOUT` | `1800` | 单任务硬超时（秒） |
| `$RATE_LIMIT_MIN` | `10` | 每 IP 每小时提交上限 |
| `$JOB_KEEP_HOURS` | `72` | 产物保留时长 |
| `$REUSE_SAME_APK` | `true` | 同包同选项直接复用上次产物 |

## 加固模式

| 模式 | 含义 |
|---|---|
| `oncreate` | 只保护 `onCreate` 这类入口方法，包体最小 |
| `all` | 全量方法，最稳但产物最大 |
| `package` | 按包名过滤 |
| `axml` | 按 Manifest 里声明的组件类过滤 |
| `manual` | `rules` 一行一个类名，如 `com.a.MainActivity` |
| `custom` | `rules` 写规则文本，如 `class * { onCreate; }` |

## 接口

| 接口 | 方法 | 参数 | 返回 |
|---|---|---|---|
| `api.php?action=upload` | POST multipart | `file` | `{"ok":true,"job":"<id>","size":123}` |
| `api.php?action=start` | POST | `job`、`mode`、`rules`、`sigcheck` | `{"ok":true}` |
| `api.php?action=status` | GET | `job` | `{"state":"running\|done\|error","log":"…","size":…}` |
| `api.php?action=download` | GET | `job` | APK 流 |
| `api.php?action=stats` | GET | — | 任务/流量统计 |

任务 ID 是 32 位随机串，也是下载凭据 —— 拿到 ID 就能取产物，所以别在公开场合贴 ID。

后台 `admin.php`：首次访问设置密码（写入 `data/admin_pass.php`），之后可看统计、任务列表、下载、删除。

## 签名

产物由 `bin/sign.jks` 签名，所以产物证书 = 这把 key 的证书。

- 想和原包证书一致（覆盖安装、签名校验类功能都依赖这个），把 `bin/sign.jks` 换成原包的 key，再改 `config.php` 里的 `$SIGN_ALIAS` / `$SIGN_PASS`。
- 壳内置的签名校验默认关闭；开启后证书不匹配会直接退出，换 key 前先想清楚。

`bin/sign.jks` 已被 `.gitignore` 排除，仓库里不带私钥。

## 安全

- 以无特权账户运行，`data/`、`bin/` 不要落在静态目录里。
- 上传的 APK 是不可信输入，别用 root 跑，也别把服务裸奔在公网。
- 建议前面挂 Nginx 反代 + TLS + 访问控制，只放行 `127.0.0.1:8080` 或 `php-fpm`。

## 常见问题

| 现象 | 原因 | 处理 |
|---|---|---|
| 上传后一直是 `uploaded` | 没点开始，或并发满了 | 看 `MAX_CONCURRENT` |
| `running` 卡很久 | 包大 / 内存不够 | 提高 `JAVA_MEM`，看 `data/jobs/<id>/log.txt` |
| 装上提示签名冲突 | 与已安装版本证书不同 | 卸载旧版，或换回原签名 key |
| `Cannot allocate memory` | 4G 内存被并发吃满 | `MAX_CONCURRENT=1`、`JAVA_MEM=1024m` |
| 中文文件名乱码 | 服务器 locale | `export LANG=C.UTF-8` |

## 目录

```
xuejiyvm/
├── config.php / config.example.php   配置
├── lib/app.php                       任务管理、限流、复用、统计
├── public/                           唯一对外目录（index / admin / api / assets）
├── bin/
│   ├── nmmpkt.jar                    加固引擎（含 apksig）
│   ├── gen-sign.sh                   生成签名密钥
│   ├── engines/<abi>/                4 ABI 预编译壳
│   └── shell-src/                    壳源码（vmp_stub.c + build.sh）
├── docs/deploy-baota.md              宝塔部署详解
└── data/                             运行时生成
```

## 许可与第三方

Web 端与壳源码 MIT，见 [LICENSE](LICENSE)。加固引擎是开源 NMPP 的改动版二进制，其上游许可请自行核对后再分发，细节见 [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md)。
