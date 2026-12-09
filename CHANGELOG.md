# 更新记录

## 2.0.0

- 网页端重构：前后台分离到 `public/`，任务管理收敛到 `lib/app.php`。
- 新增 6 种加固模式：`oncreate` / `all` / `package` / `axml` / `manual` / `custom`。
- 新增限流（每 IP 每小时 10 次）、任务硬超时（30 分钟）、同包同选项复用。
- 新增每包现编壳流水线（`bin/shell-src`），可用 OLLVM 三档强度。
- 新增后台统计与任务列表（`admin.php`），首次访问自设密码。
- 壳运行时补 anti-frida / anti-xposed / anti-dump / 自校验，字符串三层混淆。
- 签名改为仓库内不带私钥，由 `bin/gen-sign.sh` 生成；`config.example.php` 提供模板。
