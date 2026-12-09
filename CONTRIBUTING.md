# 参与贡献

1. Fork 后单开分支，一次只做一件事。
2. PHP 代码保持单文件可读，不引入 Composer 依赖（部署环境往往只有 php-fpm）。
3. 改 `public/` 下的页面时，注意所有输出都要过 `htmlspecialchars`；`data/` 里的内容一律视为不可信。
4. 不要提交 `data/`、`bin/sign.jks`、任何真实 APK 或客户样本。
5. 提交前自查：

```bash
php -l config.php && for f in lib/*.php public/*.php; do php -l "$f"; done
bash -n bin/gen-sign.sh install-bt.sh
```

6. PR 里写清动机、改动点、验证方式（在哪台机器、什么包、什么结果）。
