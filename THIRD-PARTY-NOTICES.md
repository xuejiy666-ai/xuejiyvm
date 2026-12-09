# 第三方组件与来源说明

## bin/nmmpkt.jar

开源 **NMPP**（Native Method Protection Project）的改动版打包，主类 `nmmpkt.cli.MainKt`，内含 apksig 用于 zip 对齐与签名。

- 来源：上游 NMPP 项目源码，本仓库分发的是**改动后的二进制**，不含上游完整源码。
- 本仓库对它的改动：CLI 入口整合（`Args` / `InProcSign` / `ApkVerifierShim`）、引擎候选自动探测、规则模式扩展（`oncreate` / `package` / `axml` / `manual` / `custom`）。
- **待核实**：上游采用哪种许可，我这边的信息不足以下结论。再分发前请到上游仓库确认许可证类型（若为 GPL 系，则分发本二进制需同时提供对应源码）。这一条必须在正式发布前确认。

## bin/engines/

4 个 ABI 的预编译壳：`stub.so`、`stub_v0..v7.so`（八套等价变体，用于降低同构特征）、`libvmp.so` 运行时。
二进制由 `bin/shell-src/vmp_stub.c` 编译而来，源码随仓库提供。

## OLLVM

壳源码默认用 OLLVM（`-fla -sub -split -sobf`）编译，`install-bt.sh` 会安装 `23.1.4` 版。OLLVM 为独立开源项目，遵循其自身许可（LLVM 系，Apache-2.0 WITH LLVM-exception）。

## apksig

`nmmpkt.jar` 内打包了 Google 的 apksig，Apache License 2.0。

## 其他

PHP 端无第三方库依赖，仅用标准扩展（json、fileinfo）。
