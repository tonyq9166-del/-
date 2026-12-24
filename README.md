# 商用密码工具箱 · Offline Crypto Toolbox

在 Windows 桌面程序或本机浏览器里进行密码运算、文件校验、证书检查和协议解析。两种入口共享同一套中文界面和本地 Go 引擎。

A Chinese-language cryptography workbench for Windows and a locally hosted Web UI. Includes SM2, SM3, SM4, SM9, ZUC, X.509, CMS, file integrity checks and protocol inspection.

## 先选一个入口

| 我想做什么 | 在哪里开始 |
| --- | --- |
| 比较两份文件、核验摘要、签名验签或加解密 | 文件操作 |
| 检查证书格式、签发关系、P7B 或 PFX 容器 | 证书与密钥格式 |
| 解析 ASN.1、电子签章、时间戳 | ASN.1 与电子签章 |
| 区分消息和摘要、查看编码与计算记录 | 非对称与签名，展开页面下方的学习说明 |
| 在授权的测试数据上查看会话和握手 | 协议与流量 |
| 重开一组输入和结果 | 顶部的保存全部、打开 |

## Windows x64 快速开始

需要 Git、Node.js 22 或更新版本、Go 1.26 和 .NET 10 SDK。桌面程序还需要 WebView2 Runtime。第一次还原 .NET 依赖需要访问 NuGet。前端依赖已随源码提供。

在仓库根目录打开 PowerShell。先构建原生引擎，两种入口均使用它。

~~~powershell
Set-Location native/crypto-engine
go build -mod=vendor -trimpath -o bin/windows-x64/offline-crypto-engine.exe .
Set-Location ../..
~~~

### 本机 Web 版

~~~powershell
dotnet build web/OfflineCryptoTool.Web -c Release
dotnet web/OfflineCryptoTool.Web/bin/Release/net10.0/OpenCryptoToolbox.Web.dll
~~~

打开 [本机 Web 版](http://127.0.0.1:18080)。按 Ctrl+C 关闭。默认仅监听回环地址。直接双击 HTML 无法提供本地引擎服务。

### 桌面版

~~~powershell
dotnet build desktop/OfflineCryptoTool -c Release
./desktop/OfflineCryptoTool/bin/Release/net10.0-windows/OpenCryptoToolbox.exe
~~~

桌面程序把前端资源嵌入程序集，用户配置独立保存在 %LOCALAPPDATA%\OpenCryptoToolbox。可选的抓包功能需要相应的本机工具和权限。

## 数据与使用边界

- 在本机运行 Web 服务。需要原生引擎的请求会将输入传给当前 Web 主机，默认未设置访问口令。不要把默认服务直接暴露到网络。主动查询 OCSP 时会访问相关服务。
- 工作区可包含原文件、私钥及计算结果。只用合成数据复现问题，切勿上传私钥、口令、会话密钥或真实工作区。
- SM9 示例使用 test@example.org。验证既有材料时应填写生成该用户密钥所用的实际标识。已保存的输入优先。
- 结构解析、摘要一致、签名值验证、签发关系和信任判断各有范围。测试用临时 CA 仅供本地验证。引擎自检不代表标准认证。
- 本仓库提供源码和构建方法。未附预编译程序、安装器、业务样本、历史发布记录或攻击和密钥恢复实验。包含未收录页面的存档不保证完整恢复。

## 维护与验证

在根目录执行以下命令。最后一条 Web 接口检查需要先完成 Web 构建。它在本机随机端口启动临时服务。

~~~powershell
node --check prototype/offline-crypto-tool/app.js
node --check prototype/offline-crypto-tool/release-integrity.js
node scripts/verify_release_integrity.mjs
node scripts/verify_security_hardening.mjs
node scripts/verify_web_http_runtime.mjs
~~~

~~~powershell
Set-Location native/crypto-engine
go mod verify
go test ./...
Set-Location ../..
~~~

部分互操作测试需要 OpenSSL 和 Node.js。保留 Go vendor 内的兼容性补丁，升级依赖前请先阅读[引擎说明](native/crypto-engine/THIRD_PARTY_NOTICES.md)。测试向量仅供验证，请勿复用测试密钥。

| 目录 | 维护内容 |
| --- | --- |
| [prototype/offline-crypto-tool](prototype/offline-crypto-tool) | 共享页面、工作区、Worker 和浏览器侧依赖 |
| [native/crypto-engine](native/crypto-engine) | Go 引擎、协议命令与测试 |
| [desktop/OfflineCryptoTool](desktop/OfflineCryptoTool) | Windows 窗口、WebView2 和原生桥 |
| [web/OfflineCryptoTool.Web](web/OfflineCryptoTool.Web) | ASP.NET Core 服务、请求边界和资源路由 |
| [scripts](scripts) | 资源构建、完整性与安全回归检查 |

## 许可

项目自有代码采用 [MIT](LICENSE)。第三方组件按各自许可分发，见[浏览器依赖](prototype/offline-crypto-tool/vendor/README.md)、[主题图标](prototype/offline-crypto-tool/assets/theme-icons-LICENSE.txt)、[OCR 资源](prototype/offline-crypto-tool/vendor/code-ocr/README.md)、[OCR Worker 依赖](THIRD_PARTY_OCR_NOTICES.md)、[Go 依赖](native/crypto-engine/vendor)和 [ML-KEM 许可](native/crypto-engine/internal/observedmlkem/LICENSE)。
