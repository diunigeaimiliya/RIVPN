# 发布 RIVPN

## 准备下一个补丁版本

在仓库根目录运行一次以下命令。脚本读取 `VERSION`，将末位加一，同步安装器版本、README 标题和下载地址，并在 `CHANGELOG.md` 首部插入带本地日期的新章节。历史章节保留原来的版本和链接。

```bash
python3 scripts/release.py --bump
git diff -- VERSION install.sh README.md CHANGELOG.md
```

用本版实际改动替换新章节的占位注释，再运行以下命令。成功时输出的字符串就是发布标签。同一版本修正内容或重试构建时，直接从这一步开始。

```bash
python3 scripts/release.py --check
```

检查会核对四个文件的版本、更新记录首段和 GitHub 标签。打包前会再次执行相同的检查。发布分支准备就绪后，提交这四个文件和本次改动。

## 本地验证

在 Linux 或 macOS 上准备 Python 3.10+、Ruff、ShellCheck、Node.js 24 和 Playwright。单元测试使用 Python 标准库，浏览器测试使用模拟节点和文档 IP。运行以下命令前切到仓库根目录。

```bash
python3 -B -m unittest discover -s tests
bash install.sh --help
ruff check --target-version py310 .
shellcheck install.sh check.sh uninstall.sh
node --check web/app.js
npm install --no-save --ignore-scripts playwright@1.61.1
npx playwright install chromium
node tests/dashboard.cjs
```

要刷新 README 示例图，运行 `node tests/dashboard.cjs --screenshot`。发布前检查图片使用模拟数据，核对提交文件列表和 `git diff --check`。

## 打包

```bash
python3 -B scripts/release.py
cd dist
sha256sum --check SHA256SUMS
```

macOS 的校验命令为 `shasum -a 256 -c SHA256SUMS`。打包脚本仅收录清单中的源码、文档、测试与工作流，统一文件时间和权限，逐个文件比对两个压缩包，并从部署文件清单生成单文件安装器。使用同一次构建生成的四个文件发布。

| 文件 | 用途 |
| --- | --- |
| `rivpn-install.sh` | README 一键安装命令下载的脚本，内置运行文件及其 SHA-256 |
| `RIVPN-<标签>.tar.gz` | Linux 部署 |
| `RIVPN-<标签>.zip` | 完整源码，可解压后更新仓库 |
| `SHA256SUMS` | 安装器和两份压缩包的 SHA-256 |

## 更新 GitHub

1. 将已验证的提交合并到目标仓库的 `main`。若手动上传，解压 ZIP 后将内层目录的内容放在仓库根目录，包括 `.github/workflows/ci.yml` 和 `.gitignore`。确认 `VERSION` 与 `install.sh` 和 `README.md` 同级。`dist/` 里的文件作为 Release 附件单独上传。
2. 打开 Actions，确认目标提交的 **Test and package** 全部通过。推送、PR 和手动触发都会运行测试并生成 `rivpn-release` 产物。工作流使用只读权限，测试 Python 3.10、3.12、3.14 和 Chromium，并解压 tar 包再次执行 Python 测试。
3. 同一提交可以重复构建。新提交复用已发布标签时，Actions 会停止打包，提示运行 `python3 scripts/release.py --bump` 并补全更新记录。以标签触发时，标签必须与 `python3 scripts/release.py --check` 的输出完全一致。
4. 在 Releases 中选择 **Draft a new release**。以已验证的提交创建上一步确认的标签，标题填 `RIVPN <标签>`，正文可复制 `CHANGELOG.md` 的最新章节。
5. 上传本次构建的 `SHA256SUMS` 及其中列出的三个文件，保持 `rivpn-install.sh` 的文件名。若使用 Actions 产物，先解压外层 `rivpn-release.zip`。
6. 发布后使用 README 的在线命令测试下载，首次可将命令末尾改为 `| bash -s -- --version`，确认输出与标签一致。随后在测试机运行安装与健康检查，在客户端核对出口。

增删运行文件时更新 `deploy.py` 中的 `PROGRAM`。增删测试、文档或工作流时更新 `scripts/release.py` 中的打包清单。
