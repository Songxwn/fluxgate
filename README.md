# FluxGate

**SSH × iptables NAT 控制台** —— 一款为网络运维打造的 Windows 桌面客户端：把所有规则命令放进同一个交互式 SSH Shell 窗口里执行，支持 **成对 NAT 规则（DNAT + SNAT）** 的创建、修改、删除，也支持筛选查询、批量暂存、执行前确认与持久化保存。

- 语言：Rust（egui / eframe，原生 OpenGL 渲染）
- 平台：**仅 Windows AMD64（x86_64）**
- 构建与发布：GitHub Actions 自动构建、测试并发布到 GitHub Releases（无需本地编译）

## 核心工作方式：所有命令都在交互 Shell 窗口中执行

**应用不会为“读取规则 / 应用规则 / 保存规则”另开 SSH 连接。**

1. 点击左侧 **「连接 SSH」**（或顶部「交互 Shell」→「连接终端」），在窗口中完成登录：密码、OTP / 动态口令、私钥口令，以及 JumpServer 等堡垒机的资产菜单，全部在这一个交互式终端里完成。
2. 到达目标 Linux 主机的 Shell 提示符后，点击「读取规则」「预览并应用」或「持久化保存」。确认后窗口会切到「交互 Shell」，把已确认的脚本注入当前这条会话执行，并在本窗口内显示输出；完成后自动回到规则列表。
3. 如果点击规则操作时还没有活动的 Shell，应用会自动打开交互 Shell 并提示先完成登录，登录后再点一次即可。

因此，**JumpServer 等需要 OTP 验证、并在交互菜单里选择资产的场景可以正常使用**：OTP 和菜单交互只发生在交互 Shell 中，后续所有 iptables 命令都复用这条已登录会话。

- 读取、应用、保存的脚本都通过带引号的 heredoc 注入，不会经过外层 Shell 二次解释；执行期间终端输入被锁定，避免与命令输出标记交错。
- 批量脚本仍带快照哈希守卫；只要远端当前表与读取时快照不一致，整批在修改任何规则前中止。
- 如果未检测到目标主机提示符（还在堡垒机菜单里、命令未执行等），15 秒后会中止并提示，不影响你继续在窗口里操作。
- 想彻底换一条会话：在左侧修改连接信息会自动关闭旧终端，重新点击「连接 SSH」即可。

> 交互 Shell 里**手工输入**的命令会直接发送到远端；从规则工作台发出的命令仍会先经过确认页面，再注入同一个 Shell 窗口执行。

## 成对 NAT 规则（DNAT + SNAT）

很多端口映射是下面这种「指定源 IP 的 DNAT + 回程 SNAT」成对出现的：

```bash
sudo iptables -t nat -A PREROUTING  -s 103.236.56.202 -d 122.9.62.176 -p tcp -m tcp --dport 51001 -j DNAT --to-destination 172.29.10.246:2307
sudo iptables -t nat -A POSTROUTING -s 103.236.56.202 -d 172.29.10.246 -p tcp -m tcp --dport 2307  -j SNAT --to-source 192.168.252.114
```

FluxGate 将这种组合作为一等公民：

- **自动识别与分组**：读取 `nat` 表后，符合以下形状的规则会自动合并为一行「DNAT + SNAT」成对条目，并显示「回程 SNAT」地址：
  - `PREROUTING` 的 DNAT 规则与 `POSTROUTING` 的 SNAT 规则；
  - 协议相同（`tcp` / `udp`）、源 IP / CIDR 相同；
  - SNAT 的目的地址、目的端口分别等于 DNAT 的内部主机与内部端口；
  - 两条规则都是基础表单可完整表达的简单规则，且备注一致。
  - 含扩展匹配（如 `multiport`、`ipset`）或备注不同的规则不会被强行配对，仍按单条显示和编辑，避免修改时丢失参数。
- **「+ 成对规则」**：一个表单填写 源 IP、外部目的 IP（VIP）、协议、外部端口、内部主机 IP、内部端口、SNAT 源地址，以及可选的 DNAT 入接口、SNAT 出接口、共用备注；下方实时预览将生成的两条 `sudo iptables` 命令。
- **成对创建**：两条规则一起进入待应用队列（`-A PREROUTING … DNAT` 在前，`-A POSTROUTING … SNAT` 在后），要么都入队、要么都不入队。
- **成对修改**：点击「编辑成对」修改一个表单，两条规则一起更新（分别用 `-R PREROUTING 序号` 与 `-R POSTROUTING 序号` 替换原规则）；改回原值会自动取消暂存修改。
- **成对删除**：「删除成对」把两条规则一起加入队列，按完整规则参数精确删除（`-D`）；再次点击「撤销」可同时取消。删除会覆盖同一对规则上尚未应用的修改。
- 需要单条操作时，仍可使用 `+ SNAT`、`+ DNAT`、`+ 自定义规则` 以及每行单独的编辑 / 删除。

## 批量、确认与 sudo

- 新增、修改、删除（包括成对操作）都先进入 **待应用队列**，不会立即执行；最多 200 项，可连续暂存后一次性应用，`Ctrl+Enter` 可直接进入确认页。
- 队列底部实时展示每条变更：`ADD` / `EDIT` / `DEL`，修改项同时显示旧值（删除线）和新值。
- 读取、批量应用、持久化保存 **全部** 先进入「执行前确认」页面，展示将在服务器上执行的真实 `sudo` 命令，并标明会在交互 Shell 中执行。
- 默认只列出 `iptables` / `iptables-save` 命令；勾选「显示完整脚本」可查看系统识别、快照校验、文件写入等辅助步骤；可一键复制服务器命令。
- 远端脚本统一通过 `sudo -n /bin/sh -s`（从 heredoc 读入）执行；没有免密 sudo 会失败并把远端错误显示在终端与状态栏，不会改用交互式提权。
- 批量命令顺序：先全部替换（`-R`，使用原始序号），再全部精确删除（`-D 链 完整参数`），最后全部追加（`-A`）。规则参数逐个加 shell 引号，备注中的 `$()`、引号等不会被展开。
- 脚本总长度超过 24000 字节或单条命令超过 3500 字节会拒绝并提示（避免向交互终端一次注入过长内容/超长单行），请分多批应用或缩短备注、参数。
- 校验与修改之间不是数据库事务：请避免在确认执行期间用其他工具同时改动该表。执行成功后列表标记为「需刷新」，刷新核对后再做持久化保存。

## 过滤查询与规则编辑

- 全文搜索（按 `/` 快速聚焦）：链名、序号、目标、协议、源/目的地址与端口、转换地址、备注与完整参数；成对条目会同时搜索 DNAT 与 SNAT 两侧。
- 目标快捷筛选：`全部规则 / SNAT / DNAT`（带数量）；按链筛选；按协议筛选（`tcp / udp / icmp / 其他`）。
- 单条表单：链、协议、源/目的 CIDR、源/目的端口（支持 `8000:8010` 范围）、入/出接口、转换地址、备注。
- 自定义规则：填写链名之后的完整参数，支持扩展匹配与任意目标；`MASQUERADE`、`RETURN`、`ACCEPT` 等都能显示、暂存删除或替换参数。
- 表单在入队前校验（IPv4、CIDR、端口范围、内部主机、网卡名、危险操作参数等）。

## SSH 会话、认证与密钥

- **保存会话**：会话名称、模式、主机、端口、用户名、跳板、认证方式、私钥路径、规则表，存放在 `%APPDATA%\FluxGate\sessions.json`（原子写入）。**密码、OTP、私钥内容、私钥口令都不会写入磁盘。**
- **连接模式**：
  - SSH 直连 / 堡垒机：直接连接目标主机，或连接 JumpServer 等堡垒机网关（使用其 SSH 端口，如 2222），登录后在交互 Shell 菜单中选择资产。
  - SSH 跳板（`ProxyJump`，如 `ops@bastion:22`）。
- **认证方式**（在交互 Shell 中完成实际验证）：
  - 自动：本机 SSH Agent / `~/.ssh/config` / 默认密钥；
  - 密码 / OTP：在终端中输入密码、动态口令、验证码；OpenSSH 优先使用 `keyboard-interactive` 以兼容多轮验证；
  - 私钥文件：文件选择器或绝对路径（`id_ed25519`、`id_rsa` 等，拒绝 `.pub`），加密私钥的口令在终端中输入；会话只保存路径。
- 主机指纹校验固定为 `StrictHostKeyChecking=yes`：首次连接前请先在系统终端 `ssh` 一次确认指纹。
- 依赖系统自带的 OpenSSH 客户端（Windows 10/11 默认包含 `C:\Windows\System32\OpenSSH\ssh.exe`）。
- 修改连接信息会关闭旧终端，避免把新配置的规则命令误发到旧会话。

## iptables 持久化保存

- 读取规则时自动识别 `/etc/os-release`：

  | 系统 | 保存路径 |
  | --- | --- |
  | Debian / Ubuntu | `/etc/iptables/rules.v4` |
  | CentOS / RHEL / Rocky / AlmaLinux / Oracle Linux | `/etc/sysconfig/iptables` |

- 「持久化保存到服务器」通过交互 Shell 执行 `iptables-save`，写入同目录临时文件并确认包含 `COMMIT` 后再原子替换目标文件（权限 `0600`）；只覆盖持久化文件，不清空运行中的规则。
- 确认页会显示实际路径和完整脚本；系统无法识别时可手动选择格式。
- 服务提示：Debian/Ubuntu 通常由 `netfilter-persistent` 在开机时加载 `/etc/iptables/rules.v4`；RHEL 系由 `iptables-services` 加载 `/etc/sysconfig/iptables`。如未安装对应服务，请自行启用。

## 内置交互式 Shell

- Windows ConPTY 伪终端运行本机 OpenSSH，支持 ANSI 颜色、光标、备用屏幕、窗口自适应、滚轮回看历史（最多 4000 行）、复制屏幕文本、断开 / 重新连接。
- 键盘映射：方向键、Home/End、PageUp/PageDown、F1–F12、Tab（不会被 egui 焦点切换抢走）、Esc、Ctrl 组合键（Ctrl+C 发送中断）、Ctrl+V / Ctrl+Shift+V 粘贴（支持 bracketed paste）。
- 已确认的规则命令在窗口中执行时，标题栏显示「正在交互 Shell 中执行已确认的命令」，输入被锁定，断开按钮禁用；结束后自动解锁。
- 适合登录、排查和手工运维；手工输入的命令直接生效。

## 界面

- 深色霓虹风格（默认）与浅色主题、中文 / English 即时切换，偏好与「动效」开关保存在 `%APPDATA%\FluxGate\appearance.conf`。
- 环境光晕与点阵背景、工具栏流光、Logo 光泽、网络拓扑空状态动画、视图切换淡入上滑、终端打字动画、状态呼吸灯。
- 关闭「动效」后全部动画静止；窗口失焦时暂停动画重绘。

## 使用步骤

1. 在系统终端确认目标主机（或堡垒机）指纹，并确认目标 Linux 主机已安装 `iptables`、`iptables-save`、`sha256sum`，且账号可 `sudo -n iptables -t nat -S`。
2. 打开 FluxGate，在左侧填写连接信息（或打开已保存会话），选择认证方式与规则表（默认 `nat`）。
3. 点击 **「连接 SSH」**，在交互 Shell 中完成登录（密码 / OTP / 私钥口令 / 堡垒机菜单），直到出现目标 Linux 主机的 Shell 提示符。
4. 点击「读取规则」，核对确认页中的 `sudo` 命令并确认；命令会在交互 Shell 中执行，完成后自动回到规则列表。
5. 使用搜索、目标 / 链 / 协议筛选快速定位；成对规则会合并显示。
6. 点击「+ 成对规则」创建 DNAT + SNAT 规则对，或使用「编辑成对」/「删除成对」；也可以对单条规则编辑或删除。所有变更只进入待应用队列，不会立即执行。
7. 点击「预览并应用」（或 `Ctrl+Enter`），检查差异卡片与全部 `sudo iptables` 命令，点击「确认并在 Shell 中执行全部变更」；窗口会切到交互 Shell 执行，完成后回到列表。
8. 列表标记为「需刷新」时点击「刷新规则」并确认，核对运行中的规则。
9. 需要重启后仍保留时，点击左侧「持久化保存到服务器」并确认（同样在交互 Shell 内执行）。

## 安全模型

- 唯一的 SSH 通道是用户可见的交互 Shell 窗口；规则命令不会另起 SSH 进程，也不会绕过该窗口。
- 所有远端写入都经过 `sudo -n /bin/sh -s` 单一权限边界，并设置 `PATH=/usr/sbin:/usr/bin:/sbin:/bin`，避免 `PATH` 劫持。
- 规则脚本以带引号的 heredoc 注入，外层 Shell 不展开规则文本；随机起止标记的拼装方式避免被回显误判；执行期间锁定手动输入。
- 批量应用前有快照哈希守卫；删除永远精确匹配完整规则或完整成对规则，不按序号删除。
- 连接字段白名单校验，拒绝以 `-` 开头的参数注入；主机指纹严格校验。
- 密码、OTP、私钥口令只在交互终端中输入，应用不保存、侧栏也不收集密码。
- 交互 Shell 中手工输入的命令不受批量确认保护，界面中已明确提示。

## 远端要求与限制

- 远端：Linux + IPv4 `iptables`（`iptables-nft` 或 `iptables-legacy`）+ `iptables-save` + `sha256sum` + 支持 `sudo -n` 的账号；执行规则命令时需处于目标主机的 POSIX Shell 提示符。
- 本地：Windows 10 1809 及以上 / Windows 11，x64；系统 OpenSSH 客户端；支持 OpenGL 的显卡驱动。
- 仅管理 IPv4；不提供 `ip6tables`、`nft` 原生语法或清空/回滚整个表的功能。
- 成对识别只针对基础表单可表达的简单 DNAT/SNAT 对；含扩展匹配的规则按单条管理。
- 不负责安装/启用 `netfilter-persistent` 或 `iptables-services`。
- 发布包未做代码签名，首次运行可能出现 SmartScreen 提示。

## 下载

前往 [GitHub Releases](https://github.com/Songxwn/fluxgate/releases) 下载：

- `FluxGate-windows-amd64-setup.exe`：安装包（Inno Setup，可选择安装目录、创建桌面快捷方式）。
- `FluxGate-windows-amd64.zip`：便携版（解压后运行 `FluxGate.exe`）。
- `SHA256SUMS.txt`：校验和。

## 构建与发布（GitHub Actions）

工作流位于 `.github/workflows/release.yml`，仅在 `windows-2025` 运行器上构建 `x86_64-pc-windows-msvc`：

- 每次 push / PR：下载并校验 Noto Sans SC 字体 → `cargo test` → `cargo build --release` → 生成 ZIP 与安装包 → 上传 Actions artifacts。
- 推送 `v*` 标签：构建成功后自动创建 GitHub Release，附 ZIP、安装包与 `SHA256SUMS.txt`。

```powershell
# 先更新 Cargo.toml / installer/fluxgate.iss 中的版本号并提交
git push origin main
git tag v1.1.0
git push origin v1.1.0
```

## 代码结构

| 文件 | 作用 |
| --- | --- |
| `src/main.rs` | 应用状态、规则列表/成对与单条编辑器/确认页/终端页、交互 Shell 内命令调度 |
| `src/pairs.rs` | DNAT+SNAT 成对识别、成对表单模型与两条规则的生成校验 |
| `src/batch.rs` | 待应用队列（单条与成对原子入队/修改/删除）、`-R/-D/-A` 命令生成、脚本校验 |
| `src/rules.rs` | `iptables -S` 解析、单条规则表单生成与校验、系统检测与持久化脚本 |
| `src/remote.rs` | 连接校验、交互终端 SSH 参数、`sudo` 请求与预览构造 |
| `src/shell.rs` | ConPTY 伪终端、VT100 解析与渲染、确认命令的 heredoc 注入/输出捕获/输入锁定 |
| `src/sessions.rs` | 会话保存/更新/删除（原子 JSON） |
| `src/appearance.rs` | 主题、偏好、动画、视觉组件与错误消息英文映射 |
| `assets/make_icon.py` | 程序化生成 FluxGate 图标（Pillow） |

## 许可证

MIT。界面使用 Noto Sans SC 字体（SIL Open Font License 1.1），安装包与便携包内附 `FONT-LICENSE.txt`。
