# FluxGate

**SSH × iptables NAT 控制台** —— 一款为网络运维打造的 Windows 桌面客户端：把远端 `iptables` 规则变成可筛选、可批量暂存、可预览、可一键确认的现代工作台，并内置一个可直接登录的交互式 Shell。

- 语言：Rust（egui / eframe，原生 OpenGL 渲染）
- 平台：**仅 Windows AMD64（x86_64）**
- 构建与发布：GitHub Actions 自动构建、测试并发布到 GitHub Releases（无需本地编译）

## 功能亮点

### 1. 批量快速编辑（核心）

- 新增、修改、删除都先进入 **待应用队列**，不会立即执行；可以连续暂存任意多条（最多 200 项）后一次性应用。
- 队列底部实时展示每条变更：`ADD` / `EDIT` / `DEL`，修改项同时显示旧值（删除线）和新值。
- 支持按 `Ctrl+Enter` 从列表直接进入确认页。
- 同一规则重复编辑会原地更新；删除与修改可互相切换；已暂存的新增规则可以「载入编辑」。
- 应用时生成一个受保护的批量脚本：
  1. 先计算远端当前表的 SHA-256，与读取时的快照比对，不一致则**整批中止**，不修改任何规则；
  2. 第一步执行全部替换（`-R 链 序号`），此时仍使用原始序号，不会因前序操作错位；
  3. 第二步执行全部删除（`-D 链 完整规则参数`，精确匹配，不依赖会移位的序号）；
  4. 第三步执行全部追加（`-A 链 参数`）；
  5. 所有规则参数逐个加 shell 引号，备注中的 `$()`、引号等不会被本地或远端 shell 意外展开。
  6. 生成的脚本作为单个 OpenSSH 参数传递，受 Windows 命令行长度限制；脚本超过 24000 字节时会拒绝并在确认前提示分多批应用。

> 校验与修改之间不是数据库事务：请避免在确认执行期间用其他工具同时改动该表。执行完成后列表会标记为「需刷新」，刷新核对后再做持久化保存。

### 2. 每一次实际执行都必须确认，且统一加 `sudo`

- 读取规则、批量应用、持久化保存 **全部** 先进入「执行前确认」页面，展示将在服务器上执行的真实 `sudo` 命令。
- 默认只列出 `iptables` / `iptables-save` 命令；勾选「显示完整脚本」可查看系统识别、快照校验、文件写入等辅助步骤。
- 可一键复制「服务器命令」自行审计。
- 远端通过 `sudo -n /bin/sh -ec '…'` 执行；没有免密 sudo 时会直接失败并显示远端错误，不会偷偷改用交互式提权。

### 3. 过滤与查询

- 全文搜索（按 `/` 快速聚焦）：链名、序号、目标、协议、源/目的地址与端口、转换地址、备注与完整参数。
- 目标快捷筛选：`全部规则 / SNAT / DNAT`，带实时数量。
- 按链筛选、按协议筛选（`tcp / udp / icmp / 其他`）。
- 过滤结果即时刷新；无匹配时可一键清除全部过滤条件。

### 4. 规则编辑

- 便捷表单：链、协议、源/目的 CIDR、源/目的端口（支持 `8000:8010` 范围）、入/出接口、转换地址（`IPv4` 或 `IPv4:端口` / 端口范围）、备注。
- 新增 SNAT / DNAT 时自动选择默认链（`POSTROUTING` / `PREROUTING`），也可改选其他已有链。
- **自定义规则**：直接填写链名之后的完整参数，支持 `-m multiport` 等扩展匹配与任意目标；`MASQUERADE`、`RETURN`、`ACCEPT` 等都能显示、暂存删除或替换参数。
- 表单与参数在进入队列前即校验（IPv4、CIDR、端口范围、网卡名、危险操作参数等）。

### 5. SSH 会话与密钥登录

- **保存会话**：会话名称、模式、主机、端口、用户名、跳板、认证方式、私钥路径、规则表。
  - 存放在 `%APPDATA%\FluxGate\sessions.json`（原子写入）。
  - **密码、OTP、私钥内容、私钥口令都不会写入磁盘**；选择私钥登录时只保存私钥路径。
- **连接模式**：
  - SSH 直连
  - SSH 跳板（`ProxyJump`，如 `ops@bastion:22`）
- **认证方式**：
  - 自动：本机 SSH Agent / `~/.ssh/config` / 默认密钥（`BatchMode=yes`）
  - 密码 / 动态口令：侧栏密码仅本次运行有效；留空则连接时弹出独立置顶窗口询问密码或 OTP
  - 私钥文件：文件选择器或绝对路径（`id_ed25519`、`id_rsa` 等，拒绝 `.pub`），加密私钥会弹窗询问口令
- 主机指纹校验固定为 `StrictHostKeyChecking=yes`：首次连接请先在系统终端 `ssh` 一次确认指纹。
- 依赖系统自带的 OpenSSH 客户端（Windows 10/11 默认包含 `C:\Windows\System32\OpenSSH\ssh.exe`）。

### 6. iptables 持久化保存

- 读取规则时自动识别 `/etc/os-release`，选择持久化格式：

  | 系统 | 保存路径 |
  | --- | --- |
  | Debian / Ubuntu | `/etc/iptables/rules.v4` |
  | CentOS / RHEL / Rocky / AlmaLinux / Oracle Linux | `/etc/sysconfig/iptables` |

- 「持久化保存到服务器」会用 `iptables-save` 导出**全部 IPv4 表**，写入同目录临时文件并确认包含 `COMMIT` 后再原子替换目标文件（权限 `0600`）。
- 只覆盖持久化文件，不会清空运行中的规则，也不会自动重启服务。
- 系统无法识别时可手动选择格式；确认页会显示实际路径和完整脚本。
- 服务提示：Debian/Ubuntu 通常由 `netfilter-persistent` 在开机时加载 `/etc/iptables/rules.v4`；RHEL 系由 `iptables-services` 加载 `/etc/sysconfig/iptables`。如未安装对应服务，请自行启用。

### 7. 内置交互式 Shell

- 顶部切换到「交互 Shell」，点击「连接终端」即可通过内嵌伪终端（Windows ConPTY）运行本机 OpenSSH 登录远端，获得完整交互式登录 Shell。
- 支持 VT100/ANSI 颜色、光标、备用屏幕、窗口自适应、滚轮回看历史（最多 4000 行）、复制屏幕文本、断开 / 重新连接。
- 键盘映射：方向键、Home/End、PageUp/PageDown、F1–F12、Tab、Esc、Ctrl 组合键（Ctrl+C 发送中断）、Ctrl+V / Ctrl+Shift+V 粘贴。
- 密码、私钥口令、OTP 直接在终端里输入，不经过侧栏密码框。
- ⚠️ 交互终端用于登录与手工运维，终端里输入的命令会**直接**发送到远端，不经过批量确认流程；所有规则编辑操作仍必须在「规则编辑」工作台确认后执行。

### 8. 界面

- 深色霓虹风格（默认）与浅色主题、中文 / English 即时切换，偏好与「动效」开关保存在 `%APPDATA%\FluxGate\appearance.conf`。
- 环境光晕与点阵背景、工具栏流光、Logo 光泽、网络拓扑空状态动画、执行中雷达波纹、视图切换淡入上滑、终端打字动画、状态呼吸灯。
- 关闭「动效」后全部动画静止；窗口失焦时暂停动画重绘。

## 使用步骤

1. 在系统终端确认目标主机指纹（`ssh user@host`），并确认远端已安装 `iptables`、`iptables-save`、`sha256sum`，且该账号可 `sudo -n iptables -t nat -S`。
2. 打开 FluxGate，在左侧填写连接信息（或打开已保存会话、保存新会话），选择认证方式与规则表（默认 `nat`）。
3. 点击「读取规则」，核对确认页中的 `sudo` 命令并确认。
4. 在列表中使用搜索、目标/链/协议筛选快速定位规则。
5. 新增 / 编辑 / 删除规则：变更进入底部队列，**不会执行**；可继续暂存更多变更。
6. 点击「预览并应用」（或 `Ctrl+Enter`），在确认页检查差异卡片与所有 `sudo iptables` 命令，点击「确认执行全部变更」。
7. 执行成功后列表标记为「需刷新」；点击「刷新规则」并确认，核对运行中的规则。
8. 需要重启后仍保留时，点击左侧「持久化保存到服务器」并确认。
9. 需要直接登录排查时，切换到「交互 Shell」→「连接终端」。

## 安全模型

- 每次 SSH 非交互操作都新建连接；不保存任何密码或口令。
- 所有远端写入都经过 `sudo -n /bin/sh -ec` 单一权限边界，并带 `PATH=/usr/sbin:/usr/bin:/sbin:/bin`，避免 `PATH` 劫持。
- 连接字段白名单校验，拒绝以 `-` 开头的参数注入；主机指纹严格校验。
- 侧栏密码仅通过本机一次性随机票据通道交给 OpenSSH askpass 进程，不写入命令行、环境变量明文或配置文件；只有「纯密码」提示才允许使用侧栏密码，OTP、密码+OTP、选项确认与跳板机提示一律单独弹窗。
- 批量应用前有快照哈希守卫；批量脚本的删除永远精确匹配完整规则，不按序号删除。
- 交互式 Shell 是显式的手工通道，不受批量确认保护，界面中已明确提示。

## 远端要求与限制

- 远端：Linux + IPv4 `iptables`（`iptables-nft` 或 `iptables-legacy` 均可）+ `iptables-save` + `sha256sum` + 支持 `sudo -n` 的账号。
- 本地：Windows 10 1809 及以上 / Windows 11，x64；系统 OpenSSH 客户端；支持 OpenGL 的显卡驱动。
- 仅管理 IPv4；不提供 `ip6tables`、`nft` 原生语法或清空/回滚整个表的功能。
- 不支持 JumpServer 等堡垒机文本菜单；跳板机请使用标准 SSH `ProxyJump`。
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
- 推送 `v*` 标签：在上述构建成功后自动创建 GitHub Release，附 ZIP、安装包与 `SHA256SUMS.txt`。

发布新版本：

```powershell
# 先更新 Cargo.toml / installer/fluxgate.iss 中的版本号并提交
git push origin main
git tag v1.0.0
git push origin v1.0.0
```

## 代码结构

| 文件 | 作用 |
| --- | --- |
| `src/main.rs` | 应用状态、规则列表/编辑器/确认页/终端页、后台 SSH 工作线程 |
| `src/batch.rs` | 待应用队列、顺序生成 `-R/-D/-A` 命令、快照保护脚本 |
| `src/rules.rs` | `iptables -S` 解析、规则表单生成与校验、系统检测与持久化脚本 |
| `src/remote.rs` | 连接校验、SSH 参数、`sudo -n` 请求构造、内置终端参数 |
| `src/shell.rs` | ConPTY 伪终端、VT100 解析、终端渲染与键盘/滚轮回看 |
| `src/sessions.rs` | 会话保存/更新/删除（原子 JSON） |
| `src/askpass.rs` | OpenSSH askpass 弹窗与一次性密码投递 |
| `src/appearance.rs` | 主题、偏好、动画与视觉组件、错误消息英文映射 |
| `assets/make_icon.py` | 程序化生成 FluxGate 图标（Pillow） |

## 许可证

MIT。界面使用 Noto Sans SC 字体（SIL Open Font License 1.1），安装包与便携包内附 `FONT-LICENSE.txt`。
