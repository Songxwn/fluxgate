# FluxGate

**SSH × iptables NAT 控制台** —— 一款为网络运维打造的 Windows 桌面客户端：所有规则命令都**直接输入到同一个交互式 SSH Shell 窗口**执行（不使用包装脚本、标记命令或 `sudo -n`），支持 **成对 NAT 规则（DNAT + SNAT）** 的创建、修改、删除，也支持筛选查询、批量暂存、执行前确认与持久化保存。

- 语言：Rust（egui / eframe，原生 OpenGL 渲染）
- 平台：**仅 Windows AMD64（x86_64）**
- 构建与发布：GitHub Actions 自动构建、测试并发布到 GitHub Releases（无需本地编译）

## 核心工作方式：在交互 Shell 中直接输入 sudo 命令

1. 点击左侧 **「连接 SSH」**（或顶部「交互 Shell」→「连接终端」），在窗口中完成登录：密码、OTP / 动态口令、私钥口令，以及 JumpServer 等堡垒机的资产菜单，全部在这一个交互式终端里完成。
2. 到达目标 Linux 主机的 Shell 提示符后，点击「读取规则」「预览并应用」或「持久化保存」。确认后窗口会切到「交互 Shell」，**像用户手工输入一样**逐行输入命令并回车。
3. 输入的命令就是直接的 sudo 命令，例如：

   ```bash
   sudo iptables -t nat -L -vn --line
   sudo iptables -t nat -S
   sudo iptables -t nat -R POSTROUTING 2 -s 10.20.8.0/24 -o eth0 -m comment --comment 'db replicas' -j SNAT --to-source 203.0.113.25
   sudo iptables -t nat -D PREROUTING -p tcp -m tcp --dport 80 -j DNAT --to-destination 10.20.0.12:8080
   sudo iptables -t nat -A POSTROUTING -s 10.20.99.0/24 -o eth0 -j SNAT --to-source 203.0.113.99
   ```

   **不会**使用 heredoc、`sh -c`、`printf` 标记、`stty`、`sha256sum` 校验或 `sudo -n` 等额外命令与包装。
4. **sudo 密码提示**：因为不再使用 `sudo -n`，当远端 sudo 需要密码时会正常在终端中出现 `[sudo] password for ...:`。此时终端输入保持可用，直接输入密码（或右键粘贴）后回车即可；命令执行期间不会锁定键盘。
5. 每条命令从前一个 Shell 提示符返回后才发送下一条。批量应用多条规则时，第一条命令完成（sudo 密码已输入）后，后续命令依次输入；若 sudo 或 iptables 报错（如 `sudo:`、`iptables:`、`Permission denied`、`^C`），会停止发送剩余命令并提示失败。
6. 如果点击规则操作时还没有活动 Shell，应用会自动打开交互 Shell 并提示先完成登录，登录后再点一次即可。

> 交互 Shell 里**手工输入**的命令直接生效；从规则工作台发出的命令仍会先经过确认页面，再逐行输入同一个 Shell 窗口。若正在输入的命令还在运行（例如等待 sudo 密码），请只输入密码，不要输入其他命令。

## 查看表格：`iptables -L -vn --line`

点击「读取规则」后，依次在交互 Shell 中输入两条命令：

```bash
sudo iptables -t nat -L -vn --line   # 查看表格：计数、行号、接口与原始选项
sudo iptables -t nat -S               # 精确规则参数：用于编辑、精确删除与导出
```

- 规则列表的列按 `-L -vn --line` 的表格适配：**链 / 序号、包 / 字节（pkts / bytes）、动作（target）、协议（prot）、入 / 出（in / out）、源 / 端口、目的 / 端口、转换至、备注 / 参数**。
- 鼠标悬停在「包 / 字节」列上会显示该行 `-L -v` 的完整信息：`pkts`、`bytes`、`prot`、`opt`、`in`、`out`、`source → destination` 以及 `options`（例如 `tcp dpt:51001 to:172.29.10.246:2307`）。
- 成对规则行同时显示 DNAT 与 SNAT 两条规则的计数和接口。
- `-S` 输出用来获得精确规则参数，保证编辑、成对识别、精确删除和导出在遇到引号、`-m` 扩展匹配时仍然准确。

## 导出配置命令

- 工具栏的 **「导出配置命令」** 把当前读取到的表导出为可直接输入的 `sudo iptables` 命令：先输出各链策略（`-P`）与自定义链（`-N`），再按原顺序输出每条规则（`-A 链 完整参数`）。
- 导出页可 **复制全部** 或 **保存为文件…**（`fluxgate-<表>-<主机>.txt`）。
- 导出的命令**不会自动执行**：只追加（不包含清空/删除命令），按顺序逐行运行即可重建该表的链与规则；参数中的引号与 `$()` 会重新加引号，按字面量传递。
- 列表被标记为「需刷新」（读取后应用过变更）或尚未读取时，导出按钮不可用。

## Shell 窗口右键：复制 / 粘贴

在交互式终端区域内**点击鼠标右键**会弹出菜单：

- **复制（屏幕文本）**：把当前终端屏幕文本复制到剪贴板。
- **粘贴**：把剪贴板内容粘贴到终端（支持多行；远端启用 bracketed paste 时按 bracketed paste 发送），常用于粘贴 sudo 密码、OTP 或长命令。

键盘同样可用：`Ctrl+V` / `Ctrl+Shift+V` 粘贴、`Ctrl+C` 发送中断。滚轮回看最多 4000 行历史。顶部「复制屏幕」按钮与右键菜单的复制功能相同。

## 成对 NAT 规则（DNAT + SNAT）

这类「指定源 IP 的 DNAT + 回程 SNAT」成对规则会被自动识别并合并管理：

```bash
sudo iptables -t nat -A PREROUTING  -s 103.236.56.202 -d 122.9.62.176 -p tcp -m tcp --dport 51001 -j DNAT --to-destination 172.29.10.246:2307
sudo iptables -t nat -A POSTROUTING -s 103.236.56.202 -d 172.29.10.246 -p tcp -m tcp --dport 2307  -j SNAT --to-source 192.168.252.114
```

- **自动识别与分组**：规则默认协议相同（`tcp` / `udp`）、源 IP / CIDR 相同、SNAT 的目的地址和端口等于 DNAT 的内部主机与端口、且都是基础表单可完整表达的简单规则并共用同一备注时，合并为一行「DNAT + SNAT」成对条目。
- 含扩展匹配（如 `multiport`、`ipset`）或备注不同的规则不会被强行配对，仍按单条显示和编辑，避免丢失参数。
- **「+ 成对规则」**：一个表单填写 源 IP、外部目的 IP（VIP）、协议、外部端口、内部主机 IP、内部端口、SNAT 源地址，以及可选的入/出接口、共用备注；下方实时预览将生成的两条 `sudo iptables` 命令。
- **成对创建 / 成对修改 / 成对删除**：两条规则原子入队；修改时分别用 `-R PREROUTING 序号` 与 `-R POSTROUTING 序号` 替换；删除时用完整规则参数精确 `-D`；撤销也成对撤销。改回原值或无变化的修改会自动取消暂存。
- 单条的 `+ SNAT`、`+ DNAT`、`+ 自定义规则` 及每行的编辑、删除仍然保留。

## 批量、确认与 sudo

- 新增、修改、删除（包括成对操作）都先进入 **待应用队列**，不会立即执行；最多 200 项，可连续暂存后一次性应用，`Ctrl+Enter` 可直接进入确认页。
- 确认页展示将要在交互 Shell 中**逐行直接输入**的完整 `sudo` 命令，并支持一键复制；没有任何隐藏辅助脚本。
- 批量命令顺序：先全部替换（`-R`，使用读取时的原始序号），再全部精确删除（`-D 链 完整参数`），最后全部追加（`-A`）。规则参数逐个加 shell 引号，备注中的 `$()`、引号等不会被展开。
- 单条命令（含 `sudo ` 前缀）超过 3500 字节会被拒绝并提示（交互终端规范输入一行的上限），请缩短备注或参数。
- 读取、批量应用、持久化保存的每次操作都需要在确认页点击确认。
- 不再做读取快照哈希校验：确认前请自行核对当前规则；应用成功后列表会标记为「需刷新」，刷新核对后再继续或保存。避免在确认执行期间用其他工具同时改动该表。
- 执行期间若命令报错（`sudo:`、`iptables:`、`Permission denied`、`command not found`、`^C` 等）会停止后续命令，并在状态栏显示失败输出。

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
- 修改连接信息会关闭旧终端，强制重新登录，避免把规则命令发到旧会话。

## iptables 持久化保存

- 不再自动识别系统：请在左侧「持久化保存（全部 IPv4 表）」选择目标系统，界面会显示对应的保存命令：

  | 系统 | 保存命令 |
  | --- | --- |
  | Debian 11+ | `sudo netfilter-persistent save` |
  | RHEL 7+ | `sudo service iptables save` |

- 选择「持久化保存到服务器」并确认后，会在交互 Shell 中直接输入上面的命令（如 sudo 要求密码，在终端输入即可）。
- 需要目标主机已安装对应服务并启用：Debian / Ubuntu 由 `netfilter-persistent`（`iptables-persistent`）保存到 `/etc/iptables/rules.v4`；RHEL 7+ 由 `iptables-services` 的 `iptables` 服务保存到 `/etc/sysconfig/iptables`。未安装时命令会报错，请自行安装并启用。

## 内置交互式 Shell

- Windows ConPTY 伪终端运行本机 OpenSSH，支持 ANSI 颜色、光标、备用屏幕、窗口自适应、滚轮回看历史（最多 4000 行）、复制屏幕文本、断开 / 重新连接。
- 键盘映射：方向键、Home/End、PageUp/PageDown、F1–F12、Tab（不会被 egui 焦点切换抢走）、Esc、Ctrl 组合键（Ctrl+C 发送中断）、Ctrl+V / Ctrl+Shift+V / 右键粘贴（支持 bracketed paste）。
- 右键菜单：**复制（屏幕文本）**、**粘贴**。
- 命令运行时仍可输入，用于回答 sudo 密码提示；命令完成后自动恢复到规则列表（失败时停留在 Shell 便于查看）。

## 界面

- 深色霓虹风格（默认）与浅色主题、中文 / English 即时切换，偏好与「动效」开关保存在 `%APPDATA%\FluxGate\appearance.conf`。
- 环境光晕与点阵背景、工具栏流光、Logo 光泽、网络拓扑空状态动画、视图切换淡入上滑、终端打字动画、状态呼吸灯。
- 关闭「动效」后全部动画静止；窗口失焦时暂停动画重绘。

## 使用步骤

1. 在系统终端确认目标主机（或堡垒机）指纹，并确认目标 Linux 主机已安装 `iptables`、`iptables-save`，且账号可通过 `sudo` 执行（需要时能在终端输入 sudo 密码）。
2. 打开 FluxGate，在左侧填写连接信息（或打开已保存会话），选择认证方式与规则表（默认 `nat`）。
3. 点击 **「连接 SSH」**，在交互 Shell 中完成登录（密码 / OTP / 私钥口令 / 堡垒机菜单），直到出现目标 Linux 主机的 Shell 提示符。
4. 点击「读取规则」，确认后将直接在 Shell 中输入 `sudo iptables -t nat -L -vn --line` 与 `sudo iptables -t nat -S`（如 sudo 要求密码请在终端输入）；完成后自动回到规则列表，表格显示计数、行号与接口。
5. 使用搜索、目标 / 链 / 协议筛选快速定位；成对规则会合并显示。可点击「导出配置命令」把当前表导出为 `sudo iptables` 命令（复制或保存为文件）。
6. 点击「+ 成对规则」创建 DNAT + SNAT 规则对，或使用编辑 / 删除（成对行会同时修改或删除两条）；也可以对单条规则操作。所有变更只进入待应用队列，不会立即执行。
7. 点击「预览并应用」（或 `Ctrl+Enter`），核对将直接输入的 `sudo iptables` 命令，点击确认；窗口切到交互 Shell 逐行输入执行。
8. 列表标记为「需刷新」时点击「刷新规则」并确认，核对运行中的规则。
9. 需要重启后仍保留时，选择系统（Debian 11+ → `sudo netfilter-persistent save`，RHEL 7+ → `sudo service iptables save`）后点击「持久化保存到服务器」并确认。

## 安全模型

- 唯一的 SSH 通道是用户可见的交互 Shell 窗口；规则命令不会另起 SSH 进程，也不会绕过该窗口。命令就是直接输入的 `sudo iptables ...`，持久化保存为 `sudo netfilter-persistent save` / `sudo service iptables save`，没有隐藏包装脚本。
- 不保存 sudo 密码；sudo 密码、OTP、私钥口令只在终端中输入。
- 规则参数逐个加 shell 引号后再输入；命令中若包含换行或控制字符会被拒绝，避免在终端中注入多条命令。
- 连接字段白名单校验，拒绝以 `-` 开头的参数注入；主机指纹严格校验。
- 规则命令在交互 Shell 中**逐行**输入并等待提示符再发送下一条；发现 sudo/iptables 报错或 `^C` 会停止剩余命令。
- 交互 Shell 中手工输入的命令不受批量确认保护，界面中已明确提示。

## 远端要求与限制

- 远端：Linux + IPv4 `iptables`（`iptables-nft` 或 `iptables-legacy`）+ 可使用 `sudo`（可免密，也可在终端输入密码）；持久化保存需要 `netfilter-persistent`（Debian 11+）或 `iptables-services`（RHEL 7+）；目标 shell 需为常见的 POSIX/Bash 类提示符（程序通过当前提示符判断命令完成）。
- 本地：Windows 10 1809 及以上 / Windows 11，x64；系统 OpenSSH 客户端；支持 OpenGL 的显卡驱动。
- 仅管理 IPv4；不提供 `ip6tables`、`nft` 原生语法或清空/回滚整个表的功能。
- 成对识别只针对基础表单可表达的简单 DNAT/SNAT 对；含扩展匹配的规则按单条管理。
- 不负责安装或启用 `netfilter-persistent` / `iptables-services`。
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
git tag v1.3.0
git push origin v1.3.0
```

## 代码结构

| 文件 | 作用 |
| --- | --- |
| `src/main.rs` | 应用状态、规则列表（含计数与接口）/成对与单条编辑器/确认页/导出页/终端页、交互 Shell 内命令调度 |
| `src/pairs.rs` | DNAT+SNAT 成对识别、成对表单模型与两条规则的生成校验 |
| `src/batch.rs` | 待应用队列（单条与成对原子入队/修改/删除）、`-R/-D/-A` 命令生成、`sudo` 直接命令行 |
| `src/rules.rs` | `-L -vn --line` 表格解析与 `-S` 规则解析、导出配置命令、单条规则表单生成与校验、持久化命令 |
| `src/remote.rs` | 连接校验、交互终端 SSH 参数、直接命令请求与校验 |
| `src/shell.rs` | ConPTY 伪终端、VT100 解析与渲染、逐行输入 sudo 命令并检测提示符/失败、右键复制粘贴 |
| `src/sessions.rs` | 会话保存/更新/删除（原子 JSON） |
| `src/appearance.rs` | 主题、偏好、动画、视觉组件与错误消息英文映射 |
| `assets/make_icon.py` | 程序化生成 FluxGate 图标（Pillow） |

## 许可证

MIT。界面使用 Noto Sans SC 字体（SIL Open Font License 1.1），安装包与便携包内附 `FONT-LICENSE.txt`。
