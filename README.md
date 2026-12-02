# ssha — 给 AI agent 用的 SSH 代理网关

`ssha` 是一个 **agent 原生的 SSH broker（代理网关）**：把主机清单、SSH 凭证、
访问策略和审计日志集中到一个本地进程里，再以 **MCP server** 和 **CLI + Skill**
两种形式暴露给 Codex / pi / Claude Code / Cursor 这类编码 agent。

一句话：**agent 拿不到私钥，只能按策略执行命令，每一步都被记录且可校验。**

```
        MCP (stdio / HTTP)          CLI (ssha run ...)        pi skill
codex / pi / claude / cursor ─────┐         │                    │
                                  ▼         ▼                    ▼
                       ┌───────────────────────────────────────────────┐
                       │              ssha broker (Go)                 │
                       │  policy engine   allow / readonly / deny      │
                       │  audit log       JSONL + SHA-256 hash chain   │
                       │  conn pool       x/crypto/ssh + SFTP          │
                       │  credentials     key / ssh-agent / password   │
                       └───────────────────────┬───────────────────────┘
                                               │ SSH
                                               ▼  目标机
```

---

## 1. 为什么需要它

现有三类方案各缺一块：

| 方案 | 代表项目 | 缺什么 |
|---|---|---|
| SSH MCP server | `classfang/ssh-mcp-server`、`tufantunc/ssh-mcp`、`bvisible/mcp-ssh-manager`（37 个工具） | 凭证明文放客户端配置；没有策略层；没有结构化审计；工具太多，模型容易选错 |
| 堡垒机 / 跳板机 | Teleport、JumpServer、next-terminal、`ovh/the-bastion` | 太重（Web + DB + CA）；面向人类运维；没有 agent 原生接口；审计是会话录像而不是可编程的结构化记录 |
| agent 侧集成 | pi 的 `examples/extensions/ssh.ts` | 只能把整个工具集切到远端；没有多主机概念；没有策略和审计 |

**交集是空的**：没有一个「薄、专、可审计」的 agent SSH 网关。所以自己写，而且工作量可控
（核心约 2500 行 Go，单一静态二进制，无 cgo）。

### 与裸 MCP SSH server 的关键差异

| | 裸 ssh-mcp | ssha |
|---|---|---|
| 私钥位置 | agent 所在机器 | 只在 broker，agent 永远拿不到 |
| 权限控制 | 无（等于 shell） | 每主机 `allow` / `readonly` / `deny` + 允许列表 + 危险命令基线拦截 |
| readonly 绕过 | — | 默认拒绝 shell 元字符，`ls; rm -rf /tmp` 无法匹配 `^ls` |
| 审计 | 日志文本 | 每条命令结构化记录 + SHA-256 哈希链，`ssha audit verify` 可检测篡改 |
| 工具数量 | 动辄 30+ | 7 个，面向模型选择准确率设计 |
| 服务发现 | 只有 IP 列表，模型得猜哪台跑什么 | 每台机器一条自由文本**备注**（跑什么、单元名、日志路径），`ssh_list_hosts --query payment` 直接定位到机器 |
| 主机身份 | agent 直连，地址/账号全暴露 | `disclosure` + `redact_output` 可只给别名，输出、错误、审计里的地址/账号全部换成 `<host>`/`<user>` |
| 配置方式 | 手写客户端配置 | 桌面应用（窗口，不是浏览器页面）+ `.deb`/AppImage/`.exe`/macOS 打包 |
| 超时/输出上限 | agent 说了算 | 策略设上限，agent 只能收紧不能放宽 |
| 多主机 | 逐个 | `ssh_exec_many` 按 tag 并行下发 |
| 凭证类型 | 通常是 key 文件 | key / ssh-agent / password(env) / 加密 key + passphrase / ProxyJump |

---

## 2. 安装

```bash
git clone https://github.com/RogueCultivators/ssha-broker && cd ssha-broker
go build -o ssha ./cmd/ssha
install -m 0755 ssha ~/.local/bin/ssha      # 或者 go install ./cmd/ssha

ssha version
```

要求 Go 1.25+（依赖 `modelcontextprotocol/go-sdk`）。

**配置编辑器是一个桌面应用**（系统自带 webview 的窗口，不是浏览器页面），
命令行、MCP 服务端和它同一个二进制。桌面界面在 `desktop` 构建标签后面，
所以纯 Go 构建照旧能在任何地方编译：

```bash
go build -o ssha ./cmd/ssha              # 命令行 + MCP + headless，无 cgo
./scripts/build-desktop.sh ssha          # 加上窗口（需要 GTK3 + WebKitGTK 开发包）
```

有现成的 `.deb` / AppImage / `.exe` / macOS zip，也可以一条命令装：

```bash
./packaging/install.sh --user                    # 装桌面应用（无需 root）
sudo ./packaging/install.sh --system --with-mcp  # 再给 agent 装一个 MCP 网关
```

细节见 **[DEPLOY.md](DEPLOY.md)**。

## 3. 快速开始

```bash
ssha init                     # 生成 ssha.yaml 模板
ssha ui                       # 或者打开桌面应用填（推荐，见 §5）
ssha host-key 10.0.0.10       # 扫描并钉住主机密钥（没有 known_hosts 时用）
ssha hosts list               # 确认能读到主机
ssha hosts find payment       # 哪台机器跑 payment 相关的东西？
ssha hosts show prod-web      # 看这台机器的备注和策略
ssha hosts test prod-web      # 自检：主机密钥 + 认证 + 能否执行命令
ssha policy check prod-web -- systemctl restart nginx   # 空跑，不执行不审计
ssha run prod-web -- systemctl status nginx
ssha run prod-web --json -- uname -r
ssha audit ls --decision denied
ssha audit ls --failed        # 只看出错的命令
ssha audit stats --since 7d   # 按主机 / 退出码 / 命令汇总失败
ssha audit verify             # 校验哈希链
ssha skill install            # 把 skill 装到 ~/.agents/skills/ssha-agent
ssha mcp                      # 以 MCP stdio server 启动
```

配置文件查找顺序：`--config` → `$SSHA_CONFIG` → `./ssha.yaml` → `%APPDATA%\ssha\config.yaml`（Windows）
→ `~/.config/ssha/config.yaml` → `/etc/ssha/config.yaml`。

---

## 4. 配置

完整带注释的模板由 `ssha init` 生成，见 [`internal/cli/template.yaml`](internal/cli/template.yaml)。

**配置备份。** 任何真正改变文件内容的保存（界面、导入、`host-key --pin`）都会在配置旁边留一份
`config.yaml.bak-<UTC 时间戳>`，保留最近 10 份；单槽的 `config.yaml.bak` 也仍保留上一次改动前的版本。
`ssha config backups` 列出，`ssha config restore <name>` 恢复；恢复前的当前文件会先进入备份轮换，
所以恢复本身也可以撤销。界面「设置 → 配置备份」提供同样的列表和恢复按钮。

### 4.1 主机 `hosts[]`

```yaml
hosts:
  - name: prod-web
    description: 公网 Web 前端，agent 只读
    addr: 10.0.0.10
    port: 22
    user: deploy
    tags: [prod, web]
    work_dir: /srv/app            # 默认工作目录
    env: { APP_ENV: prod }        # 默认环境变量
    proxy_jump: bastion           # 通过跳板机（引用另一台 host 的 name）
    auth:
      type: key                   # key | agent | password
      key_path: ~/.ssh/id_ed25519
      # passphrase_env: SSHA_KEY_PASSPHRASE   # 加密私钥的口令来源
      # key_env: SSHA_PRIVATE_KEY             # 直接放 PEM 内容（CI 场景）
    host_key:
      known_hosts: ~/.ssh/known_hosts
      # fingerprints: ["SHA256:..."]  # 或直接钉指纹
      # insecure: false               # 关掉校验，仅测试用
    policy:
      mode: readonly
```

- `type: agent` 走本地 `SSH_AUTH_SOCK`，磁盘上不放私钥。
- `type: password` 从环境变量或文件读密码，配置文件里不留密码。
- 主机密钥默认 **fail-closed**：没有 known_hosts 或指纹就拒绝连接，并给出可执行的报错
  （会把服务器实际提供的指纹和 known_hosts 里的都打印出来）。
- `proxy_jump` 支持一层跳板机，跳板机自身也可以有独立策略（通常设成 `deny`）。

#### 备注就是 agent 的索引

每台机器只有一个自由文本字段：**备注**（`description`）。没有 apps、没有结构化字段、
没有需要维护的目录。写你自己的话：

```yaml
  - name: prod-web
    addr: 10.0.0.10
    user: deploy
    description: |
      公网 Web 前端，nginx 反代。
      后面是 checkout-api：systemd 单元 checkout-api.service，端口 8080，
      日志 /var/log/checkout/api.log，重启会先 drain 在途请求，负责人 team-payments。
    auth:
      type: key
      key_path: ~/.ssh/id_ed25519
```

检索覆盖**名称 + 备注 + 标签**，多个词是 AND：

```bash
ssha hosts find payment          # 命中备注里写到 payment 的那台
ssha hosts find "systemd unit"
ssha hosts find team-payments
ssha hosts list --query 8080
ssha multi --query checkout -- systemctl status checkout-api
```

对应的 MCP 工具是 `ssh_list_hosts({"query": "payment"})`，描述里明确写了
「用 query 搜备注」。所以 skill 的第一步不是「列主机」，而是「按备注找机器」。

### 4.2 策略 `policy`

三种模式，**deny 永远优先**：

| 模式 | 行为 |
|---|---|
| `allow` | 除 `deny_commands` / 内置基线外的命令都允许 |
| `readonly` | 只允许 `allow_commands` 命中的命令（正则，锚定在开头），并且拒绝写文件 |
| `deny` | 全部拒绝（用于跳板机、敏感机器） |

```yaml
policy:
  mode: allow
  timeout: 60s
  max_output_bytes: 262144
  deny_commands:            # 正则，命令串中出现即拒绝
    - 'rm\s+-rf\s+/'
    - '\bmkfs\b'
    - '\b(shutdown|reboot|poweroff)\b'
  deny_paths:               # SFTP 上传/下载路径黑名单
    - '^/etc/shadow$'
    - '/\.ssh/id_'
  allow_shell_metacharacters: false   # readonly 下是否允许 ; | & < > \` 换行 $(
  disable_baseline: false             # 是否关闭内置危险命令基线
```

内置基线（始终生效，除非 `disable_baseline`）：fork bomb、`mkfs`、`dd of=/dev/sd*`、
`rm -rf /`、`shutdown/reboot/halt/poweroff`、`> /etc/passwd`、`wipefs`、
`chmod -R 777 /`、`userdel/groupdel` 等。

**关于 readonly 的安全边界**（重要）：
用正则白名单匹配整条 shell 字符串本质上是可绕过的，`^ls` 挡不住 `ls; rm -rf /tmp`。
所以 readonly 模式默认 **拒绝 shell 元字符**（`;` `|` `&` `<` `>` 反引号 换行 `$(`），
一条命令只能是一个简单命令。需要管道时显式打开 `allow_shell_metacharacters: true`，
并理解你放弃了这层保护。

`timeout` / `max_output_bytes` 是**上限**：agent 请求里只能写更小的值，broker 会 clamp。

#### 端口转发（默认关闭）

`ssha forward` 有两个方向，都必须按主机显式打开，监听端也永远只允许回环地址：

```yaml
policy:
  mode: allow                    # readonly / deny 的主机一律不能转发
  allow_forwards:                # 本地转发：远端拨得通的目标
    - 10.0.0.12:5432
    - redis.internal:6379
  deny_forwards:                 # 先于 allow 检查，云元数据这类地址挡在这里
    - 169.254.169.254:*
  allow_remote_forwards:         # 远程转发：允许回连到这台机器的目标
    - 127.0.0.1:8000
  deny_remote_forwards:
    - 127.0.0.1:22
```

**本地转发（默认，`ssh -L` 语义）**

```bash
ssha forward prod-db --listen 127.0.0.1:0 --to 10.0.0.12:5432
# forwarding 127.0.0.1:41234 -> 10.0.0.12:5432 via prod-db
```

本机开一个回环端口，连接由远端主机拨出。目标必须命中**最终主机**的
`allow_forwards`；跳板机只负责传输，它自己的策略不参与授权。**目标是从最终
主机拨出的，不是从跳板机拨出的**（与 `ssh -L` 一致），所以最终主机的 sshd 也要
允许 `AllowTcpForwarding`；如果服务只能从跳板机访问，就把跳板机本身当作目标。

**远程转发（`--remote`，`ssh -R` 语义）**

```bash
# 在笔记本上监听 127.0.0.1:18000，连接回到本机的 127.0.0.1:8000
ssha forward 笔记本 --remote --listen 127.0.0.1:18000 --to 127.0.0.1:8000
# forwarding 笔记本:127.0.0.1:18000 -> local 127.0.0.1:8000
```

远端主机在它的回环上监听，连进来的流量沿现有 SSH 连接回到**运行 ssha 的这台
机器**。目标必须命中该主机的 `allow_remote_forwards`。`--listen` 必须是数字回环
IP（`127.0.0.1` 或 `::1`），不写端口时由远端 sshd 分配并打印。适合让只有你本机
能访问的服务（例如本地推理服务）被远端主机使用，不依赖本机有公网地址。

**两者共同的行为**

- 不写 `--listen` 时用 `127.0.0.1:0`，由系统分配端口并打印实际地址。
  监听 `0.0.0.0` 或其他非回环地址会被拒绝。
- 只读/deny 主机拒绝转发（退出码 77）。远端 sshd 必须允许 TCP 转发：
  本地转发由最终主机拨目标，远程转发由最终主机开监听。
- `proxy_jump` 会自动沿用：SSH 连接和主机密钥/凭证校验与普通命令相同。
  经跳板机时，跳板机要允许 `direct-tcpip`（ProxyJump 本来就需要）。
- 每次打开、拒绝、单条连接（来源地址、上下行字节、耗时）和关闭都写入审计
  （`type: forward`，带 `direction: local|remote`），`ssha audit ls --type forward`
  可以单独看。连接失败会实时打印到 stderr。
- 前台运行，Ctrl-C 结束；并发连接上限 32，空闲时每 30 秒发一次 SSH keepalive。
  `--json` 每行一个事件：`open`、`connection`（失败时带 `error`/`hint`）和 `close`。
- v1 不支持 SOCKS5 动态转发（`-D`）和非回环绑定；MCP 工具留待后续。

### 4.3 审计 `audit`

```yaml
audit:
  path: ~/.local/share/ssha/audit.jsonl   # Windows 默认 %LOCALAPPDATA%\ssha\audit.jsonl
  store_output: true        # 是否把 stdout/stderr 写进审计
  max_field_bytes: 65536    # 每条流的截断长度
```

每条命令一行 JSON，字段包括：`id / time / session_id / seq / actor / machine /
agent{tool,model,session_id} / type / host / command / path / cwd / decision / reason /
exit_code / duration_ms / bytes / truncated / stdout / stderr / prev_hash / hash`。

`hash = sha256(prev_hash + "\n" + 规范化JSON)`，形成哈希链。任何改写、删行、换序都会
被 `ssha audit verify` 发现：

```
$ ssha audit verify
ok: 20 record(s) verified, chain intact (/home/ch/.local/share/ssha/audit.jsonl)
$ ssha audit verify          # 手工改了一条 command 之后
ssha: audit verification FAILED after 1 record(s): record #2 (...): hash mismatch, record was modified
```

写入用 `flock` + `O_APPEND`，多进程并发追加也不会破坏链。

找问题时不用自己翻 JSON：

```bash
ssha audit stats --since 7d     # 总数、允许/拒绝、失败数、超时数，按退出码/主机/命令排行
ssha audit ls --failed          # 只看允许执行但退出码非 0 的记录
ssha audit ls --exit 127        # 只看某个退出码
```

`stats` 只把「允许执行且退出码非 0」算作失败；被策略拒绝的命令从未执行，单独按 `denied` 计数。
ssha 自己追加的排错提示（超时、sudo、引号问题）也会写进审计记录的 `stderr`（需要 `store_output: true`），
所以 agent 看到的内容和事后复盘看到的一致。

### 4.4 HTTP MCP 与 token 作用域

```yaml
server:
  http_addr: 127.0.0.1:8765
  session_timeout: 30m                # 空闲会话回收；负数表示不回收
  tokens:
    - name: ci
      value_env: SSHA_TOKEN_CI          # 值只从环境变量读
      tags: [staging]                   # 这个 token 只能碰 staging 标签的机器
    - name: oncall
      value_env: SSHA_TOKEN_ONCALL
      hosts: ["web-*", "db-*"]          # 按主机名 glob 限定
```

- `ssha mcp` 默认 stdio，给本机的 agent 用。
- `ssha mcp --http ADDR` 走 streamable HTTP + Bearer token；**没有配 token 时绑定
  非 loopback 地址会直接拒绝启动**（防止裸奔）。
- 每个 token 有独立的 broker 视图：`ssh_list_hosts` 看不到无权主机，`ssh_exec` 会被
  拒绝，`ssh_audit` 也只会返回它有权主机的记录。
- `session_timeout`（默认 `30m`）回收空闲的 HTTP 会话；超时后客户端会收到
  `404 session not found`，需要重新 `initialize`。负数关闭回收。
- 想连“配置文件对 agent 不可读”也一起解决，用 §6.3 的专用用户部署方式。

---

### 4.5 从 `~/.ssh/config` 批量导入

已有的机器不用手抄。导入会解析 `Host`/`HostName`/`User`/`Port`/`IdentityFile`/`ProxyJump`
和 `Include`：

```bash
ssha hosts import --dry-run                    # 先看会导入什么，不写文件
ssha hosts import --policy-mode readonly       # 顺便给一份保守的只读白名单
ssha hosts import --only 'web-*' --tag work    # 只挑一部分，并打上 tag
ssha hosts import --overwrite                  # 也刷新已存在的主机
```

或者直接在界面里点 **import from ~/.ssh/config**，勾选、选策略、导入。

**它表达不了的东西会明说，不会静默丢掉**：

```
things to look at:
  - ~/.ssh/config:21: `Host *.example.com` relies on pattern matching, which ssha does not have; those hosts were not imported
  - ~/.ssh/config:24: cmd-host uses ProxyCommand, which ssha cannot express; the host was imported without a jump host
  - ~/.ssh/config:16: db-1 has no IdentityFile; imported as auth.type=agent (needs SSH_AUTH_SOCK)
  - ~/.ssh/config:11: web-1 uses a % token in HostName (10.0.0.%h); ssha does not expand tokens, so fix addr before using this host
  - ~/.ssh/config:28: legacy jumps through "10.0.0.9", which is not among the imported aliases; import it too, or set proxy_jump by hand
```

两个刻意的默认值：

- **导入的主机默认是 `deny`**（或者你指定的模式）。导入只是「让它可见」，不是「放权」。
  `--policy-mode readonly` 会附带一份只读白名单（`ls`/`cat`/`journalctl`/`systemctl status`…），
  可以看不能改。
- **不设 `host_key`**，于是沿用 `~/.ssh/known_hosts`——你现在用 ssh 连过它，那里通常已经有记录了。
  想钉死在配置里就用 `ssha host-key <alias> --pin`，或在界面里点扫描并保存。

`Host *` 块里的 `User`/`IdentityFile` 会作为默认值继承（OpenSSH 是"取第一个值"，具体块优先）；
`Host *.internal` 这类模式块无法展开，会跳过并告警。

### 4.6 添加一台机器（含「不允许免密」的情况）

#### 第 0 步（必做）：先把主机密钥钉住

ssha 默认 fail-closed，没有 known_hosts 或指纹就不连。同一台机器换端口不用手动再钉一次：22 端口已经信任的那把密钥，连其他端口时会自动认。密钥不同，或这个端口已经钉过别的钥匙，仍然拒绝。第一次接入用：

```bash
ssha host-key 10.0.0.10            # 扫描并打印指纹 + known_hosts 行
ssha host-key 10.0.0.10 --write    # 追加进 ~/.ssh/known_hosts（已存在则不重复写）
ssha host-key prod-web             # 也可以直接传配置里的 host 名
ssha host-key prod-web --pin       # 把扫描到的指纹写进该主机的 host_key.fingerprints
```

`--write` 遇到「同一个主机 + 同一种密钥类型但指纹不同」时会**拒绝写入并告警**——那是中间人
攻击或服务器重建的典型信号，应该人工核对，而不是自动覆盖。`--pin` 用同样的规则：一个已钉的指纹都
对不上时拒绝替换，只有存在交集（服务器仍是原来那台，只是多了/少了算法）才更新指纹列表；
`host_key.insecure` 开着时拒绝执行。写配置前会自动留备份。也可以不用 known_hosts，直接在配置里
钉指纹：`host_key: {fingerprints: ["SHA256:xxxx"]}`。扫描完用 `ssha hosts test <name>` 验证。

确实无法事先扫描时（比如临时机器），可以对该主机显式开启 `host_key.accept_new`（TOFU）：
只有 known_hosts 里**完全没有**这台机器时才接受并记录新密钥；已有不同密钥、或密钥被 `@revoked`
标记时仍然拒绝。它不会覆盖任何已有的信任记录。界面「高级设置 → 首次连接自动信任」是同一个开关。

扫描以配置里的用户和公钥去连，不编造账号，也不试密码。旧版本用 `ssha-host-key-scan` 这个不存在的
用户探测，sshd 会记 `Invalid user`，几次就够 fail2ban 把你的出口 IP 一起封掉；现在只会留下正常的
`Accepted publickey`。传的是地址而不是配置里的主机名时，扫描直接匿名读走密钥，连用户名都不发。

传配置里的主机名时，如果它配了 `proxy_jump`，扫描会自动经过跳板机：到跳板机只登录一次，所有探测
共用这条连接，跳板机日志里不会出现一串重复登录。跳板机自己的主机密钥照常校验，所以先钉跳板机、
再钉它后面的机器。界面里的「扫描主机密钥」按钮同样会读取表单里的跳板机字段。

#### 情况 A：有私钥、允许免密登录

```yaml
    auth:
      type: key
      key_path: ~/.ssh/id_ed25519
```

私钥有口令时，按优先级补一个来源（环境变量 → 文件 → CLI 交互输入）：

```yaml
      passphrase_env: SSHA_KEY_PASSPHRASE
      # 或 passphrase_file: ~/.config/ssha/id_ed25519.pass
```

CI 里不想落盘私钥，就用 `key_env: SSHA_PRIVATE_KEY`（值直接是 PEM 内容）。

#### sudo：需要 root 的命令

普通操作走登录用户；某条命令需要 root 时，别把 `sudo` 写进命令里，用 `--sudo`：

```bash
ssha run web-1 --sudo -- systemctl restart nginx
ssha policy check web-1 --sudo -- systemctl restart nginx   # 按提权后的形式判断
```

MCP 对应参数是 `sudo: true`。

**密码就是登录密码，不用配第二份。** sudo 问的是运行它的那个用户的密码，也就是
`auth.type: password` 的那份密码；ssha 把它通过 ssh 的 stdin 交给 `sudo -S`，
不进命令行、不进结果、不进审计，模型也看不到。sudoers 决定这个账号能跑什么，
被它拒绝就是最终结果。

用私钥 / ssh-agent 登录的主机没有密码可交，这时 `--sudo` 依赖目标机上的 NOPASSWD
规则；确实需要密码时，才用 `sudo.password_env` / `sudo.password_file` 单独给一份。

> 策略按**提权后的形式**判断：readonly 主机允许 `systemctl status`，不等于允许
> `sudo systemctl status`，白名单里要单独写。审计记录会带上 `sudo` 和 `sudo_user`。

#### 情况 B：只能密码登录

**最省事的办法：在界面里直接输。** 打开 `ssha ui`，选一台主机，认证类型选「密码」，
在密码框里输入、保存。ssha 会把它加密后写成配置文件旁边 `secrets/<主机名>.password`（0600），
并在配置里只留一行 `password_file` 指过去。密码不会进配置文件、不会进审计日志、
也不会出现在任何接口返回里。命令行和 MCP 读取时自动解密，不用额外解锁。

Git 的 https 密码和私钥口令走同一套加密，文件在 `secrets/git/`，不和 SSH 主机撞名。见 §4.8。

想自己管就手写 `password_file`。文件只有一行，建议权限 0600：

```bash
install -m 600 /dev/null ~/.config/ssha/prod.pass
printf '%s\n' 'the-password' > ~/.config/ssha/prod.pass   # 或 read -rs 后写入
```

```yaml
    auth:
      type: password
      password_file: ~/.config/ssha/prod.pass
      # password_env: SSHA_PROD_PASSWORD      # 环境变量优先级更高
```

> 为什么不用环境变量？因为 **MCP 客户端是用它自己的环境启动 `ssha mcp` 的**，不会继承你 shell 里
> `export` 的变量。在 Codex / Claude Code 的 MCP 配置里加 `env` 也能工作，但每个客户端语法不同；
> 用 `password_file` 一次配置、所有客户端通用。

#### 情况 C：只能密码登录，且连文件都不方便留

CLI 会**交互式询问**（密码不回显），不落盘：

```bash
ssha run legacy-db -- uptime
# ssha: password for legacy-db: ........
```

配置里 `auth` 只写类型即可，不写任何来源：

```yaml
    auth:
      type: password
```

仅当 **stdin 是终端** 时才提示。注意这条边界：

- `--no-prompt` 或非交互环境（cron、CI、管道）会直接报错，**不会挂住**。
- **MCP 模式永远不提示**。所以如果你要让 agent 通过 MCP 访问这台机器，必须给一个来源
  （`password_file` 或 `password_env`），否则工具会返回一个说明清楚的错误。
- 密码只存在内存里那一次连接中，不写审计、不进日志。

#### 情况 D：用本地 ssh-agent，不落地任何私钥

```yaml
    auth:
      type: agent          # 读 SSH_AUTH_SOCK
```

#### 通用：随时自检

```bash
ssha hosts test legacy-db        # 主机密钥 + 认证 + 执行一条 true
ssha hosts test --tag prod       # 批量自检
ssha hosts test --all --json
```

输出会告诉你用的是哪种认证、协商到的**主机密钥指纹**、往返延迟，失败时给出原因，例如：

```
HOST        RESULT  AUTH      VIA  HOST KEY                                   LATENCY  DETAIL
testbox     ok      key       -    SHA256:Pp9s7QXv... (ecdsa-sha2-nistp256)   105ms    -
legacy-db   FAIL    password  -    -                                          47ms    ... the password is probably wrong
```

### 4.8 Git 账号

有的仓库走 SSH 私钥，有的走用户名和 token。账号写在配置里，按**主机名**匹配，
可选一个路径前缀把同一个主机上的不同组织分开。Agent 只请求 `fetch` / `pull` /
`push` / `clone` / `ls-remote`，看不到密码，也不能自己改 git 的 credential helper。

```yaml
git:
  accounts:
    - name: github
      hosts: [github.com]              # 主机名；自建 Git 写成 git.example.com:14444
      auth:
        type: ssh
        key_path: ~/.ssh/id_ed25519
    - name: gitlab
      hosts: [gitlab.example.com]
      path_prefix: acme          # 只匹配 acme/ 下面的仓库，比上面的更长时优先
      auth:
        type: https
        username: octo
        password_file: ~/.config/ssha/secrets/git/gitlab.password
      policy:
        allow_force: false       # 默认就是 false，模型加 --force 会被拒绝
```

`hosts` 里不带端口就匹配该主机的所有端口；带端口（如 `git.example.com:14444`）只匹配那一个端口，
同一台机器上不同端口的服务可以分成不同账号。远端写成 `ssh://git@host:14444/org/repo.git`，
端口会原样用上。

界面里输入的密码和私钥口令会加密写到 `secrets/git/`。自己写的 `password_file`
保持明文，ssha 不改它。命令行和 MCP 读取时自动解密，没有解锁命令。

```bash
ssha git accounts
ssha git which                         # 当前仓库的 origin 会用哪个账号
ssha git push -C ~/src/app -- main
ssha git clone -C ~/src -- https://github.com/acme/app.git app
```

ssha 的参数写在前面，后面的原样交给 git。一次只认证一个远端，所以不接受 `--all`
和 `--mirror`，也不接受 `-c` 去改 git 配置。仓库原来是 https、账号是 ssh（或反过来）
时，只改这一次命令用的地址，不改仓库里的 remote。

限制和 SSH 密码一样：同一台机器上的同一个用户能读到 `secrets/.seal-key`，所以这防的是
「密码不以明文躺在磁盘上」和「agent 看不到凭证」，不是防本机上的你自己。

## 5. 桌面应用（`ssha ui`）

YAML 不适合做「巡检了一遍发现某台机器少配了主机密钥」这种事，所以带了一个桌面应用：

```bash
ssha ui                      # 打开窗口（应用菜单里也是这个）
ssha ui --headless           # 无图形环境时：起一个本地服务并打印带 token 的地址
```

窗口用的是系统自带的 webview（Linux 上是 WebKitGTK，Windows 上是 WebView2，macOS 上是
WKWebView）。**没有浏览器参与**：不打印 URL，不开端口给外面，页面和处理器是复用的那一套，
所以 e2e 能覆盖到的界面行为就是窗口里的行为。

`--headless` 是给服务器、CI 和「只想通过 SSH 隧道用浏览器」的人留的口子，
它才是有端口和 token 的那个模式。

它做四件事：

- **界面是全中文的**（命令行、skill、MCP 仍然是英文，那是给机器看的）。
- **主机清单 + 搜索**：按名字或备注搜索，一眼看出哪些主机是 readonly、哪些对模型隐藏了身份、
  哪些经过跳板机（「经 X」）、哪些有配置问题（带 ⚠）。
- **表单默认只有 SSH 配置 + 备注**：名称、地址、端口、用户名、登录方式、备注。主机密钥、策略覆盖、
  跳板机、标签、遮蔽这些收在「高级设置」折叠区里，不打开就不会看到。
- **打开界面要管理密码**：第一次设置，之后每次打开都要输入。它只锁这个窗口，不参与 SSH 登录，命令行也不问它。忘记了就删掉 `secrets/ui-auth.json` 再设一次，已经加密的 SSH 密码不受影响。
- **密码可以直接输**：认证类型选「密码」就有一个密码框，保存后加密写成 0600 的文件，
  配置里只留一个 `password_file` 指过去。密码不进配置文件、不进审计、不出现在任何接口返回里，界面也不显示原文。
  想自己管来源（CI、密钥托管）就展开「高级」填文件路径或环境变量。自己写的文件保持明文，ssha 不会改它。
- **配置体检**：打开一台主机就会提示「没有钉主机密钥」「password 没有来源，MCP 会失败」
  「`redact_output` 开了但 `disclosure` 还是 `full`，地址照样会从清单里漏出去」这类问题。
- **连接自检 + 主机密钥扫描**：点一下就能测连通性并看到协商到的指纹；扫描到的指纹可以一键填进
  `fingerprints` 钉死，比维护 `known_hosts` 更适合 config-as-code。扫描同时检查表单里的
  `known_hosts` 文件：如果那里已经钉了不同的密钥，或者表单里已有的指纹和扫描结果完全对不上，
  界面会**保留旧值**、标红提示，只有明确点「用扫描结果替换」才会改；「扫描并保存」在冲突时拒绝保存。
- **跳板机下拉框**：`proxy_jump` 只能从已配置的主机里选，扫描也会经过它。
- **未保存提醒 + 重新加载配置**：改了表单没保存时保存按钮旁会显示「未保存」，切换主机/新建/重新加载
  会先确认；在编辑器里改了 YAML 后，点标题栏「重新加载配置」即可让窗口读到磁盘上的新内容，不用重启。
- **从 `~/.ssh/config` 导入**：列出候选别名（已存在的会标出来）、每条的注意事项、勾选后按指定策略
  一次导入（见 §4.5）。
- **Git 账号单独一页**（Ctrl+4）：按主机名匹配仓库。https 填用户名和 token，ssh 填私钥路径。密码加密保存，界面不显示原文。force push 默认关闭。
- **审计日志单独一页**：左边按结果、类型、主机和时间分类（含「命令失败」），中间按天列出并显示
  非零退出码，右边看一条记录的命令和输出。
- **配置备份单独一栏**（设置页）：列出最近的带时间戳备份，一键恢复；恢复前的文件也会先备份。
- **接入 agent 面板**：一键把 skill 装到 `~/.agents/skills`（或 pi / Claude Code 各自的位置、当前项目），
  显示每个位置「未安装 / 需要更新 / 已安装」；可以下载 `SKILL.md`；还会生成可直接复制的 MCP 配置
  （stdio 用二进制绝对路径，配了 `server.tokens` 就再给一份 HTTP 版）。等价命令是 `ssha skill install`。

**它是怎么改你的文件的**：编辑器按 YAML 节点树改，只动你改过的字段，**手写注释和没碰过的结构
原样保留**（有单测断言这件事：72 行注释进、72 行注释出），写完会重新加载校验，不合法就整体回滚，
同时保留 `ssha.yaml.bak` 和最近 10 份带时间戳的备份。代价是编码器会规范化空行和注释对齐，
所以第一次编辑后的 diff 可能包含少量空白变化。

**安全**：只监听 loopback（绑非回环地址会直接拒绝启动），每次启动生成一次性 token 并要求
`X-SSHA-Token` 头，跨站请求（`Sec-Fetch-Site: cross-site`）直接拒。它显示真实地址和未脱敏输出
——因为它就是给运维用的那个控制台。

## 6. 让大模型看不到 IP / 账号 / 密码

三样东西要分开看，保护强度完全不同：

| | 默认 | 怎么保证 |
|---|---|---|
| 密码 / 私钥 / 口令 | **绝不外泄** | 只在 broker 内存里，不进工具结果、不进审计。界面保存的密码在磁盘上是加密的。来源是 `password_file` / `*_env` / CLI 交互输入 |
| IP / 端口 / 账号 | 可配置隐藏 | `policy.disclosure: alias` + `policy.redact_output: true` |
| 主机名（别名） | 一定可见 | 这是 agent 唯一的寻址方式，例如 `prod-web` |

### 6.1 只暴露别名

```yaml
policy:
  disclosure: alias        # full | alias | blind
  redact_output: true
  redact_patterns:
    - '\b\d{1,3}(\.\d{1,3}){3}\b'    # 任何 IPv4 都替换掉
```

- `ssh_list_hosts` / `ssha hosts list` 只返回 `name`、`tags`、`description` 和策略；
  `addr` / `user` / `auth` / `proxy_jump` / `work_dir` 这些 key **直接不出现在 JSON 里**
  （不是空字符串，是彻底没有）。
- 命令输出里出现配置的地址、端口、用户名，会被换成 `<host>` / `<user>`；
  `redact_patterns` 命中的内容换成 `<redacted>`。
- **连接错误、策略拒绝原因、`ssha audit` 的历史记录同样会被替换**——这几处是最容易顺手
  把地址漏出去的地方。
- agent 实际看到的：

```
$ ssha run customer-vm-42 -- cat /tmp/info.txt
addr=<host> user=<user> token=<redacted>
```

- **磁盘上的审计日志保留原文**（运维取证要用），只有交给 agent 的那一份被改写。
  运维自己看：`ssha audit ls --reveal`。

`disclosure` / `redact_output` 对 MCP 是强制的：`ssha mcp` 会忽略 `--reveal`
（e2e 里有专门断言，防止以后被改坏）。

### 6.2 三个边界（诚实说明）

1. **`--reveal` 不是安全边界**。它是给运维在 CLI 上用的开关。如果 LLM 就在你本机、能执行任意
   shell（pi / Claude Code 的 bash 工具就是），它完全可以绕开 ssha 直接读 `ssha.yaml`、
   密码文件、`~/.ssh/id_rsa`。**遮蔽防的是"顺手泄漏"，不是有决心的攻击者。**
2. **命令能拿到的事实，遮蔽只能在字符串层面挡**。`hostname`、`ip a`、`env`、`cat /etc/hosts`、
   `curl ifconfig.me` 都能暴露真实身份。配置里的地址会被自动替换，**别的**地址要靠
   `redact_patterns` 兜住。要彻底就上 `disclosure: blind` + `mode: readonly` 白名单，
   别让 agent 跑这些命令。
3. **共享地址会互相泄漏**。如果 `testbox`（full）和 `customer-vm-42`（alias）其实是同一台机器，
   agent 从前者的 `addr` 就知道了后者的地址。要么两台的 `disclosure` 设成一致，要么避免这种重叠。

### 6.3 真正的隔离：把凭证关进另一个用户

上面第 1 条的根治办法是让 agent 进程**在文件系统上读不到**配置。做法：

```bash
# 1. 建一个专用系统用户
sudo useradd --system --create-home --shell /usr/sbin/nologin ssha

# 2. 配置、密钥、密码文件都归它，且只有它能读
sudo install -d -o ssha -g ssha -m 700 /etc/ssha
sudo install -o ssha -g ssha -m 600 ssha.yaml   /etc/ssha/config.yaml
sudo install -o ssha -g ssha -m 600 prod.pass   /etc/ssha/prod.pass

# 3. 以 ssha 用户跑 HTTP MCP，只监听 loopback
sudo -u ssha ssha --config /etc/ssha/config.yaml mcp --http 127.0.0.1:8765
```

```yaml
server:
  tokens:
    - name: my-agent
      value_env: SSHA_TOKEN
      tags: [customer]        # 这个 token 只够得着这些主机
```

支持 streamable HTTP 的客户端（Claude Code、Cursor 等）只配一个 URL 和 token：

```json
{ "mcpServers": { "ssha": {
    "url": "http://127.0.0.1:8765/mcp",
    "headers": { "Authorization": "Bearer <token>" }
} } }
```

这样 agent 进程（以你自己的账号运行）**根本读不到** ssha 的配置和密码，`--reveal` 也无从谈起——
遮蔽从"约定"变成了"权限"。配合 `security` 的 token 作用域，一个 agent 也就只能碰你划给它的那几台机器。

## 7. 接入各种 agent

### 7.1 MCP（Codex / Claude Code / Cursor）

stdio 模式是通用做法。

**Codex** `~/.codex/config.toml`：

```toml
[mcp_servers.ssha]
command = "ssha"
args = ["mcp"]
```

**Claude Code**：

```bash
claude mcp add ssha -- ssha mcp
```

**Cursor** `~/.cursor/mcp.json`：

```json
{ "mcpServers": { "ssha": { "command": "ssha", "args": ["mcp"] } } }
```

**团队共享 / 远程**：`ssha mcp --http 0.0.0.0:8765`，客户端带
`Authorization: Bearer $SSHA_TOKEN_CI`，token 到 `server.tokens` 里配。

限制到某几台 SSH 主机的 token 不能用 Git：那个 token 的范围是主机，不是仓库。本机 stdio 和没有 host 限制的 token 可以。

暴露的工具：

| 工具 | 用途 |
|---|---|
| `ssh_list_hosts` | 列出可达主机、tag、策略模式、上限 |
| `ssh_exec` | 单机执行命令，返回 stdout/stderr/exit_code/audit_id |
| `ssh_exec_many` | 按 name 或 tag 并行下发到一批机器 |
| `ssh_upload` | SFTP 写文件（父目录自动创建） |
| `ssh_download` | SFTP 读文件（UTF-8 直出，二进制转 base64） |
| `ssh_policy_check` | 空跑策略，不执行不审计 |
| `ssh_audit` | 查询审计日志 |
| `git_accounts` | 列出 Git 账号和匹配的主机名，不含密码和私钥 |
| `git` | fetch / pull / push / clone / ls-remote，凭证由本机注入 |

> 工具描述里写死了行为约定：denied 不要重试、非零 exit_code 是正常结果、
> timeout/输出上限只能收紧。这些是给模型看的「接口契约」。

### 7.2 pi — 方式 A：Skill（推荐）

```bash
ssha skill install              # 装到 ~/.agents/skills/ssha-agent/SKILL.md
```

skill 教模型用 `ssha hosts list` / `policy check` / `run --json` / `audit` 这套 CLI 工作流，
并在描述里声明「用户要求操作远端主机时」触发。pi 会扫描 `~/.agents/skills/`，
Claude Code 也认这个路径。

### 7.3 pi — 方式 B：原生 Extension

```bash
cp extensions/pi/ssha-agent.ts ~/.pi/agent/extensions/
# 或临时加载： pi --extension ./extensions/pi/ssha-agent.ts
```

注册 `ssh_exec` / `ssh_list_hosts` / `ssh_policy_check` / `ssh_audit` 四个原生工具，
底层还是调 `ssha --json`，但结果是结构化的，还能做截断和自定义渲染。

两种方式可以共存：MCP/Extension 提供结构化工具，Skill 提供「什么时候用、怎么用」的知识。

### 7.4 任意有 bash 的 agent

只要能执行命令，就能用 `ssha run --json ...`，退出码语义明确：

| 退出码 | 含义 |
|---|---|
| 0 | 成功 |
| 1 | 本地失败 / 命令根本没跑起来 |
| 2 | CLI 用法错误 |
| 7 | 远端命令自身的退出码（原样透传，>125 归一到 1） |
| 77 | 被策略拒绝（`EX_NOPERM`） |

---

## 8. 安全模型

**保护的是什么**

1. **凭证不出 broker**：agent 只传主机名，私钥/密码/口令都留在 broker 进程可达的地方。
   界面保存的密码是 0600 的加密文件，不是环境变量，避免泄漏到子进程环境与 `ps` 输出。
   解密密钥在同一目录的 `secrets/.seal-key`，命令行和 MCP 自动使用，没有单独的解锁命令。
   配置界面另有一把管理密码，只决定能不能打开窗口。
2. **身份默认可见，但开关就位**：`disclosure` + `redact_output` 可以把地址、端口、
   账号乃至自定义正则从每一个工具结果里塔掉，审计文件仍留原文（详见 §6）。
3. **策略前置**：`ssh_exec`/`upload`/`download`/`forward` 都在建立连接*之前*做策略判定，
   拒绝的请求不会触达目标机，但依然写审计（`decision: denied` + 原因）。端口转发
   另有独立白名单，本地和远程两个方向分别授权，监听端只允许回环地址。
4. **审计不可静默篡改**：哈希链 + `audit verify`。sha256 链只保证「可检测」，不保证
   「不可删除」——要防删除请把 `audit.jsonl` 同步到外部（rsync/WORM 存储）。
5. **最小工具面**：没有 `ssh_shell` 交互式会话。端口转发默认关闭，必须按主机打开
   `allow_forwards`/`allow_remote_forwards`，只监听回环地址，且方向、目标、连接和
   字节数全部审计，减少了被诱导做坏事的表面积。
6. **上限不可突破**：超时和输出上限由策略设定，agent 只能更严格。

**已知限制（诚实说明）**

- 策略是**字符串层面**的，不是 shell 语义层面的。`readonly` + 关闭元字符能挡住绝大多数
  绕过，但 `sudo` 的配置、目标机上的 wrapper 脚本、`find -exec` 这类不在白名单里的东西
  仍然是攻击面。真正的隔离要靠目标机自身的权限（专用低权账号、sudoers 白名单）。
- `env` 由 agent 可控（`-e KEY=VAL`），目标机上若有依赖环境变量的 setuid/脚本可能有风险。
- broker 以当前 OS 用户的权限运行，配置文件对它可读即可读到凭证来源路径。要让
  agent 真的读不到，需要 §6.3 的“专用用户 + HTTP MCP”部署方式。
- 遮蔽（`redact_output`）是字符串层面的：配置的地址/用户名能自动塔掉，其他形式的
  身份（反向 DNS、内网域名、云元数据）需要 `redact_patterns` 或干脆不让 agent 执行相关命令。
- HTTP 模式目前是共享 Bearer token，没有 per-user 身份、限流和 mTLS。

**建议的部署姿势**：每台 agent 一个低权专用账号（不是 root），`readonly` 为默认，
只有确实需要的机器开 `allow`，把审计目录同步出去。

---

## 9. CLI 参考

```
ssha init [--out ssha.yaml] [--force]
ssha hosts [list] [--tag T] [--name GLOB] [--query TEXT] [--all] [--json]
ssha hosts find <words...>        # 等同于 list --query
ssha hosts import [--file PATH] [--policy-mode deny|readonly|allow] [--only GLOB] [--tag T] [--dry-run] [--overwrite]
ssha hosts show <name>
ssha hosts test <name>... | --tag T | --all [--probe CMD] [--json]
ssha host-key <name|addr>[:port] [--port N] [--known-hosts PATH] [--write] [--pin] [--timeout 10s] [--json]
ssha config backups [--limit N]
ssha config restore <backup name>
ssha run <host> [--cwd DIR] [-e K=V] [--timeout 30s] [--max-output N] [--dry-run] [--json] [--] <cmd>
ssha multi [--host H]... [--tag T]... [--query TEXT] [--concurrency N] [--] <cmd>
ssha upload <host> <local|-> <remote> [--mode 0644]
ssha download <host> <remote> <local|-> [--max-bytes N]
ssha forward <host> [--listen 127.0.0.1:0] [--to HOST:PORT] [--remote] [--json]
ssha policy check <host> [--] <cmd>
ssha audit ls [--host H] [--type exec|upload|download|git|forward] [--decision allowed|denied] [--failed] [--exit N] [--limit N] [--since 1h]
ssha audit stats [--host H] [--type T] [--since 7d]
ssha audit show <id>
ssha audit verify
ssha git accounts
ssha git which [-C DIR] [--remote NAME] [URL]
ssha git fetch|pull|push|ls-remote [-C DIR] [--remote NAME] [--] [git args]
ssha git clone [-C DIR] [--] <URL> [directory]
ssha mcp [--http ADDR] [--verbose]
ssha ui [--addr 127.0.0.1:8770] [--open] [--token-file PATH]
ssha skill install [--dir DIR] | ssha skill print
ssha version
```

所有命令都支持 `--json`；flag 可以放在主机名前面或后面（`ssha run web-1 --cwd /etc -- ls`
和 `ssha run --cwd /etc web-1 -- ls` 等价），`--` 之后一律原样作为远端命令。

两个全局开关：

- `--reveal`：运维模式。显示真实的 `addr` / `user`，并且不做输出遮蔽。
  `ssha mcp` 强制忽略它（agent 路径）。
- `--no-prompt`：禁止交互询问密码/口令（默认在 stdin 是终端时开启）。

---

## 10. 开发与测试

```bash
go build ./...            # 构建
go vet ./...              # 静态检查
go test ./...             # 单元测试（config / policy / audit，无需网络）
./scripts/e2e.sh          # 端到端：起一个 sshd 容器，跑完 CLI + MCP + 篡改检测
```

`scripts/e2e.sh` 会：构建二进制 → 生成临时密钥 → `docker build` 一个 alpine sshd →
`ssh-keyscan` 钉住主机密钥 → 写配置 → 逐项断言 CLI、MCP 与配置界面的行为（策略模式、退出码透传、
主机密钥校验、输出截断、上传下载、只读写保护、服务检索、审计篡改检测、skill 安装、
MCP stdio 的 initialize/tools/list/tools/call、HTTP healthz 与「无 token 拒绝非 loopback」、
以及 UI 的 token 校验、创建/编辑/删除主机、**注释保留**、非法配置回滚、loopback 限制）。
失败即非 0 退出，可以直接用在 CI 里。

`scripts/mcp_smoke.py` 用原始 JSON-RPC 走一遍 MCP 的 initialize / tools/list / tools/call。

代码结构：

```
cmd/ssha/                 入口
internal/config/          配置加载、校验、策略合并、**YAML 节点级回写**
internal/policy/          策略编译与判定（含基线拦截、元字符规则）
internal/audit/           JSONL + 哈希链审计，flock 并发安全
internal/sshx/            x/crypto/ssh 封装：连接池、执行、SFTP、ProxyJump、主机密钥校验/扫描
internal/forward/         仅回环的端口转发：本地监听或包装远端监听、双向拷贝、连接统计
internal/broker/          核心：串起 config + policy + audit + sshx（CLI / MCP / UI 共用）
                          含备注检索与身份遮蔽
internal/mcpsrv/          MCP server（7 个工具）+ HTTP token 作用域
internal/cli/             命令行
internal/ui/              本地配置编辑器（嵌入式单页，无构建步骤）
skills/ssha-agent/        agent skill（go:embed 进二进制）
extensions/pi/            pi 扩展（可选的原生工具）
scripts/                  e2e、MCP 冒烟与隐私脚本
```

设计上的一条硬规则：**CLI 和 MCP 都只是 broker 的薄适配层**，不允许各自实现一份策略
或审计逻辑，否则两边一定会分叉。

---

## 11. Roadmap

- [ ] 交互式会话（`ssh_shell`），带会话录像（asciinema cast）
- [ ] SOCKS5 动态转发（`ssha forward -D`）；MCP 隧道工具
- [ ] 会话级别审批：`require_approval_commands` + 一次性 token
- [ ] 审计导出到 syslog / OTLP，支持外部 WORM 存储
- [ ] `ssha serve` 常驻模式：Windows 命名管道 / Unix socket，agent 走本地 RPC
- [ ] 凭证加密仓（age/sops）与 OS keyring
- [ ] 每命令资源配额（CPU/内存 cgroup）、命令去重与限流
- [ ] UI：审计检索与导出、按 tag 批量改策略

## 12. License

MIT
