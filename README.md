# ufw-kiri

Fix UFW's firewall bypass on the Kiri container runtime. A Python 3.13+ CLI inspired by chaifeng/ufw-docker: manage published ports with familiar ufw route allow rules, compiled into an isolated inet ufw_kiri nftables table (forward priority 10) scoped to kiri* bridges. Zero third-party deps.

修复 Kiri 容器引擎绕过 UFW 的问题：沿用熟悉的 ufw route allow 规则管理发布端口，再编译进独立的 inet ufw_kiri nftables 表（forward priority 10），仅作用于 kiri* 网桥。Python 3.13+，零第三方依赖。

[English](#english) | [简体中文](#简体中文)

---

## English

### What is this

`ufw-kiri` is a single-file, zero-dependency Python 3.13+ command line tool for Linux hosts running the [Kiri](https://runkiri.com/) container runtime (the Rust daemon that implements the Docker Engine API behind `kiri.service`).

It is a **Python rewrite of [chaifeng/ufw-docker](https://github.com/chaifeng/ufw-docker)**, adapted from Docker to Kiri. The original Bash script's idea — let UFW decide which published ports are reachable from public networks — is kept; the plumbing is replaced because Kiri's networking is different. Swarm support is dropped (Kiri has no Swarm).

### The problem it solves

**The classic Docker/UFW flaw.** UFW is an iptables front end on Ubuntu. Docker inserts its own rules into the netfilter FORWARD path and bypasses UFW, so a port published with `-p` becomes reachable from the public network even when UFW would deny it. Disabling Docker's iptables integration fixes the exposure but breaks container networking; hand-written MASQUERADE rules have to be added again for every new network. `ufw-docker` solves this elegantly by adding a rule block to `/etc/ufw/after.rules` that hangs the `ufw-user-forward` chain off `DOCKER-USER`, so `ufw route allow` becomes the single place to manage forwarded ports.

**Why the original script does not work on Kiri.** Kiri implements the Docker Engine API (1.48, minimum 1.24) but not Docker's netfilter layout:

- It runs as `kiri.service` and listens on `/run/kiri/docker.sock`, with `kiri0` / `kiri*` bridges instead of `docker0`.
- It creates its **own** `table ip kiri` with a `forward` base chain at `priority filter` (0), `policy accept`, and `oifname != "kiri*" accept`. Published ports are forwarded before UFW's `DOCKER-USER` chain is ever reached, so the `after.rules` block from `ufw-docker` has no effect.
- There is no `docker0`, no `docker.service`, no Swarm, and no `ufw-docker-agent` service.

Result: on Kiri, UFW still cannot govern published container ports. `ufw-kiri` closes that gap.

### How it works

1. **Talks to Kiri directly.** A small HTTP/1.1 client over a Unix domain socket calls the Engine API (`/_ping`, `/containers/{id}/json`, `/networks`) with only the standard library. No `docker` CLI, no SDK, no pip packages.
2. **Keeps UFW as the source of truth.** Allowed rules are persisted with `ufw route allow proto ... from ... to <container-ip> port ... comment "allow <name> <port>/<proto> <network>"`, so `ufw status numbered` stays accurate and familiar. IPv4 and IPv6 addresses get separate rules (IPv6 uses a `/v6` suffix in the comment).
3. **Enforces them in nftables.** The UFW forward rules and the trusted-subnet policy are translated into an isolated `table inet ufw_kiri` with a `forward` base chain at `priority 10; policy accept`, entered only via `oifname "kiri*" jump ufw_kiri_forward`. The chain order mirrors `ufw-docker`'s `DOCKER-USER` block: user rules first, then established/related, invalid drop, intra-bridge traffic, trusted private subnets, and finally a rate-limited `[UFW KIRI BLOCK]` log + drop.

**Why priority 10.** nftables evaluates all base chains attached to a hook in ascending priority order; an `accept` verdict ends only the *current* base chain, so a later chain can still drop the packet. Kiri's own forward chain is at 0, so a shield at 10 still runs after Kiri accepts the packet. Chains with identical priority have undefined order — hence 10, not 0.

**Applying safely.** Following the nftables "safely updating ruleset" recipe, the generated ruleset is checked with `nft -c -f`, loaded with `nft -f`, and only then persisted to `/etc/ufw-kiri/rules.nft`. The `kiri.service` drop-in calls `apply-nft` as `ExecStartPre` so the shield is present before Kiri opens its bridges, and `ufw-kiri.service` runs `reload` afterwards to refresh container IPs.

### Requirements

- Linux with systemd, `kiri.service` running (Kiri 0.3.x)
- UFW enabled (`sudo ufw enable`)
- `nft` (nftables) installed; `iptables` / `ip6tables` for reading UFW's forward chains
- Python 3.13+
- root (use `sudo`)

### Install

```bash
sudo curl -o /usr/local/bin/ufw-kiri https://raw.githubusercontent.com/NekoCompiler/ufw-kiri/main/ufw-kiri.py
sudo chmod +x /usr/local/bin/ufw-kiri

sudo ufw-kiri install --system   # rules + script + systemd units
sudo ufw-kiri check              # preview diff, boot chain, and warnings
sudo ufw-kiri status             # allowed rules + shield health
```

`install --system` also copies the script to `/usr/local/bin/ufw-kiri`, writes `/etc/systemd/system/ufw-kiri.service`, writes the `kiri.service` drop-in, runs `daemon-reload`, and enables the unit. A reboot once is recommended to verify the boot ordering.

### Usage

```
ufw-kiri [--socket PATH] <command> ...
```

`--socket` is a **global** option and must appear before the subcommand (default `/run/kiri/docker.sock`, overridable with `KIRI_SOCKET`).

| Command | What it does |
|---|---|
| `install --system` | Save config, apply nftables rules, install script + systemd units |
| `check` | Preview the ruleset diff, boot chain, interfaces, and warnings without changing anything |
| `status` | List allowed rules and report shield/boot health |
| `allow <name> [port] [network]` | Expose a container port through UFW + nftables |
| `list [name] [port] [network]` | List allowed UFW rules |
| `delete allow <name> [port] [network]` | Remove allowed rule(s) |
| `reload [--wait SEC]` | Refresh rules after container IPs change (used by the systemd unit) |
| `sync` | Re-sync the nftables table from current UFW route rules |
| `apply-nft` | Validate and load the persisted ruleset (used by the drop-in) |
| `install-service [--force]` | Install systemd units only |
| `uninstall` | Remove rules, units, config, and the installed script |
| `raw-command ...` | Pass raw arguments to `ufw` |

`port` accepts `80` (defaults to tcp), `80/tcp`, or `80/udp`. `allow` accepts `--from IP/CIDR` to restrict the source; on `delete allow` it filters which rules are removed (omitted = all matching sources). The `service` subcommand is intentionally unsupported and prints a clear message.

```bash
sudo ufw-kiri allow web                       # all published ports of "web"
sudo ufw-kiri allow web 80/tcp
sudo ufw-kiri allow web 443/tcp mynet --from 192.168.1.0/24
sudo ufw-kiri list web
sudo ufw-kiri delete allow web 80/tcp
sudo ufw-kiri reload
sudo ufw-kiri --socket /run/kiri/docker.sock allow web 80
```

### Trusted subnets

Both `install` and `check` accept `--kiri-subnets` (alias `--docker-subnets`):

| Form | Behavior |
|---|---|
| omitted | RFC1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) + `fd00::/8` |
| flag with no values | Auto-detect subnets from Kiri's `/networks` IPAM config |
| flag with CIDRs | Use exactly these CIDRs, including networks that merely need to reach containers |

```bash
sudo ufw-kiri install --system --kiri-subnets
sudo ufw-kiri check --kiri-subnets 10.207.0.0/16 192.168.207.0/24 fd00:cf::/64
```

### What `check` and `status` report

Besides the ruleset diff, they surface conditions that would otherwise fail silently: UFW forward rules the translator cannot express, whether the `inet ufw_kiri` table is loaded, whether Kiri's own `table ip kiri` is present, the four boot-chain files, `kiri*` / `kv*` / `kx*` interfaces, a legacy `# BEGIN UFW AND DOCKER` block in `after.rules`, and a `DOCKER-USER` chain (Docker CE coexistence).

### Files

| Path | Purpose |
|---|---|
| `/usr/local/bin/ufw-kiri` | Installed script |
| `/etc/ufw-kiri/config.json` | Subnet mode and custom CIDRs |
| `/etc/ufw-kiri/rules.nft` | Last known-good ruleset, loaded at boot |
| `/etc/systemd/system/ufw-kiri.service` | Runs `reload` after Kiri starts |
| `/etc/systemd/system/kiri.service.d/10-ufw-kiri.conf` | `ExecStartPre` loads the shield before Kiri |

### Known limitations

1. **Userspace relay.** On Linux, Kiri forwards to non-loopback IPv4 addresses with nftables rules, but relays loopback and IPv6 bindings itself with `splice(2)`; if a host firewall blocks forwarding, the daemon relays everything. Relayed traffic arrives on INPUT (a local process), not FORWARD, so this shield cannot govern it — use plain `ufw allow` for those ports. `status` / `check` warn when Kiri's table is absent.
2. **Translator coverage.** Rules such as `-m conntrack --ctstate`, `--tcp-flags`, or `-j RETURN` cannot be translated and are reported instead of silently dropped from the shield. Rules produced by ordinary `ufw route allow` are covered.
3. **Scope.** The shield is scoped to `oifname "kiri*"`, matching Kiri's own forward chain. `kv*` / `kx*` interfaces are outside its scope and are reported by `check`.
4. **Docker CE coexistence.** Docker sets the iptables FORWARD policy to DROP, which can silently break Kiri container traffic (Kiri issue #261). `check` warns when a `DOCKER-USER` chain exists, but the fix is manual.
5. No man page and no automated test suite, unlike the original project (Vagrant + Bach). The verification steps below are the recommended smoke test.

### Verify on a real host

```bash
sudo ufw-kiri install --system
sudo ufw-kiri check
sudo ufw-kiri status                # table inet ufw_kiri: active
sudo ufw-kiri allow web 80/tcp
# From another machine: port 80 reachable, un-allowed published ports blocked
sudo reboot
sudo journalctl -u kiri -b | grep -i 'ufw-kiri'
sudo nft list table inet ufw_kiri
```

### Credits and references

- **[chaifeng/ufw-docker](https://github.com/chaifeng/ufw-docker)** by Chai Feng and contributors — the original Bash script, the `DOCKER-USER` / `after.rules` design, `ufw route allow` workflow, `--docker-subnets`, `install` / `check` / `reload` / `install-service` command set, and the man page. This project is a **Python rewrite** of that script (Bash → Python 3.13+, zero third-party dependencies), retargeted from Docker Engine to Kiri.
- [Kiri on Linux](https://docs.runkiri.com/linux), [Kiri Docker runtime](https://runkiri.com/zh-Hans/docker-runtime), [Open a container port](https://runkiri.com/blog/posts/open-a-container-port) — socket path, `kiri.service`, interface prefixes, port forwarding and relay behavior.
- [nftables(8) manpage](https://www.netfilter.org/projects/nftables/manpage.html), [Nft / Safely updating ruleset](https://wiki.nftables.org) — base chain priority evaluation, `-c -f` before `-f`.

---

## 简体中文

### 这是什么

`ufw-kiri` 是一个单文件、零第三方依赖的 Python 3.13+ 命令行工具，面向运行 [Kiri](https://runkiri.com/) 容器引擎的 Linux 主机（Kiri 是用 Rust 实现 Docker Engine API、以 `kiri.service` 运行的守护进程）。

它是 **[chaifeng/ufw-docker](https://github.com/chaifeng/ufw-docker) 的 Python 重写版**，从 Docker 适配到 Kiri。保留了原版 Bash 脚本的核心思路——「由 UFW 决定哪些发布端口能被公网访问」，但底层实现全部替换，因为 Kiri 的网络模型不同。Swarm 支持已移除（Kiri 没有 Swarm）。

### 解决的问题

**经典的 Docker / UFW 缺陷。** UFW 是 Ubuntu 上常用的 iptables 前端。Docker 会直接往 netfilter 的 FORWARD 路径插规则、绕过 UFW，于是用 `-p` 发布的端口即使被 UFW 拒绝，仍能从公网访问。禁用 Docker 的 iptables 功能虽然能堵住暴露，却会破坏容器网络；手写 MASQUERADE 规则又得为每新增一个网络重复加一条。`ufw-docker` 的做法很优雅：往 `/etc/ufw/after.rules` 加一段规则，把 `ufw-user-forward` 链挂到 `DOCKER-USER` 上，让 `ufw route allow` 成为管理转发端口的唯一入口。

**为什么原版脚本在 Kiri 上失效。** Kiri 实现了 Docker Engine API（1.48，最低 1.24），但不沿用 Docker 的 netfilter 布局：

- 以 `kiri.service` 运行，监听 `/run/kiri/docker.sock`；网桥是 `kiri0` / `kiri*`，不是 `docker0`。
- 它会创建**自己的** `table ip kiri`，其中 `forward` base chain 为 `priority filter`（0）、`policy accept`，并带 `oifname != "kiri*" accept`。发布端口的转发在到达 UFW 的 `DOCKER-USER` 链之前就完成了，因此 `ufw-docker` 写进 `after.rules` 的那段规则根本不会被走到。
- 没有 `docker0`、`docker.service`、Swarm，也没有 `ufw-docker-agent` 服务。

结果：在 Kiri 上，UFW 依然管不到容器发布端口。`ufw-kiri` 就是补上这一环。

### 工作原理

1. **直连 Kiri。** 用标准库实现一个基于 Unix domain socket 的 HTTP/1.1 客户端，调用 Engine API（`/_ping`、`/containers/{id}/json`、`/networks`）。不需要 `docker` CLI、不需要 SDK、不需要 pip 装包。
2. **UFW 仍是事实来源。** 放通规则用 `ufw route allow proto ... from ... to <容器IP> port ... comment "allow <名称> <端口>/<协议> <网络>"` 持久化，`ufw status numbered` 保持准确且熟悉。IPv4 / IPv6 地址分别建规则（IPv6 在注释里带 `/v6` 后缀）。
3. **在 nftables 里落地。** 把 UFW 转发规则和可信子网策略翻译进独立的 `table inet ufw_kiri`，其 `forward` base chain 为 `priority 10; policy accept`，只通过 `oifname "kiri*" jump ufw_kiri_forward` 进入。链内顺序与 `ufw-docker` 的 `DOCKER-USER` 块一致：用户规则优先，然后是 established/related、invalid drop、网桥内部通信、可信私网子网，最后是限速的 `[UFW KIRI BLOCK]` 日志 + drop。

**为什么是 priority 10。** nftables 按 priority 升序评估同一 hook 上的所有 base chain；`accept` 只结束**当前** base chain，后续链仍可 drop 该包。Kiri 自己的 forward 链在 0，因此放在 10 的 shield 仍会在 Kiri 放行之后执行。而相同 priority 的链顺序是未定义的——所以必须是 10 而不是 0。

**安全加载。** 遵循 nftables 官方的「安全更新规则集」流程：先用 `nft -c -f` 校验，再用 `nft -f` 加载，成功后才写入 `/etc/ufw-kiri/rules.nft`。`kiri.service` 的 drop-in 通过 `ExecStartPre` 调用 `apply-nft`，让 shield 在 Kiri 建立网桥之前就位；`ufw-kiri.service` 随后执行 `reload` 刷新容器 IP。

### 环境要求

- Linux + systemd，`kiri.service` 已运行（Kiri 0.3.x）
- UFW 已启用（`sudo ufw enable`）
- 已安装 `nft`（nftables）；读取 UFW 转发链需要 `iptables` / `ip6tables`
- Python 3.13+
- root 权限（用 `sudo`）

### 安装

```bash
sudo curl -o /usr/local/bin/ufw-kiri https://raw.githubusercontent.com/NekoCompiler/ufw-kiri/main/ufw-kiri.py
sudo chmod +x /usr/local/bin/ufw-kiri

sudo ufw-kiri install --system   # 规则 + 脚本 + systemd 单元
sudo ufw-kiri check              # 预览 diff、开机链路与告警
sudo ufw-kiri status             # 放通规则 + shield 健康状态
```

`install --system` 还会把脚本固定复制到 `/usr/local/bin/ufw-kiri`，写入 `/etc/systemd/system/ufw-kiri.service` 与 `kiri.service` drop-in，执行 `daemon-reload` 并启用单元。建议重启一次以验证开机顺序。

### 用法

```
ufw-kiri [--socket PATH] <command> ...
```

`--socket` 是**全局**选项，必须写在子命令之前（默认 `/run/kiri/docker.sock`，可用 `KIRI_SOCKET` 环境变量覆盖）。

| 命令 | 作用 |
|---|---|
| `install --system` | 保存配置、应用 nftables 规则、安装脚本与 systemd 单元 |
| `check` | 预览规则集 diff、开机链路、接口与告警，不做任何修改 |
| `status` | 列出放通规则并报告 shield / 开机链路健康状态 |
| `allow <名称> [端口] [网络]` | 通过 UFW + nftables 放通容器端口 |
| `list [名称] [端口] [网络]` | 列出放通的 UFW 规则 |
| `delete allow <名称> [端口] [网络]` | 删除放通规则 |
| `reload [--wait 秒数]` | 容器 IP 变化后刷新规则（systemd 单元调用） |
| `sync` | 依据当前 UFW route 规则重新同步 nftables 表 |
| `apply-nft` | 校验并加载持久化的规则集（drop-in 调用） |
| `install-service [--force]` | 只安装 systemd 单元 |
| `uninstall` | 移除规则、单元、配置与已安装脚本 |
| `raw-command ...` | 把参数原样传给 `ufw` |

`端口` 支持 `80`（默认 tcp）、`80/tcp`、`80/udp`。`allow` 支持 `--from IP/CIDR` 限制来源；在 `delete allow` 里它用于筛选要删除的规则（省略即删除所有匹配来源）。`service` 子命令刻意不支持，会给出明确提示。

```bash
sudo ufw-kiri allow web                       # 放通 web 的所有发布端口
sudo ufw-kiri allow web 80/tcp
sudo ufw-kiri allow web 443/tcp mynet --from 192.168.1.0/24
sudo ufw-kiri list web
sudo ufw-kiri delete allow web 80/tcp
sudo ufw-kiri reload
sudo ufw-kiri --socket /run/kiri/docker.sock allow web 80
```

### 可信子网

`install` 与 `check` 都支持 `--kiri-subnets`（别名 `--docker-subnets`）：

| 形式 | 行为 |
|---|---|
| 不写 | RFC1918（`10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16`）+ `fd00::/8` |
| 只写参数、不带值 | 从 Kiri `/networks` 的 IPAM 配置自动探测 |
| 带 CIDR 列表 | 只用这些 CIDR，可包含「需要访问容器」但不属于 Kiri 的网络 |

```bash
sudo ufw-kiri install --system --kiri-subnets
sudo ufw-kiri check --kiri-subnets 10.207.0.0/16 192.168.207.0/24 fd00:cf::/64
```

### `check` 与 `status` 会报告什么

除规则集 diff 外，还会显式列出原本可能静默失效的情况：翻译器无法表达的 UFW 转发规则、`inet ufw_kiri` 表是否已加载、Kiri 自建的 `table ip kiri` 是否存在、开机链路的四个文件、`kiri*` / `kv*` / `kx*` 接口、`after.rules` 里遗留的 `# BEGIN UFW AND DOCKER` 块，以及 `DOCKER-USER` 链（Docker CE 共存）。

### 文件

| 路径 | 用途 |
|---|---|
| `/usr/local/bin/ufw-kiri` | 安装后的脚本 |
| `/etc/ufw-kiri/config.json` | 子网模式与自定义 CIDR |
| `/etc/ufw-kiri/rules.nft` | 最后一份已知可用的规则集，开机加载 |
| `/etc/systemd/system/ufw-kiri.service` | Kiri 启动后执行 `reload` |
| `/etc/systemd/system/kiri.service.d/10-ufw-kiri.conf` | `ExecStartPre` 在 Kiri 之前加载 shield |

### 已知局限

1. **用户态中继。** Linux 上 Kiri 用 nftables 规则转发到非 loopback 的 IPv4 地址，但 loopback 与 IPv6 绑定由守护进程用 `splice(2)` 中继；若主机防火墙阻止转发，守护进程会中继全部流量。被中继的流量走 INPUT（本地进程）而非 FORWARD，本 shield 管不到，这类端口要用普通 `ufw allow` 管理。Kiri 表缺失时 `status` / `check` 会告警。
2. **翻译器覆盖面。** `-m conntrack --ctstate`、`--tcp-flags`、`-j RETURN` 等规则形态无法翻译，会被明确报告，而不是静默从 shield 里丢掉。日常 `ufw route allow` 生成的规则已覆盖。
3. **作用域。** shield 限定在 `oifname "kiri*"`，与 Kiri 自身 forward 链一致；`kv*` / `kx*` 接口不在保护范围内，`check` 会提示。
4. **与 Docker CE 共存。** Docker 会把 iptables FORWARD 策略设为 DROP，可能静默破坏 Kiri 容器网络（Kiri issue #261）。`check` 检测到 `DOCKER-USER` 链会告警，但修复需手动加规则。
5. 与原项目不同，没有 man page 和自动化测试套件（原版用 Vagrant + Bach）。下面的验证步骤即推荐的冒烟测试。

### 真机验证

```bash
sudo ufw-kiri install --system
sudo ufw-kiri check
sudo ufw-kiri status                # table inet ufw_kiri: active
sudo ufw-kiri allow web 80/tcp
# 从另一台机器验证：80 可访问，未放通的发布端口不可访问
sudo reboot
sudo journalctl -u kiri -b | grep -i 'ufw-kiri'
sudo nft list table inet ufw_kiri
```

### 参考与致谢

- **[chaifeng/ufw-docker](https://github.com/chaifeng/ufw-docker)**（Chai Feng 及贡献者）——原版 Bash 脚本、`DOCKER-USER` / `after.rules` 设计、`ufw route allow` 工作流、`--docker-subnets`、`install` / `check` / `reload` / `install-service` 命令集以及 man page。本项目是该脚本的 **Python 重写**（Bash → Python 3.13+，零第三方依赖），并从 Docker Engine 改向 Kiri 适配。
- [Kiri on Linux](https://docs.runkiri.com/linux)、[Kiri Docker 运行时](https://runkiri.com/zh-Hans/docker-runtime)、[Open a container port](https://runkiri.com/blog/posts/open-a-container-port)——socket 路径、`kiri.service`、接口前缀、端口转发与中继行为。
- [nftables(8) manpage](https://www.netfilter.org/projects/nftables/manpage.html)、[Nft / Safely updating ruleset](https://wiki.nftables.org)——base chain priority 评估顺序，以及「先 `-c -f` 再 `-f`」。
