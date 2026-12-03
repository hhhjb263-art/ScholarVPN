# 虚拟机测试方案（无公网 IP）

> 结论先说：**没有公网 IP 不影响任何功能验证。**
> 公网 IP 只在「外部客户端从互联网连进来」时才需要；客户端和服务端都在局域网/虚拟机里时，
> 需要的是**三层可达性**，不是公网地址。
>
> 真正的限制是另一件事：**服务端出网需要 SNAT**，而 WinNAT 在 Win10/11 客户机上不可用
> （本机实测 `Get-NetNat` → “指定的类不存在”）。这决定了你能测到哪一步。

---

## 0. 先分清两个问题

| 问题 | 需要什么 | 无公网 IP 是否受阻 |
|---|---|---|
| 客户端能否连上服务端、隧道能否建立 | 两端 IP 可达（同网段/路由可达） | **完全不受阻** |
| 隧道内的包能否转发到物理网卡 | 服务端有到目标的出口路由 | 不受阻 |
| 隧道内的包能否到达互联网 | 服务端做 SNAT（或上游知道 `10.8.0.0/24` 怎么回） | 不受阻（私有 IP 也能 SNAT） |
| 外部客户端远程接入 | 公网 IP / 端口映射 | 受阻——但这不是本次验证目标 |

一句话：**能测。缺的不是公网 IP，是 NAT 的实现手段。**

---

## 1. 先把不行的方案排除掉

### 1.1 单机同时跑客户端 + 服务端（不推荐）

同一台机器上，客户端把**默认路由**指向 TUN，服务端的出站包也查同一张路由表，
结果服务端自己的出口又进隧道 → 环路，TTL 耗尽。

只有在 `split` / `intranet` 模式下（不改默认路由）才能用，且只能测「能否到达
`10.8.0.0/24` 内的地址」，测不了出网。所以**不要拿它当主方案**。

### 1.2 在 Win11 客户机 VM 里期待 WinNAT

本机（Win11 家庭版）实测：

```
PS> Get-NetNat
Get-NetNat : 指定的类不存在。
```

`New-NetNat` 这个 cmdlet 在，但底层 WinNAT provider 不在；家庭版也无法启用 Hyper-V。
所以服务端 VM 若是 Win10/11 客户机，`New-NetNat` 这条路直接死掉。

---

## 2. 路线 A：只验证数据面（零依赖，先做这个）

**目标**：证明 TUN 读写、会话查表、封装/解封装、转发这四段是通的。
**不需要** NAT、不需要公网 IP、不需要第二台 VM。

### 拓扑

```
Windows 主机（客户端 GUI，10.22.24.25）
        │  VMnet8: 192.168.233.0/24
        ▼
Windows VM（服务端 server_win，192.168.233.130）
        └─ Wintun: 10.8.0.1/24
```

### 主机侧：加一条回程路由（关键）

服务端把客户端（`10.8.0.x`）的包转发出来，主机必须知道怎么把回包送回去，
否则回包会走默认路由进 TUN，形成环路：

```powershell
# 管理员 PowerShell
route add 10.8.0.0 mask 255.255.255.0 192.168.233.130
```

> 这条路由比默认路由更长，所以优先级更高，回包会走 VMnet8 而不是 TUN。
> 测完记得删：`route delete 10.8.0.0`

### 服务端 VM 侧

```powershell
# 放行端口（三档 profile 都放，Wintun 网卡会被判成"未识别网络"）
New-NetFirewallRule -DisplayName "ScholarVPN-UDP" -Direction Inbound -Profile Any `
  -Protocol UDP -LocalPort 51820 -Action Allow
```

然后双击 `ScholarVPN_Server.exe`（以管理员身份）：

1. 隧道网关填 `10.8.0.1`、端口 `51820`、传输选 `UDP + TCP`；
2. 点「启动服务端」，状态变成「● 运行中」；
3. 在「注册令牌」里点「生成」，令牌会复制到剪贴板；
4. 把「服务器身份公钥」复制出来，填进客户端对应条目的「服务器公钥」。

> 无界面调试可以用 `ScholarVPN_Server.exe --console -a 10.8.0.1 -p 51820 --transport both`。

### 客户端（主机）侧

添加服务器：`192.168.233.130:51820`，模式 **full**，先填注册令牌。

### 验收顺序

| 步骤 | 命令（客户端） | 通过标准 |
|---|---|---|
| 1 握手 | 点连接 | 日志 `身份认证通过，放行 TUN 流量：vip=10.8.0.x/24` |
| 2 TUN 双向 | `ping 10.8.0.1` | 通。这一步只经过服务端 TUN，不涉及转发 |
| 3 转发 | `ping 192.168.233.2`（VMware 网关） | 通。证明 TUN → 物理网卡这段转发正常 |
| 4 出公网 | `ping 8.8.8.8` | **预期失败**（没有 SNAT）—— 失败是正常的，见路线 B |

第 2 步通、第 3 步不通 → 问题在服务端转发（IP 转发未开 / 路由不对），与加密无关。
第 2 步就不通 → 问题在 TUN 或会话绑定，看服务端日志有没有 `[TUN]` 相关报错。

---

## 3. 路线 B：要测出公网，换一台能做 NAT 的机器

私有 IP 完全可以做 SNAT，缺的只是「谁能执行 NAT」。三选一：

### B1. 服务端 VM 用 Windows Server 评估版（最省事）

WinNAT 在 Windows Server 上可用，装完直接：

```powershell
New-NetNat -Name ScholarVPN -InternalIPInterfaceAddressPrefix 10.8.0.0/24
# 卸载：Remove-NetNat -Name ScholarVPN
```

好处：和最终部署环境一致（你本来就打算面向 Windows Server）。
评估版 180 天，够验证。

### B2. 用现成的 Debian VM 当上游路由（不需要 Windows Server）

利用你已有的 Debian 虚拟机做 MASQUERADE，等价于 Linux 版 `start.sh` 的那套：

```bash
# Debian（假设与 Windows VM 同在 VMnet8，IP 192.168.233.131）
sudo sysctl -w net.ipv4.ip_forward=1
sudo iptables -t nat -A POSTROUTING -s 10.8.0.0/24 -o eth0 -j MASQUERADE
sudo iptables -A FORWARD -s 10.8.0.0/24 -j ACCEPT
sudo iptables -A FORWARD -d 10.8.0.0/24 -j ACCEPT
```

Windows VM（服务端）把默认网关改成 Debian：

```powershell
route add 0.0.0.0 mask 0.0.0.0 192.168.233.131
```

然后客户端 `ping 8.8.8.8` 应该通。这条路线顺便验证了「服务端只负责转发、
NAT 由上游负责」的部署形态。

### B3. ICS（最后手段）

Win10/11 家庭版可用，但会把共享网卡强制改成 `192.168.137.1/24` 并自带 DHCP，
与现有 `10.8.0.1` 的 VIP 池冲突。真要用，得把服务端 `-a` 改成 `192.168.137.1`，
属于「为了测试改产品参数」，不推荐。

---

## 4. 常见失败与定位

| 现象 | 原因 | 处理 |
|---|---|---|
| `加载 wintun.dll 失败 err=126` | dll 没和 exe 放一起 | 拷 `third_party/wintun-0.14.1/wintun/bin/amd64/wintun.dll` |
| `WintunCreateAdapter 失败 err=5` | 不是管理员 | 以管理员身份运行 |
| `bind 失败 10048` | 端口被占 | 换端口，或 `netstat -ano \| findstr 51820` |
| 握手通过、`ping 10.8.0.1` 不通 | 客户端 TUN 没拿到 VIP / 路由未生效 | 看客户端日志 `[TUN] 已采用服务端分配的虚拟 IP` |
| `ping 10.8.0.1` 通、`ping 192.168.233.2` 不通 | 服务端未开 IP 转发 | 见路线 B1/B2 |
| `ping 8.8.8.8` 不通但内网通 | 没有 SNAT | 正常，走路线 B |
| 服务端日志刷 `源地址不匹配` | 客户端 TUN 地址与 VIP 不一致 | 断开重连，让客户端重新套用 VIP |

---

## 5. 最小验证清单（贴给验收用）

- [ ] `--no-tun` 模式握手通过（已在主机验证，VM 内复跑一次）
- [ ] VM 内 TUN 创建成功，日志有 `[TUN] 已创建 ... 地址 10.8.0.1/24`
- [ ] 客户端连接后在服务端看到 `身份认证通过`
- [ ] `ping 10.8.0.1` 通
- [ ] `ping <同网段另一台>` 通（需对端加 `10.8.0.0/24` 回程路由）
- [ ] （路线 B）`ping 8.8.8.8` 通，`Get-NetNatSession` / `conntrack` 有映射
- [ ] 断开后 TUN 地址与路由被清理，主机网络恢复正常
