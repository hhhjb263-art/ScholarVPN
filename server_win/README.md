# ScholarVPN 服务端（Windows · IOCP · 图形界面）

基于 `wintun.dll` + **I/O 完成端口** 的 Windows 服务端，UDP/TCP 同端口双栈，
三阶段认证（服务器 Ed25519 签名 → X25519 交换 → 令牌/公钥准入）与 Linux 版逐字段一致。

**双击 `ScholarVPN_Server.exe` 就是完整界面**，不需要命令行、不需要脚本。

![界面](assets/ui.png)

- 基准：ScholarVPN v1.7.3
- 构建：MSVC 14.44 + Win SDK 10.0.19041 + Qt 6.9.1，**已实际编译、链接、运行通过**
- 联调：**UDP / TCP 三阶段认证、注册、登录、同身份互踢 均已端到端验证**

---

## 1. 界面能做什么

| 区域 | 功能 |
|---|---|
| 服务参数 | 隧道网关 / 掩码 / MTU / 最大会话 / 监听地址 / 端口 / 传输方式（UDP+TCP、仅 UDP、仅 TCP）/ 密钥目录 |
| 启动 / 停止 | 一键启停；运行参数会锁住，避免中途改动与运行态不一致 |
| 服务器身份公钥 | 完整 PEM 展示 + **指纹** + 一键复制；未生成时显示密钥目录位置 |
| 注册令牌 | 指定数量批量生成、**自动复制到剪贴板**、列表展示全部可用令牌、复制所选、删除所选 |
| 网络（转发 / NAT） | 一键检查 IP 转发与 NAT 状态、启用转发、配置/移除 NAT；启动后自动体检，缺配置直接弹窗 |
| 日志 | 实时日志（分级着色：信息/警告/错误）、按级别过滤、清空 |
| 状态栏 | 会话数 / 上限、VIP 已用、可用令牌数、已注册设备数 |

参数会保存到 exe 同目录的 `server_win.ini`，下次打开自动带出。

> 令牌是**一次性**的：客户端注册成功后会立即从列表消失、文件里也会被删除。
> 界面生成令牌写的是同一份 `keys/register_tokens.txt`，服务端已运行时**无需重启**即可生效。

---

## 2. 目录结构与模块职责

按职责分 6 组：`core`（骨架）、`net`（IOCP）、`session`（会话）、`auth`（认证）、
`platform`（Windows 集成）、`ui`（界面）。依赖方向是单向的：`ui → core → {net, session, auth} → platform`，
没有反向依赖。

```
server_win/
├─ vpn_server_win.sln / .vcxproj / .filters
├─ src/
│  ├─ main.cpp                     入口：默认 GUI；--console 走控制台
│  ├─ core/                        应用骨架
│  │  ├─ Protocol.h                线协议常量（12 字节头 / 消息类型 / 认证长度）
│  │  ├─ Log.h/.cpp                分级日志 + 向界面推送的旁路（线程安全）
│  │  └─ ServerApp.h/.cpp          装配：init / 帧分发 / TUN 回写 / 超时巡检
│  ├─ net/                         网络层（IOCP）
│  │  ├─ IoContext.h               overlapped 上下文（OVERLAPPED 必须首成员）
│  │  ├─ IocpEngine.h/.cpp         完成端口 + worker 池 + 投递/唤醒
│  │  ├─ Transport.h               帧回调类型与完成键
│  │  ├─ UdpTransport.h/.cpp       预投递 WSARecvFrom + WSASendTo
│  │  └─ TcpTransport.h/.cpp       AcceptEx + 单飞 WSARecv / 合并 WSASend
│  ├─ session/                     会话层
│  │  ├─ Session.h/.cpp            握手态 / 密钥 / 序号 / 重放窗口 / 发送队列
│  │  └─ SessionTable.h/.cpp       会话表 / VIP 池 / per-IP 上限 / 同身份查找
│  ├─ auth/                        认证与准入
│  │  ├─ Frame.h/.cpp              组帧 / 解析 / AES-256-GCM
│  │  ├─ AuthService.h/.cpp        三阶段认证（对齐 server/UDP/UDP.cpp）
│  │  └─ TokenStore.h/.cpp         令牌文件存储（界面与服务端共用）
│  ├─ platform/                    Windows 系统集成
│  │  ├─ WintunDevice.h/.cpp       Wintun 网卡 + 收包线程 + 地址/MTU
│  │  └─ NetConfig.h/.cpp          转发 / NAT 的检测与一键配置
│  └─ ui/                          界面
│     ├─ ServerWindow.h/.cpp       主窗口
│     ├─ moc_ServerWindow.cpp      moc 生成物（工程里配了自动重生成）
│     └─ style.qss                 与客户端同一套配色
├─ tests/
│  ├─ handshake_test.cpp           最小握手客户端（UDP/TCP）
│  └─ VM_TEST_PLAN.md              虚拟机 / 无公网 IP 测试方案
├─ docs/
│  └─ AUDIT.md                     安全与健壮性审计
└─ README.md
```

| 模块 | 职责 | 依赖 |
|---|---|---|
| `core/Protocol.h` | 线协议常量。**改它等于改协议**，客户端必须同步 | 无 |
| `core/Log` | 分级日志；通过 sink 把日志推给任意消费者 | 无 |
| `core/ServerApp` | 装配与总调度：建会话、分发帧、回写 TUN、超时清理 | 其余全部 |
| `net/IocpEngine` | 完成端口、worker、投递与唤醒 | `IoContext` |
| `net/UdpTransport` | 一个 socket 服务全部客户端；预投递 + 重投 | `session/*` |
| `net/TcpTransport` | AcceptEx、流式分帧、发送队列 | `session/*` |
| `session/Session` | 单会话状态：握手阶段、密钥、序号、重放窗口 | `core/Protocol`、crypt |
| `session/SessionTable` | 并发会话表、VIP 池、每 IP 上限、同身份查找 | `Session` |
| `auth/Frame` | 组帧/解析、AES-256-GCM 封装 | `core/Protocol`、crypt |
| `auth/AuthService` | 三阶段认证、令牌校验、VIP 分配 | `SessionTable`、`Frame`、`TokenStore` |
| `auth/TokenStore` | 一次性令牌的文件级存储（跨线程/跨入口共用） | 无 |
| `platform/WintunDevice` | 网卡创建、收包线程、地址与 MTU | 无业务依赖 |
| `platform/NetConfig` | IP 转发 / NAT 的探测与配置 | 无 |
| `ui/ServerWindow` | 界面；**只调 `ServerApp` 的公开接口** | `core/ServerApp` |

**include 约定**：以 `src` 为根写全路径，例如 `#include "core/Log.h"`、`#include "net/IocpEngine.h"`；
同目录内可以写 `#include "Foo.h"`；**不要用 `../`**，否则目录一挪就全崩。

> 共享代码（不复制进本目录，直接编进工程）：`../server/Crypt/crypt.cpp`（密码学）、
> `../third_party/openssl/include/openssl/applink.c`（**必须按 C 编译**，否则 `FILE*` BIO 直接崩）。

## 3. IOCP 骨架

```
              ┌──────────── IocpEngine ────────────┐
  UDP socket ─┤                                     │
  TCP listen ─┤   CreateIoCompletionPort(1 个)      ├─ worker ×N
  TCP conn   ─┤   GetQueuedCompletionStatus(INF)    │   └─ 按 IoContext::op 分发
  Post(唤醒) ─┤                                     │
              └─────────────────────────────────────┘
```

三条约定：

1. **`OVERLAPPED` 必须是 `IoContext` 的第一个成员**，完成端口返回的指针直接
   `reinterpret_cast` 还原；不要用继承（MSVC 下会引入偏移歧义）。
2. **每个挂起的 IO 都持有 `shared_ptr<Session>`**，会话出表时对象不析构，
   避免「回调还没回来，会话已经没了」。
3. **worker 只做分发**，不持有业务锁；解密、验签、发送都在各自模块内完成。

> **TUN 不走 IOCP。** Wintun 是 ring buffer + 事件唤醒，不产生完成事件，
> 因此单独一个读线程；IOCP 只负责 socket。

---

## 4. UDP：监听与收发

**启动**：`WSASocket(WSA_FLAG_OVERLAPPED)` → `SO_EXCLUSIVEADDRUSE` → 8MB 收发缓冲 →
`WSAIoctl(SIO_UDP_CONNRESET, FALSE)`（否则 ICMP 不可达会打断 recv）→ `bind` →
关联完成端口 → **预投递 32 个 `WSARecvFrom`**。

**收**：完成事件 → 校验 12 字节头 → **按 `ip:port` 找/建会话**（UDP 没有连接）→
解密 → 内层分发 → **回调末尾立即重投**，保持接收深度。

**发**：组帧 → `new IoContext` 持有缓冲 → `WSASendTo` → 完成回调里 `delete`。
积压超过 8192 个就丢弃，避免对端不可达时上下文吃内存。

**并发约束**：同一 UDP 会话的多个报文可能被不同 worker 同时取到，
所以握手状态由 `Session::hs_mu` 串行化；数据面只读密钥（建立后不再变）不加锁；
序号推进由 `ReplayWindow` 自己的锁保护。

---

## 5. TCP：监听与收发

**监听**：`bind` → `listen(SOMAXCONN)` → 关联完成端口 →
`WSAIoctl(SIO_GET_EXTENSION_FUNCTION_POINTER, WSAID_ACCEPTEX)` 取 `AcceptEx` 指针 →
**预投递 4 个 AcceptEx**。

**连接到达**：`AcceptEx` 失败 → 关掉空壳 socket 重投；成功 →
`SO_UPDATE_ACCEPT_CONTEXT`（不调 `getpeername` 拿不到对端）→ 关联完成端口 →
`TCP_NODELAY` → 建会话 → **投递唯一一个 `WSARecv`** → 再投一个 AcceptEx。

**收**：单飞 `WSARecv` → 追加到 `Session::rx` → 循环切帧（`12 + payload_len`）→
半包留在 `rx` 等下次。同一连接同一时刻只有一个接收挂起，收包天然有序。

**发**：入 `tx_queue`（上限 2MB）→ `tx_inflight` 为假才发 → 完成回调清标记再取下一帧。
TCP 是字节流，**两个 `WSASend` 并发会把帧交错**，所以必须单飞。

---

## 6. 认证在 IOCP 中的落点

| 阶段 | 帧 | 明文/加密 | 处理 |
|---|---|---|---|
| 1 服务器身份 | `auth_server_hello` | 明文 | `AuthService::on_auth_hello` |
| 2 密钥交换 | `auth_client_hello` | 明文 | `AuthService::on_client_hello` |
| 3 客户端准入 | `identity` | **加密** | `AuthService::on_identity` |
| 结果 | `identity_ok/deny` | **加密** | 回包走 `send_frame` |

`on_frame` 里只有两个明文类型直接进认证层；`identity` 先解密成 `[inner_type][payload]`，
再按 `inner_type == kIdentity` 交给认证层。

**密钥方向**：`derive_directional_session_keys` 返回的 `key_tx/key_rx` 名字有误导性，
它是 `HKDF(info="tx")` / `HKDF(info="rx")` 两路输出，两端约定 **C2S ≡ tx、S2C ≡ rx**。
写反了握手能过、数据全解不开。

认证成功后：一次性令牌换登记 → 同公钥旧会话被踢 → 分配 VIP →
回 `identity_ok`（VIP 网络序 + 前缀字节）。

---

## 7. 关闭顺序（IOCP 最容易出事的地方）

```
停 TUN 读线程 → 关 UDP/TCP socket → 停 worker（join）→ 释放 TUN → WSACleanup
```

必须先让 socket 的完成事件排空，再停 worker；反过来会有挂起的 `OVERLAPPED`
在上下文析构后被访问。界面上点「停止服务端」走的就是这条路径。

---

## 8. 构建与运行

### Visual Studio

打开 `vpn_server_win.sln`，选 `x64` + `Release`，按 F5。

工程里已经配好，**不需要额外步骤**：

- include：`src`、`../server/Crypt`、OpenSSL、Wintun、`$(QtDir)`
- 链接：`Qt6Widgets/Gui/Core` + `Ws2_32 Mswsock Iphlpapi Crypt32 Userenv Shell32 Ole32 Advapi32` + `libcrypto`
- `/utf-8 /Zc:__cplusplus /permissive-`（Qt 6 要求）
- 统一 `/MD`（Qt 发布版库是 `/MD` 编译的，混 `/MDd` 会在 free 处崩）
- 改了 `ServerWindow.h` 自动重跑 moc
- **生成后自动**拷贝 `wintun.dll`、`libcrypto-3-x64.dll`、`style.qss` 并执行 `windeployqt`

Qt 路径默认 `D:\Qt\6.9.1\msvc2022_64`，不一致改 `vpn_server_win.vcxproj` 里的 `QtDir`。

### 输出

```
bin\x64\Release\
├─ ScholarVPN_Server.exe        ← 双击运行（需要管理员权限）
├─ wintun.dll / libcrypto-3-x64.dll
├─ Qt6*.dll / platforms\ / styles\ ...
└─ style.qss
```

> 仓库里 `dist/server_win/` 有一份已构建好的完整目录，可直接双击试用。

### 运行

1. 右键 **以管理员身份运行**（建网卡、改路由需要）；
2. 核对隧道网关 `10.8.0.1`、端口 `51820`、传输 `UDP + TCP`；
3. 点「启动服务端」，状态变为「● 运行中」；
4. 在「注册令牌」生成一个，复制；
5. 在「服务器身份公钥」复制公钥；
6. 客户端添加服务器：填 IP / 端口 / RegisterToken / 服务器公钥，连接。

### 连上了但打不开网页？

**这是预期行为，不是 bug。** 隧道通了只说明控制面正常；流量要真正出去，还需要两件事：

| 缺什么 | 现象 | 补法 |
|---|---|---|
| IP 转发 | 客户端能 ping 通 `10.8.0.1`，其它都不通 | 界面「网络」→「启用转发」 |
| NAT（SNAT） | 能 ping 通同网段，但打不开网页 | 界面「网络」→「配置 NAT」 |

界面在服务启动后会自动体检一次，缺哪项直接弹窗；也可以随时点「检查」看状态。

> `配置 NAT` 依赖 WinNAT，**只有 Windows Server 提供**。客户机系统会提示不可用，
> 此时要么换 Windows Server，要么让上游设备（路由器 / 另一台 Linux）做 NAT。

无界面调试：

```
ScholarVPN_Server.exe --console -a 10.8.0.1 -p 51820 --transport both
ScholarVPN_Server.exe --console --no-tun -p 51899      # 只验证握手，不建网卡
```

---

## 9. 已验证 / 未验证

**已实测**

- Release 编译、链接（MSVC 14.44 + Win SDK 10.0.19041，零错误）
- 界面启动、布局渲染（`docs/ui.png` 由 `--screenshot` 生成）
- 公钥展示 + 指纹（`478cb9ea…b9598`）、令牌列表读取
- 无界面模式：UDP 注册 → `VIP 10.8.0.57/24`；TCP 注册 → `10.8.0.6/24`；
  登录模式 → `10.8.0.185/24`；同身份互踢；令牌一次性消耗
- 导出目录独立运行（Qt 依赖完整）

**未验证 / 未实现**

- **Wintun 数据面**：需要管理员 + 驱动，本机未提权验证
- **NAT / 转发**：Windows 客户机无 WinNAT；VM 方案见 `tests/VM_TEST_PLAN.md`
- **心跳超时清理**：代码已写（1s 扫描 / 30s 超时），未做长跑验证
- **ServerAdmin 控制面**：未移植（Linux 版是 epoll，独立排期）
- **性能**：未压测；TCP 单飞 + 4KB 读是保守配置

---

## 9.5 网速优化（这一版做了什么）

数据面每包都要走的路径上，原来有两笔固定开销，已经处理：

| 改动 | 位置 | 收益 |
|---|---|---|
| 会话查表去掉每包字符串 | `SessionTable::get_or_create_udp` | 原来每个 UDP 包都 `inet_ntop` + `std::to_string` + 拼接 + 堆分配一个 key；改成 `uint64`（IP<<16\|端口），只分配 0 次 |
| 表锁 `mutex` → `shared_mutex` + 双检 | 同上 / `by_vip` | 已存在的会话只取共享锁，多 worker 可并行查表；建会话才独占 |
| TCP 接收缓冲 4KB → 32KB | `TcpTransport` `kRecvBufSize` | 完成事件次数降到 1/8，高 pps 下少大量系统调用 |
| TCP 发送合并 | `TcpTransport::pump_send` | 原来每帧一次 `WSASend`，现在一次最多 64KB；TCP/IP 头与完成事件成本从"每帧"变成"每批" |
| 界面实时速率 | 顶部「下行 / 上行」 | 优化有没有用，得能看见数字 |

**第二轮（并发/吞吐二轮优化）**

| 改动 | 位置 | 为什么 |
|---|---|---|
| UDP 发送上下文池 | `net/UdpTransport` | 每包 `new`/`delete` 会打 Windows 的**堆锁**，16 个 worker 一起抢比表锁还贵 |
| 组帧直接写进池里的缓冲 | 同上 | 池保留 `vector` 容量，`build_frame` 不再每包 malloc |
| 收包明文缓冲改 `thread_local` | `core/ServerApp::on_frame` | 每个数据包都建一个 `vector`，同一条热路径上的第二笔堆开销 |
| 预投递 32 → 64 | `net/UdpTransport` | 原来 `ServerApp` 把深度写死成 32，默认值形同虚设 |
| socket 缓冲回读日志 | 同上 | Windows 会钳制 `SO_RCVBUF`，日志里看到真实值才谈得上调优 |
| `max_clients` 收敛到 VIP 池容量 | `core/ServerApp` | 配 300 个但 `/24` 只有 253 个 VIP，第 254 个必然被拒；现在启动就收敛并告警 |
| STAT 增加数据帧与帧/秒 | `core/ServerApp` | 压测和线上排障都要一个吞吐数字 |

**并发量怎么往上提**：不是改 `max_clients`，是换网段。`/24` 最多 253 个 VIP，
要更多就把隧道网关改成 `/20`（约 4093 个）或 `/16`，端口号/客户端都不用动。

**没做的**（有意为之）：
- **会话表分片**：已经用 `shared_mutex` 让查表并行，分片的收益小于去掉堆分配，
  却要引入多把锁的顺序约束（死锁风险）；
- **TUN 多线程 / RIO**：Wintun 是单队列，RIO 的复杂度在真实带宽没打满之前不值得。

### 怎么量

1. 界面顶部会实时显示「下行 / 上行」；
2. 更准的办法：客户端经隧道跑 `iperf3 -c <目标> -t 10`；
3. 对比时固定变量：同一个节点、同一时段、同一种传输（UDP/TCP）。

### 移动网络请优先用 TCP

如果客户端在 4G/5G 上（比如 `223.104.x.x` 这种），UDP 很容易被运营商 QoS：
握手能过、数据面掉速或直接不通。这不是服务端的问题，换 TCP 传输通常立刻好转。
界面上把「传输」设为 `UDP + TCP`，客户端那条服务器切到 TCP 即可。

## 9.8 生成安装包

前置：`dist/server_win/` 是最新的完整运行目录（exe + Qt + wintun + libcrypto + style.qss）。

```bat
"D://Program Files (x86)//Inno Setup 6//ISCC.exe" server_win\ScholarVPN_Server.iss
```

输出 `dist/ScholarVPN_Server_Setup_<版本>.exe`（lzma2，约 34 MB，其中 24 MB 是 VC++ 运行库）。

**安装包做的事**

| 内容 | 说明 |
|---|---|
| 程序 + 全部运行库 | 目标机不用装 Qt / VC 运行库 / OpenSSL |
| `%ProgramData%\ScholarVPN\Server\keys` | 密钥与令牌表，`uninsneveruninstall`（卸载不删） |
| 收紧密钥目录 ACL | `icacls /inheritance:r`，只留 SYSTEM + Administrators（私钥不能被普通用户读） |
| 预写 `server_win.ini` | `keys_dir` 指向 ProgramData，避免程序往 Program Files 写数据 |
| 防火墙放行 51820 | UDP/TCP，安装时可勾选；卸载时自动删除 |
| **VC++ 2015-2022 x64 运行库** | 打包装入，**仅当目标机缺装时**才静默安装（`/install /quiet /norestart`）；装完即从临时目录删除 |

**刻意不做**

- **不自动开 IP 转发 / NAT**：WinNAT 只有 Windows Server 提供，客户机系统要走上游 NAT，
  装完请点界面「网络」→「检查」。
- **不注册开机自启**：当前是带界面的程序，需要管理员会话与桌面。

**版本号**：`ScholarVPN_Server.iss` 顶部的 `MyAppVersion` 要与客户端的 `src/version.h` 手工对齐
（服务端工程自己没有版本头文件，靠这个 define 统一）。

**VC++ 运行库来源**：`third_party/vcredist/vc_redist.x64.exe`（24.4 MB，
拷自 VS 的 `VC\Redist\MSVC\14.44.35112\`）。换 VS 版本时同步替换即可；
检测点在 `HKLM\SOFTWARE\Microsoft\VisualStudio\14.0\VC\Runtimes\x64` 的 `Installed=1`。

## 10. 踩过的坑（别再踩）

| 坑 | 表现 | 处理 |
|---|---|---|
| `key_tx/key_rx` 当成发送/接收方向 | 握手成功、数据全解不开 | 约定 C2S≡tx、S2C≡rx，两端一致 |
| 缺 `applink.c` | `no OPENSSL_Applink`，生成密钥时崩 | 工程里已按 C 编译链接 |
| 缺 `/permissive-` | Qt 头文件 C2968 递归别名 / static_assert | 工程已开 `ConformanceMode` |
| `/MD` 与 `/MDd` 混用 | 在 `free` 处崩 | 两个配置统一 `/MD` |
| `SOCKET` 塞进 `int` | 随机 `WSAENOTSOCK` | 全篇 `sock_t` |
| 回调里 `delete` 会话 | 偶发 use-after-free | 上下文持 `shared_ptr`，出表不析构 |
