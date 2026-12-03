#include "core/ServerApp.h"
#include "auth/Frame.h"
#include "core/Log.h"

#include <ws2tcpip.h>

#include <algorithm>
#include <chrono>
#include <cstring>

namespace svpn {

namespace {

uint32_t ip_to_host(const std::string& ip)
{
    in_addr a{};
    if (::inet_pton(AF_INET, ip.c_str(), &a) != 1) {
        return 0x0A080001u;   // 10.8.0.1
    }
    return ntohl(a.s_addr);
}

bool is_ipv4(const uint8_t* pkt, size_t len)
{
    return pkt != nullptr && len >= 20 && ((pkt[0] >> 4) == 4);
}

// VIP 池可用地址数：去掉网络地址、网关、广播地址。
// max_clients 超过它就是"配了也用不上"，第 N 个用户会卡在 allocate_vip 失败。
size_t vip_capacity(int prefix)
{
    if (prefix <= 0 || prefix >= 31) {
        return 1;
    }
    const size_t total = size_t(1) << (32 - prefix);
    return total > 3 ? total - 3 : 1;
}

} // namespace

ServerApp::ServerApp(const ServerConfig& cfg)
    : m_cfg(cfg),
      m_table(ip_to_host(cfg.tun_ip), cfg.tun_prefix,
              std::min(cfg.max_clients, vip_capacity(cfg.tun_prefix)))
{
    // 同步回配置，UI 与日志里看到的是实际生效值
    const size_t cap = vip_capacity(cfg.tun_prefix);
    if (m_cfg.max_clients > cap) {
        LOG_WARN("[APP] max_clients=%zu 超过 VIP 池容量（/%d 最多 %zu 个），已收敛为 %zu",
                 m_cfg.max_clients, m_cfg.tun_prefix, cap, cap);
        m_cfg.max_clients = cap;
    }
}

ServerApp::~ServerApp()
{
    shutdown();
}

bool ServerApp::init()
{
    WSADATA wsa{};
    if (::WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        LOG_ERR("[APP] WSAStartup 失败: %d", ::WSAGetLastError());
        return false;
    }

    m_auth = std::make_unique<AuthService>(m_table, m_cfg.tun_prefix);
    if (!m_auth->init(m_cfg.keys_dir)) {
        return false;
    }

    if (!m_engine.start(m_cfg.workers, [this](IoContext* ctx, DWORD bytes, ULONG_PTR) {
            if (ctx == nullptr) {
                return;
            }
            switch (ctx->op) {
            case IoOp::UdpRecv:
            case IoOp::UdpSend:
                if (m_udp) m_udp->on_complete(ctx, bytes);
                break;
            case IoOp::TcpAccept:
            case IoOp::TcpRecv:
            case IoOp::TcpSend:
                if (m_tcp) m_tcp->on_complete(ctx, bytes);
                break;
            default:
                break;
            }
        })) {
        return false;
    }

    m_udp = std::make_unique<UdpTransport>(m_engine, m_table);
    m_tcp = std::make_unique<TcpTransport>(m_engine, m_table);

    FrameHandler handler = [this](const std::shared_ptr<Session>& s, const TunnelHeader& h,
                                  const uint8_t* p, size_t n) {
        on_frame(s, h, p, n);
    };

    if (m_cfg.transport != "tcp") {
        // 传 0 表示用 UdpTransport 里的默认深度（64）。这里写死 32 会让默认值形同虚设。
        if (!m_udp->start(m_cfg.listen_ip, m_cfg.port, handler, 0)) {
            return false;
        }
    }
    if (m_cfg.transport != "udp") {
        if (!m_tcp->start(m_cfg.listen_ip, m_cfg.port, handler, 4)) {
            return false;
        }
    }

    if (!m_cfg.no_tun) {
        if (!m_tun.open(m_cfg.tun_name, m_cfg.tun_ip, m_cfg.tun_prefix, m_cfg.tun_mtu)) {
            return false;
        }
        m_tun.start_reader([this](const uint8_t* p, size_t n) { on_tun_packet(p, n); });
    } else {
        LOG_WARN("[APP] --no-tun 模式：只验证握手与鉴权，不转发 IP 包");
    }

    m_running.store(true);
    m_timer = std::thread(&ServerApp::timer_loop, this);
    LOG_INFO("[APP] 服务端就绪：listen=%s:%u transport=%s keys=%s",
             m_cfg.listen_ip.c_str(), m_cfg.port, m_cfg.transport.c_str(), m_cfg.keys_dir.c_str());
    return true;
}

void ServerApp::on_frame(const std::shared_ptr<Session>& s, const TunnelHeader& hdr,
                         const uint8_t* payload, size_t payload_len)
{
    const uint8_t type = hdr.type;
    const AuthService::SendFn send = [this](const std::shared_ptr<Session>& ss, uint8_t t,
                                            const uint8_t* d, size_t n) {
        send_frame(ss, t, d, n);
    };

    // 明文帧：只有两个握手请求
    if (type == kAuthHello || type == kAuthClientHello) {
        m_auth->handle(s, type, payload, payload_len, send);
        return;
    }

    if (!is_encrypted_type(type)) {
        LOG_PKT("[APP] 丢弃非预期明文帧 type=%u", type);
        return;
    }
    if (!s->enc_ready.load()) {
        ++m_bad_frames;
        return;
    }

    // 解密：AAD 是隧道头，密钥是 c2s。
    // 明文缓冲按线程复用：每包一个 vector 会让 Windows 的堆锁变成瓶颈，
    // 而这条路径是每个数据包的必经之路。
    thread_local std::vector<uint8_t> t_plain;
    std::vector<uint8_t>& plain = t_plain;
    if (!open_encrypted(s->key_c2s, hdr, payload, payload_len, plain)) {
        const uint64_t n = m_bad_frames.fetch_add(1);
        if (n < 3) {
            LOG_WARN("[APP] 密文帧认证失败（密钥不匹配或帧被篡改），丢弃 (%s)",
                     s->peer_key.c_str());
        }
        return;
    }
    if (plain.empty()) {
        return;
    }

    // 只在解密成功之后推进重放窗口：伪造包不能挤掉真包
    const uint32_t seq = ntohl(hdr.sequence);
    if (!s->replay.accept(seq)) {
        return;
    }

    const uint8_t inner = plain[0];
    const uint8_t* data = plain.data() + 1;
    const size_t n = plain.size() - 1;

    switch (inner) {
    case kData:
        m_data_frames.fetch_add(1, std::memory_order_relaxed);
        on_data(s, data, n);
        break;
    case kHeart:
        send_frame(s, kHeartResponse, nullptr, 0);
        break;
    case kHeartResponse:
        break;
    case kDisconnect:
        drop_session(s, "客户端主动断开");
        break;
    case kIdentity:
        m_auth->handle(s, kIdentity, data, n, send);
        break;
    default:
        LOG_PKT("[APP] 未知内层类型 %u", inner);
        break;
    }
}

void ServerApp::on_data(const std::shared_ptr<Session>& s, const uint8_t* pkt, size_t len)
{
    if (!s->authed.load()) {
        ++m_src_rejects;
        return;
    }
    if (!is_ipv4(pkt, len)) {
        return;   // 只支持 IPv4，IPv6 直接丢
    }
    // 源地址必须等于分配的 VIP，防止伪造他人地址
    uint32_t src = 0;
    std::memcpy(&src, pkt + 12, 4);
    if (ntohl(src) != s->vip) {
        const uint64_t n = m_src_rejects.fetch_add(1);
        if (n < 3) {
            LOG_WARN("[APP] 源地址不匹配（期望 VIP=%u），丢弃 (%s)", s->vip, s->peer_key.c_str());
        }
        return;
    }
    if (m_cfg.no_tun) {
        return;
    }
    if (m_tun.write_packet(pkt, len)) {
        m_ul_bytes.fetch_add(len, std::memory_order_relaxed);
    }
}

void ServerApp::on_tun_packet(const uint8_t* pkt, size_t len)
{
    if (!is_ipv4(pkt, len)) {
        return;
    }
    uint32_t dst = 0;
    std::memcpy(&dst, pkt + 16, 4);

    auto s = m_table.by_vip(ntohl(dst));
    if (s == nullptr || !s->authed.load()) {
        return;
    }
    send_frame(s, kData, pkt, len);
    m_dl_bytes.fetch_add(len, std::memory_order_relaxed);
}

void ServerApp::send_frame(const std::shared_ptr<Session>& s, uint8_t type,
                           const uint8_t* data, size_t len)
{
    if (s == nullptr) {
        return;
    }
    if (s->is_tcp) {
        if (m_tcp) m_tcp->send(s, type, data, len);
    } else {
        if (m_udp) m_udp->send(s, type, data, len);
    }
}

void ServerApp::drop_session(const std::shared_ptr<Session>& s, const char* why)
{
    if (s == nullptr) {
        return;
    }
    if (s->closed.exchange(true)) {
        return;
    }
    LOG_INFO("[APP] 清理会话 %s：%s", s->peer_key.c_str(), why ? why : "-");
    const SOCKET sk = s->sock.exchange(INVALID_SOCKET);
    if (sk != INVALID_SOCKET) {
        ::shutdown(sk, SD_BOTH);
        ::closesocket(sk);
    }
    m_table.remove(s->id);
}

void ServerApp::timer_loop()
{
    int tick = 0;
    while (m_running.load()) {
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
        if (!m_running.load()) {
            break;
        }
        if (++tick % 5 != 0) {
            continue;   // 每 1s 做一次超时扫描
        }
        const int64_t now = now_ms();
        for (auto& s : m_table.snapshot()) {
            if (!s->authed.load()) {
                if (now - s->created_ms.load() <= static_cast<int64_t>(kHandshakeTimeoutMs)) {
                    continue;
                }
                // 分阶段给出可操作的死因，而不是一句"握手超时"
                const int stage = s->hs_stage.load();
                if (stage == kStageHello) {
                    const std::string fp = m_auth ? m_auth->fingerprint() : std::string();
                    LOG_WARN("[AUTH] %s 已回复 ServerHello，但始终没收到 auth_client_hello —— "
                             "客户端很可能验签失败后主动放弃。"
                             "服务端公钥指纹 %s，请与客户端日志里"
                             "「客户端验签用的服务器公钥指纹」比对；"
                             "不一致就把服务端公钥填进该服务器的「服务器公钥」字段。",
                             s->peer_key.c_str(), fp.empty() ? "-" : fp.c_str());
                } else if (stage >= kStageKeys) {
                    LOG_WARN("[AUTH] %s 已完成密钥交换但未提交身份（identity），"
                             "检查客户端的 RegisterToken 是否为空、或身份报文是否被拦",
                             s->peer_key.c_str());
                } else {
                    LOG_WARN("[AUTH] %s 只发过 auth_hello，未收到 ServerHello 的回执，"
                             "可能 ServerHello 在回程被丢（运营商 QoS / NAT 超时）",
                             s->peer_key.c_str());
                }
                drop_session(s, "握手超时");
            } else if (now - s->last_rx_ms.load() > static_cast<int64_t>(kHeartbeatTimeoutMs)) {
                drop_session(s, "心跳超时");
            }
        }
        if (tick % 150 == 0) {
            static uint64_t last_frames = 0;
            static int64_t last_ms_stat = 0;
            const uint64_t frames = m_data_frames.load(std::memory_order_relaxed);
            double pps = 0.0;
            if (last_ms_stat != 0 && now > last_ms_stat) {
                pps = static_cast<double>(frames - last_frames) * 1000.0 /
                      static_cast<double>(now - last_ms_stat);
            }
            last_frames = frames;
            last_ms_stat = now;
            LOG_INFO("[STAT] 会话 %zu/%zu，VIP %zu，数据帧 %llu（%.0f 帧/秒），"
                     "坏帧 %llu，源地址拒绝 %llu",
                     m_table.size(), m_table.max_sessions(), m_table.vip_used(),
                     static_cast<unsigned long long>(frames), pps,
                     static_cast<unsigned long long>(m_bad_frames.load()),
                     static_cast<unsigned long long>(m_src_rejects.load()));
        }
    }
}

void ServerApp::wait()
{
    while (m_running.load()) {
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
}

void ServerApp::request_stop()
{
    m_running.store(false);
}

void ServerApp::shutdown()
{
    if (m_shutdown_done.exchange(true)) {
        return;   // 幂等：析构与显式调用只生效一次
    }
    m_running.store(false);
    if (m_timer.joinable()) {
        m_timer.join();
    }

    // 1) 停 TUN 读线程，避免关闭过程中还在往 socket 写
    m_tun.stop_reader();
    // 2) 关 socket：挂起的 IO 会以 aborted 完成
    if (m_udp) m_udp->stop();
    if (m_tcp) m_tcp->stop();
    // 3) 停 worker：此后不再有任何完成回调
    m_engine.stop();
    // 4) 释放 TUN 与阶段资源
    m_tun.close();
    ::WSACleanup();
    LOG_INFO("[APP] 已停止");
}

} // namespace svpn
