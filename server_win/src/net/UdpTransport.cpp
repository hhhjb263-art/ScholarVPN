#include "net/UdpTransport.h"
#include "auth/Frame.h"
#include "core/Log.h"

#include <mswsock.h>   // SIO_UDP_CONNRESET
#include <ws2tcpip.h>

#include <cstring>

namespace svpn {

namespace {
constexpr unsigned kDefaultRecvDepth = 64;
constexpr size_t kRecvBufSize = 2048;
constexpr int kMaxPendingSends = 8192;
constexpr size_t kSendPoolMax = 4096;
}

UdpTransport::UdpTransport(IocpEngine& engine, SessionTable& table)
    : m_engine(engine), m_table(table)
{
}

UdpTransport::~UdpTransport()
{
    // 只有在 IocpEngine 已经 stop（worker 全部 join）之后才会走到这里，
    // 此时不会再有完成回调触碰 m_recv_ctx 或池里的上下文。
    close_all();
    m_recv_ctx.clear();
    std::lock_guard<std::mutex> lock(m_pool_mu);
    for (IoContext* c : m_pool) {
        delete c;
    }
    m_pool.clear();
}

IoContext* UdpTransport::acquire_send_ctx()
{
    {
        std::lock_guard<std::mutex> lock(m_pool_mu);
        if (!m_pool.empty()) {
            IoContext* c = m_pool.back();
            m_pool.pop_back();
            return c;
        }
    }
    return new IoContext(IoOp::UdpSend);
}

void UdpTransport::release_send_ctx(IoContext* ctx)
{
    if (ctx == nullptr) {
        return;
    }
    // 保留 data 的容量，只清长度：下一次组帧就不用再 malloc
    ctx->session.reset();
    ctx->data.clear();
    ctx->offset = 0;
    ctx->io_error = 0;
    ctx->flags = 0;
    ctx->peer_len = static_cast<int>(sizeof(sockaddr_in));
    {
        std::lock_guard<std::mutex> lock(m_pool_mu);
        if (m_pool.size() < kSendPoolMax) {
            m_pool.push_back(ctx);
            return;
        }
    }
    delete ctx;
}

bool UdpTransport::start(const std::string& ip, uint16_t port, FrameHandler handler,
                         unsigned recv_depth)
{
    if (m_running.load()) {
        return true;
    }
    m_handler = std::move(handler);
    if (recv_depth == 0) {
        recv_depth = kDefaultRecvDepth;
    }

    m_sock = ::WSASocketW(AF_INET, SOCK_DGRAM, IPPROTO_UDP, nullptr, 0, WSA_FLAG_OVERLAPPED);
    if (m_sock == INVALID_SOCKET) {
        LOG_ERR("[UDP] WSASocket 失败: %d", ::WSAGetLastError());
        return false;
    }

    // Windows 的 SO_REUSEADDR 允许抢占，服务端用 EXCLUSIVE 更安全
    BOOL exclusive = TRUE;
    ::setsockopt(m_sock, SOL_SOCKET, SO_EXCLUSIVEADDRUSE,
                 reinterpret_cast<const char*>(&exclusive), sizeof(exclusive));

    int buf = 8 * 1024 * 1024;
    ::setsockopt(m_sock, SOL_SOCKET, SO_RCVBUF, reinterpret_cast<const char*>(&buf), sizeof(buf));
    ::setsockopt(m_sock, SOL_SOCKET, SO_SNDBUF, reinterpret_cast<const char*>(&buf), sizeof(buf));

    // 关键：关掉 ICMP 端口不可达导致的 WSAECONNRESET，否则 UDP 服务端会被"上次发错的包"打断
    DWORD bytes_returned = 0;
    BOOL new_behavior = FALSE;
    ::WSAIoctl(m_sock, SIO_UDP_CONNRESET, &new_behavior, sizeof(new_behavior),
               nullptr, 0, &bytes_returned, nullptr, nullptr);

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    if (ip.empty() || ip == "0.0.0.0") {
        addr.sin_addr.s_addr = htonl(INADDR_ANY);
    } else if (::inet_pton(AF_INET, ip.c_str(), &addr.sin_addr) != 1) {
        LOG_ERR("[UDP] 监听地址非法: %s", ip.c_str());
        close_all();
        return false;
    }

    if (::bind(m_sock, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == SOCKET_ERROR) {
        LOG_ERR("[UDP] bind(%s:%u) 失败: %d", ip.c_str(), port, ::WSAGetLastError());
        close_all();
        return false;
    }

    if (!m_engine.attach(m_sock, kKeyUdp)) {
        close_all();
        return false;
    }

    m_running.store(true);
    m_recv_ctx.reserve(recv_depth);
    for (unsigned i = 0; i < recv_depth; ++i) {
        std::unique_ptr<IoContext> ctx(new IoContext(IoOp::UdpRecv));
        ctx->sock = m_sock;
        ctx->data.resize(kRecvBufSize);
        m_recv_ctx.push_back(std::move(ctx));
    }
    for (auto& c : m_recv_ctx) {
        arm_recv(c.get());
    }

    // 回读实际缓冲：Windows 会按策略钳制，日志里看到真实值才谈得上调优
    int actual_rcv = 0;
    int actual_snd = 0;
    int optlen = static_cast<int>(sizeof(actual_rcv));
    ::getsockopt(m_sock, SOL_SOCKET, SO_RCVBUF, reinterpret_cast<char*>(&actual_rcv), &optlen);
    optlen = static_cast<int>(sizeof(actual_snd));
    ::getsockopt(m_sock, SOL_SOCKET, SO_SNDBUF, reinterpret_cast<char*>(&actual_snd), &optlen);
    LOG_INFO("[UDP] 监听 %s:%u，预投递 %u 个 WSARecvFrom，实际缓冲 收=%dKB 发=%dKB",
             ip.c_str(), port, recv_depth, actual_rcv / 1024, actual_snd / 1024);
    return true;
}

void UdpTransport::arm_recv(IoContext* ctx)
{
    if (!m_running.load() || m_sock == INVALID_SOCKET) {
        return;
    }
    ctx->op = IoOp::UdpRecv;
    ctx->sock = m_sock;
    ctx->peer_len = static_cast<int>(sizeof(sockaddr_in));
    ctx->flags = 0;
    ctx->wsa.buf = reinterpret_cast<char*>(ctx->data.data());
    ctx->wsa.len = static_cast<ULONG>(ctx->data.size());

    DWORD bytes = 0;
    ++m_pending_recv;
    const int rc = ::WSARecvFrom(m_sock, &ctx->wsa, 1, &bytes, &ctx->flags,
                                 reinterpret_cast<sockaddr*>(&ctx->peer), &ctx->peer_len,
                                 &ctx->ov, nullptr);
    if (rc == SOCKET_ERROR) {
        const int err = ::WSAGetLastError();
        if (err != WSA_IO_PENDING) {
            --m_pending_recv;
            LOG_ERR("[UDP] WSARecvFrom 投递失败: %d", err);
        }
    }
}

void UdpTransport::on_complete(IoContext* ctx, DWORD bytes)
{
    if (ctx == nullptr) {
        return;
    }

    if (ctx->op == IoOp::UdpSend) {
        --m_pending_send;
        release_send_ctx(ctx);   // 归池复用，不再 delete
        return;
    }
    if (ctx->op != IoOp::UdpRecv) {
        return;
    }

    --m_pending_recv;

    if (m_running.load() && bytes > 0) {
        TunnelHeader hdr{};
        const uint8_t* payload = nullptr;
        size_t plen = 0;
        if (parse_header(ctx->data.data(), bytes, hdr, payload, plen)) {
            if (hdr.version != kVerUdp) {
                LOG_PKT("[UDP] 版本不匹配: v%u（期望 v%u），丢弃", hdr.version, kVerUdp);
            } else {
                bool rejected = false;
                auto s = m_table.get_or_create_udp(ctx->peer, rejected);
                if (s != nullptr) {
                    s->touch();
                    s->rx_pkts.fetch_add(1);
                    if (m_handler) {
                        m_handler(s, hdr, payload, plen);
                    }
                } else if (rejected) {
                    LOG_PKT("[UDP] 会话表已满，丢弃来自新 peer 的报文");
                }
            }
        }
    }

    // 无论成功失败都重投，保持接收队列深度
    arm_recv(ctx);
}

void UdpTransport::send(const std::shared_ptr<Session>& s, uint8_t type,
                        const uint8_t* data, size_t len)
{
    if (!m_running.load() || s == nullptr || m_sock == INVALID_SOCKET) {
        return;
    }
    const uint32_t seq = s->seq.fetch_add(1);
    if (seq >= kSeqRekeyLimit) {
        LOG_WARN("[UDP] 发送序号达到上限，丢弃并等待重连 (%s)", s->peer_key.c_str());
        return;
    }

    if (m_pending_send.load() > kMaxPendingSends) {
        LOG_PKT("[UDP] 发送上下文积压过多，丢弃 (type=%u)", type);
        return;
    }

    auto* ctx = acquire_send_ctx();
    ctx->op = IoOp::UdpSend;
    ctx->sock = m_sock;
    ctx->session = s;
    ctx->peer = s->peer;

    const bool enc = is_encrypted_type(type) && s->enc_ready.load();
    static const std::vector<uint8_t> kNoKey;
    // 直接组进上下文自带的缓冲：池里的缓冲保留容量，这一步不再分配
    if (!build_frame(enc ? s->key_s2c : kNoKey, enc, kVerUdp,
                     type, data, len, seq, ctx->data)) {
        LOG_WARN("[UDP] 组帧失败 type=%u len=%zu", type, len);
        release_send_ctx(ctx);
        return;
    }
    ctx->wsa.buf = reinterpret_cast<char*>(ctx->data.data());
    ctx->wsa.len = static_cast<ULONG>(ctx->data.size());

    DWORD bytes = 0;
    ++m_pending_send;
    const int rc = ::WSASendTo(m_sock, &ctx->wsa, 1, &bytes, 0,
                               reinterpret_cast<const sockaddr*>(&ctx->peer),
                               static_cast<int>(sizeof(sockaddr_in)),
                               &ctx->ov, nullptr);
    if (rc == SOCKET_ERROR) {
        const int err = ::WSAGetLastError();
        if (err != WSA_IO_PENDING) {
            --m_pending_send;
            LOG_PKT("[UDP] WSASendTo 失败: %d", err);
            release_send_ctx(ctx);
        }
    }
}

void UdpTransport::stop()
{
    if (!m_running.exchange(false)) {
        return;
    }
    // 先关 socket：挂起的接收/发送会以 WSA_OPERATION_ABORTED 完成，
    // 上下文由析构函数在 worker 全部退出后统一释放。
    if (m_sock != INVALID_SOCKET) {
        ::closesocket(m_sock);
        m_sock = INVALID_SOCKET;
    }
}

void UdpTransport::close_all()
{
    if (m_sock != INVALID_SOCKET) {
        ::closesocket(m_sock);
        m_sock = INVALID_SOCKET;
    }
}

} // namespace svpn
