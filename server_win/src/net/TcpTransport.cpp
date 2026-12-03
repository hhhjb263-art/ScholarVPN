#include "net/TcpTransport.h"
#include "auth/Frame.h"
#include "core/Log.h"

#include <mswsock.h>
#include <ws2tcpip.h>

#include <cstring>

namespace svpn {

namespace {
constexpr size_t kRecvBufSize = 32 * 1024;   // 一次多读，减少完成事件次数
constexpr size_t kMaxSendBatch = 64 * 1024;   // 单次 WSASend 最多合并的字节数
constexpr size_t kMaxRxBuffer = 1u << 20;   // 单连接收流缓冲上限 1MB
}

TcpTransport::TcpTransport(IocpEngine& engine, SessionTable& table)
    : m_engine(engine), m_table(table)
{
}

TcpTransport::~TcpTransport()
{
    stop();
}

bool TcpTransport::start(const std::string& ip, uint16_t port, FrameHandler handler,
                         unsigned accept_depth)
{
    if (m_running.load()) {
        return true;
    }
    m_handler = std::move(handler);

    m_listen = ::WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, nullptr, 0, WSA_FLAG_OVERLAPPED);
    if (m_listen == INVALID_SOCKET) {
        LOG_ERR("[TCP] WSASocket 失败: %d", ::WSAGetLastError());
        return false;
    }

    BOOL exclusive = TRUE;
    ::setsockopt(m_listen, SOL_SOCKET, SO_EXCLUSIVEADDRUSE,
                 reinterpret_cast<const char*>(&exclusive), sizeof(exclusive));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    if (ip.empty() || ip == "0.0.0.0") {
        addr.sin_addr.s_addr = htonl(INADDR_ANY);
    } else if (::inet_pton(AF_INET, ip.c_str(), &addr.sin_addr) != 1) {
        LOG_ERR("[TCP] 监听地址非法: %s", ip.c_str());
        stop();
        return false;
    }

    if (::bind(m_listen, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == SOCKET_ERROR) {
        LOG_ERR("[TCP] bind(%s:%u) 失败: %d", ip.c_str(), port, ::WSAGetLastError());
        stop();
        return false;
    }
    if (::listen(m_listen, SOMAXCONN) == SOCKET_ERROR) {
        LOG_ERR("[TCP] listen 失败: %d", ::WSAGetLastError());
        stop();
        return false;
    }
    if (!m_engine.attach(m_listen, kKeyTcpListen)) {
        stop();
        return false;
    }
    if (!load_accept_ex()) {
        stop();
        return false;
    }

    m_running.store(true);
    for (unsigned i = 0; i < (accept_depth == 0 ? 4u : accept_depth); ++i) {
        arm_accept();
    }
    LOG_INFO("[TCP] 监听 %s:%u（AcceptEx 预投递 %u）", ip.c_str(), port,
             accept_depth == 0 ? 4u : accept_depth);
    return true;
}

bool TcpTransport::load_accept_ex()
{
    GUID guid = WSAID_ACCEPTEX;
    DWORD bytes = 0;
    const int rc = ::WSAIoctl(m_listen, SIO_GET_EXTENSION_FUNCTION_POINTER,
                              &guid, sizeof(guid),
                              &m_accept_ex, sizeof(m_accept_ex),
                              &bytes, nullptr, nullptr);
    if (rc == SOCKET_ERROR || m_accept_ex == nullptr) {
        LOG_ERR("[TCP] 取 AcceptEx 指针失败: %d", ::WSAGetLastError());
        return false;
    }
    return true;
}

void TcpTransport::arm_accept()
{
    if (!m_running.load() || m_listen == INVALID_SOCKET) {
        return;
    }

    // AcceptEx 要求先创建一个"空壳"客户端 socket，成功后由它承载连接
    const SOCKET client = ::WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, nullptr, 0,
                                       WSA_FLAG_OVERLAPPED);
    if (client == INVALID_SOCKET) {
        LOG_WARN("[TCP] 创建接受 socket 失败: %d", ::WSAGetLastError());
        return;
    }

    auto* ctx = new IoContext(IoOp::TcpAccept);
    ctx->sock = client;
    const DWORD addr_len = static_cast<DWORD>(sizeof(sockaddr_in) + 16);
    ctx->aux.resize(addr_len * 2);

    DWORD bytes = 0;
    ++m_pending_accept;
    const BOOL ok = m_accept_ex(m_listen, client, ctx->aux.data(), 0,
                                addr_len, addr_len, &bytes, &ctx->ov);
    if (!ok) {
        const DWORD err = ::WSAGetLastError();
        if (err != ERROR_IO_PENDING) {
            --m_pending_accept;
            ::closesocket(client);
            delete ctx;
            LOG_WARN("[TCP] AcceptEx 投递失败: %lu", err);
        }
    }
}

void TcpTransport::on_accept(IoContext* ctx, DWORD bytes)
{
    (void)bytes;
    --m_pending_accept;

    const SOCKET client = ctx->sock;
    const DWORD err = ctx->io_error;
    delete ctx;

    if (!m_running.load() || err != 0) {
        if (client != INVALID_SOCKET) {
            ::closesocket(client);
        }
        if (m_running.load()) {
            arm_accept();
        }
        return;
    }

    // 必须调用，否则 getsockname/getpeername 在部分系统上拿不到地址
    if (::setsockopt(client, SOL_SOCKET, SO_UPDATE_ACCEPT_CONTEXT,
                     reinterpret_cast<const char*>(&m_listen), sizeof(m_listen)) == SOCKET_ERROR) {
        LOG_WARN("[TCP] SO_UPDATE_ACCEPT_CONTEXT 失败: %d", ::WSAGetLastError());
        ::closesocket(client);
        arm_accept();
        return;
    }

    sockaddr_in peer{};
    int peer_len = static_cast<int>(sizeof(peer));
    if (::getpeername(client, reinterpret_cast<sockaddr*>(&peer), &peer_len) == SOCKET_ERROR) {
        LOG_WARN("[TCP] getpeername 失败: %d", ::WSAGetLastError());
        ::closesocket(client);
        arm_accept();
        return;
    }

    if (!m_engine.attach(client, kKeyTcpConn)) {
        ::closesocket(client);
        arm_accept();
        return;
    }

    // 关闭 Nagle：隧道内已经是完整帧，再攒包只会加延迟
    BOOL nodelay = TRUE;
    ::setsockopt(client, IPPROTO_TCP, TCP_NODELAY,
                 reinterpret_cast<const char*>(&nodelay), sizeof(nodelay));

    auto s = m_table.add_tcp(peer, client);
    if (s == nullptr) {
        LOG_WARN("[TCP] 会话表已满，拒绝新连接");
        ::closesocket(client);
        arm_accept();
        return;
    }

    arm_recv(s);
    arm_accept();   // 始终保持 accept 队列深度
}

void TcpTransport::arm_recv(const std::shared_ptr<Session>& s)
{
    if (s == nullptr || !m_running.load() || s->closed.load()) {
        return;
    }
    const SOCKET sk = s->sock.load();
    if (sk == INVALID_SOCKET) {
        return;
    }

    auto* ctx = new IoContext(IoOp::TcpRecv);
    ctx->session = s;
    ctx->sock = sk;
    ctx->data.resize(kRecvBufSize);
    ctx->wsa.buf = reinterpret_cast<char*>(ctx->data.data());
    ctx->wsa.len = static_cast<ULONG>(ctx->data.size());
    ctx->flags = 0;

    DWORD bytes = 0;
    const int rc = ::WSARecv(sk, &ctx->wsa, 1, &bytes, &ctx->flags, &ctx->ov, nullptr);
    if (rc == SOCKET_ERROR) {
        const int err = ::WSAGetLastError();
        if (err != WSA_IO_PENDING) {
            delete ctx;
            drop_session(s, "WSARecv 投递失败");
        }
    }
}

void TcpTransport::on_recv(IoContext* ctx, DWORD bytes)
{
    auto s = ctx->session;
    const DWORD err = ctx->io_error;
    if (s == nullptr) {
        delete ctx;
        return;
    }
    if (err != 0 || bytes == 0) {
        delete ctx;
        drop_session(s, err != 0 ? "连接异常" : "对端关闭");
        return;
    }

    s->touch();
    s->rx_pkts.fetch_add(1);
    s->rx.insert(s->rx.end(), ctx->data.data(), ctx->data.data() + bytes);
    delete ctx;

    if (s->rx.size() > kMaxRxBuffer) {
        drop_session(s, "收流缓冲超限");
        return;
    }

    // 流式分帧：可能一次完成里有多帧，也可能只有半帧
    size_t off = 0;
    while (s->rx.size() - off >= kHeaderLen) {
        TunnelHeader hdr{};
        const uint8_t* payload = nullptr;
        size_t plen = 0;
        if (!parse_header(s->rx.data() + off, s->rx.size() - off, hdr, payload, plen)) {
            TunnelHeader probe{};
            std::memcpy(&probe, s->rx.data() + off, kHeaderLen);
            if (probe.magic != kMagic) {
                drop_session(s, "帧头 magic 非法");
                return;
            }
            break;   // 半包，等下一次接收
        }
        if (hdr.version != kVerTcp) {
            drop_session(s, "协议版本不匹配");
            return;
        }
        if (m_handler) {
            m_handler(s, hdr, payload, plen);
        }
        if (s->closed.load()) {
            return;
        }
        off += kHeaderLen + plen;
    }
    if (off > 0) {
        s->rx.erase(s->rx.begin(), s->rx.begin() + static_cast<std::ptrdiff_t>(off));
    }

    arm_recv(s);
}

void TcpTransport::send(const std::shared_ptr<Session>& s, uint8_t type,
                        const uint8_t* data, size_t len)
{
    if (!m_running.load() || s == nullptr || s->closed.load()) {
        return;
    }
    const uint32_t seq = s->seq.fetch_add(1);
    if (seq >= kSeqRekeyLimit) {
        drop_session(s, "发送序号达到上限");
        return;
    }

    const bool enc = is_encrypted_type(type) && s->enc_ready.load();
    static const std::vector<uint8_t> kNoKey;
    std::vector<uint8_t> frame;
    if (!build_frame(enc ? s->key_s2c : kNoKey, enc, kVerTcp, type, data, len, seq, frame)) {
        LOG_WARN("[TCP] 组帧失败 type=%u len=%zu", type, len);
        return;
    }

    {
        std::lock_guard<std::mutex> lock(s->tx_mu);
        if (s->tx_bytes + frame.size() > Session::kMaxTxBytes) {
            LOG_WARN("[TCP] 发送队列已满，丢弃 type=%u (%s)", type, s->peer_key.c_str());
            return;
        }
        s->tx_bytes += frame.size();
        s->tx_queue.push_back(std::move(frame));
    }
    pump_send(s);
}

void TcpTransport::pump_send(const std::shared_ptr<Session>& s)
{
    if (s == nullptr) {
        return;
    }
    std::lock_guard<std::mutex> lock(s->tx_mu);
    if (s->tx_inflight.load() || s->tx_queue.empty() || s->closed.load()) {
        return;
    }
    const SOCKET sk = s->sock.load();
    if (sk == INVALID_SOCKET) {
        return;
    }

    auto* ctx = new IoContext(IoOp::TcpSend);
    ctx->session = s;
    ctx->sock = sk;

    // 合并发送：一次 WSASend 把队列里的整帧尽可能多地打出去。
    // 每帧单独发等于把 TCP/IP 头 + 完成事件 + 系统调用的成本乘以帧数，
    // 高 pps 下这是最大的一笔浪费。帧在流里本来就首尾相接，合并不会破坏边界。
    auto& batch = ctx->data;
    batch.reserve(kMaxSendBatch);
    while (!s->tx_queue.empty()) {
        const auto& front = s->tx_queue.front();
        if (!batch.empty() && batch.size() + front.size() > kMaxSendBatch) {
            break;
        }
        batch.insert(batch.end(), front.begin(), front.end());
        s->tx_bytes -= front.size();
        s->tx_queue.pop_front();
    }
    if (batch.empty()) {
        s->tx_inflight.store(false);
        delete ctx;
        return;
    }
    ctx->wsa.buf = reinterpret_cast<char*>(batch.data());
    ctx->wsa.len = static_cast<ULONG>(batch.size());
    s->tx_inflight.store(true);

    DWORD bytes = 0;
    const int rc = ::WSASend(sk, &ctx->wsa, 1, &bytes, 0, &ctx->ov, nullptr);
    if (rc == SOCKET_ERROR) {
        const int err = ::WSAGetLastError();
        if (err != WSA_IO_PENDING) {
            s->tx_inflight.store(false);
            delete ctx;
            // 已在 tx_mu 内，不能回调 drop_session（会再进锁）——就地标记并关闭
            s->closed.store(true);
            const SOCKET dead = s->sock.exchange(INVALID_SOCKET);
            if (dead != INVALID_SOCKET) {
                ::shutdown(dead, SD_BOTH);
                ::closesocket(dead);
            }
            LOG_WARN("[TCP] WSASend 失败: %d (%s)", err, s->peer_key.c_str());
        }
    }
}

void TcpTransport::drop_session(const std::shared_ptr<Session>& s, const char* why)
{
    if (s == nullptr) {
        return;
    }
    if (s->closed.exchange(true)) {
        return;   // 已经处理过，避免重复 close
    }
    LOG_INFO("[TCP] 断开 %s: %s", s->peer_key.c_str(), why ? why : "-");
    const SOCKET sk = s->sock.exchange(INVALID_SOCKET);
    if (sk != INVALID_SOCKET) {
        ::shutdown(sk, SD_BOTH);
        ::closesocket(sk);
    }
    m_table.remove(s->id);
}

void TcpTransport::on_complete(IoContext* ctx, DWORD bytes)
{
    if (ctx == nullptr) {
        return;
    }
    switch (ctx->op) {
    case IoOp::TcpAccept:
        on_accept(ctx, bytes);
        break;
    case IoOp::TcpRecv:
        on_recv(ctx, bytes);
        break;
    case IoOp::TcpSend: {
        auto s = ctx->session;
        const DWORD err = ctx->io_error;
        delete ctx;
        if (s == nullptr) {
            return;
        }
        s->tx_inflight.store(false);
        if (err != 0) {
            drop_session(s, "发送完成但连接异常");
            return;
        }
        s->tx_pkts.fetch_add(1);
        pump_send(s);
        break;
    }
    default:
        break;
    }
}

void TcpTransport::stop()
{
    if (!m_running.exchange(false)) {
        return;
    }
    if (m_listen != INVALID_SOCKET) {
        ::closesocket(m_listen);
        m_listen = INVALID_SOCKET;
    }
    // 主动断开所有 TCP 会话，让挂起的收发尽快完成
    auto all = m_table.snapshot();
    for (auto& s : all) {
        if (!s->is_tcp) {
            continue;
        }
        if (s->closed.exchange(true)) {
            continue;
        }
        const SOCKET sk = s->sock.exchange(INVALID_SOCKET);
        if (sk != INVALID_SOCKET) {
            ::shutdown(sk, SD_BOTH);
            ::closesocket(sk);
        }
        m_table.remove(s->id);
    }
}

} // namespace svpn
