#pragma once

#include "net/IocpEngine.h"
#include "session/SessionTable.h"
#include "net/Transport.h"

#include <atomic>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

namespace svpn {

// UDP 传输：一个 socket 服务全部客户端。
// IOCP 要点：
//   1) 启动时预投递 N 个 WSARecvFrom，形成"常驻接收队列"；
//   2) 每个完成回调立刻重投，保持队列深度，绝不在回调里阻塞；
//   3) 每个接收缓冲独立（约 N * 2KB），避免多 worker 并发写同一块内存。
class UdpTransport {
public:
    UdpTransport(IocpEngine& engine, SessionTable& table);
    ~UdpTransport();

    bool start(const std::string& ip, uint16_t port, FrameHandler handler, unsigned recv_depth);
    void stop();

    void on_complete(IoContext* ctx, DWORD bytes);

    // 组帧并通过 WSASendTo 发出（IO 完成时回收上下文）
    void send(const std::shared_ptr<Session>& s, uint8_t type, const uint8_t* data, size_t len);

    SOCKET sock() const { return m_sock; }
    bool running() const { return m_running.load(); }

private:
    void arm_recv(IoContext* ctx);
    void close_all();

    // 发送上下文池：每包 new/delete 会打到 Windows 的堆锁上，
    // 16 个 worker 一起抢，比表锁还贵。复用上下文顺带复用了帧缓冲容量。
    IoContext* acquire_send_ctx();
    void release_send_ctx(IoContext* ctx);

    IocpEngine& m_engine;
    SessionTable& m_table;
    FrameHandler m_handler;

    SOCKET m_sock{ INVALID_SOCKET };
    std::vector<std::unique_ptr<IoContext>> m_recv_ctx;
    std::atomic<bool> m_running{ false };
    std::atomic<int> m_pending_recv{ 0 };
    std::atomic<int> m_pending_send{ 0 };

    std::mutex m_pool_mu;
    std::vector<IoContext*> m_pool;
};

} // namespace svpn
