#pragma once

#include "net/IocpEngine.h"
#include "session/SessionTable.h"
#include "net/Transport.h"

#include <mswsock.h>   // LPFN_ACCEPTEX

#include <atomic>
#include <memory>
#include <string>
#include <vector>

namespace svpn {

// TCP 传输：AcceptEx 接收连接，每连接一个 socket + 一条接收挂起 + 一个发送在途。
// IOCP 要点：
//   1) AcceptEx 必须持有一个"已创建但未使用"的客户端 socket，完成后再 SO_UPDATE_ACCEPT_CONTEXT；
//   2) 每个连接同一时刻只投递一个 WSARecv —— 天然串行，不需要给收包加锁；
//   3) 发送用队列 + tx_inflight 标记，保证同一连接上 WSASend 不并发，避免字节序错乱。
class TcpTransport {
public:
    TcpTransport(IocpEngine& engine, SessionTable& table);
    ~TcpTransport();

    bool start(const std::string& ip, uint16_t port, FrameHandler handler, unsigned accept_depth = 4);
    void stop();

    void on_complete(IoContext* ctx, DWORD bytes);

    void send(const std::shared_ptr<Session>& s, uint8_t type, const uint8_t* data, size_t len);

    SOCKET listen_sock() const { return m_listen; }
    bool running() const { return m_running.load(); }

private:
    bool load_accept_ex();
    void arm_accept();
    void on_accept(IoContext* ctx, DWORD bytes);

    void arm_recv(const std::shared_ptr<Session>& s);
    void on_recv(IoContext* ctx, DWORD bytes);

    void pump_send(const std::shared_ptr<Session>& s);
    void drop_session(const std::shared_ptr<Session>& s, const char* why);

    IocpEngine& m_engine;
    SessionTable& m_table;
    FrameHandler m_handler;

    SOCKET m_listen{ INVALID_SOCKET };
    LPFN_ACCEPTEX m_accept_ex{ nullptr };
    std::atomic<bool> m_running{ false };
    std::atomic<int> m_pending_accept{ 0 };
};

} // namespace svpn
