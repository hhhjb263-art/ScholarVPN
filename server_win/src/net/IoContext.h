#pragma once

// 所有重叠 IO 的上下文。约定：OVERLAPPED 必须是第一个成员，
// 完成端口返回的 OVERLAPPED* 可以直接 reinterpret_cast 回 IoContext*。
// 不要改成继承 —— 继承会让基类布局在 MSVC 下与裸 OVERLAPPED 产生偏移歧义。

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include <cstdint>
#include <memory>
#include <vector>

namespace svpn {

class Session;

enum class IoOp : uint8_t {
    UdpRecv,
    UdpSend,
    TcpAccept,
    TcpRecv,
    TcpSend,
    Wakeup,
    Stop,
};

struct IoContext {
    OVERLAPPED ov{};                    // 必须第一成员

    IoOp   op = IoOp::Wakeup;
    SOCKET sock = INVALID_SOCKET;
    WSABUF wsa{};
    sockaddr_in peer{};
    int    peer_len = static_cast<int>(sizeof(sockaddr_in));
    DWORD  flags = 0;

    // 持有会话引用：IO 挂起期间即使会话被移出表也不会析构
    std::shared_ptr<Session> session;

    // 收发缓冲：UDP 收固定 2048；TCP 收按帧长扩容；TCP 发送按帧长持有
    std::vector<uint8_t> data;
    size_t offset = 0;

    // AcceptEx 地址缓冲等附属内存
    std::vector<uint8_t> aux;

    // GetQueuedCompletionStatus 失败时带回的错误码（0 = 成功）。
    // TCP 靠它区分「对端正常关闭」和「连接异常」。
    DWORD io_error = 0;

    IoContext() = default;
    explicit IoContext(IoOp o) : op(o) {}

    OVERLAPPED* ov_ptr() { return &ov; }

    static IoContext* from(OVERLAPPED* p)
    {
        return reinterpret_cast<IoContext*>(p);
    }
};

} // namespace svpn
