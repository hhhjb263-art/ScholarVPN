#pragma once

#include "net/IoContext.h"

#include <atomic>
#include <functional>
#include <memory>
#include <thread>
#include <vector>

namespace svpn {

// 完成端口 + worker 线程池。
// 职责边界：只负责「投递 / 取事件 / 关联 socket / 唤醒」，不理解任何协议语义。
class IocpEngine {
public:
    using CompletionHandler = std::function<void(IoContext*, DWORD bytes, ULONG_PTR key)>;

    IocpEngine() = default;
    ~IocpEngine();

    IocpEngine(const IocpEngine&) = delete;
    IocpEngine& operator=(const IocpEngine&) = delete;

    bool start(unsigned worker_count, CompletionHandler handler);
    void stop();

    HANDLE handle() const { return m_iocp; }
    bool   running() const { return m_running.load(); }

    // 把 socket 绑到完成端口；key 会随每次完成原样返回
    bool attach(SOCKET s, ULONG_PTR key = 0);

    // 单位：毫秒；超时返回 false，且 ctx 不被修改
    bool get(IoContext*& ctx, DWORD& bytes, ULONG_PTR& key, DWORD timeout_ms);

    // 用于唤醒某个 worker（例如停止、或由其他线程通知重投递）
    void post(IoContext* ctx, DWORD bytes = 0, ULONG_PTR key = 0);

private:
    void worker_main();

    HANDLE m_iocp = nullptr;
    CompletionHandler m_handler;
    std::vector<std::thread> m_threads;
    std::vector<std::unique_ptr<IoContext>> m_stop_slots;
    std::atomic<bool> m_running{false};
};

} // namespace svpn
