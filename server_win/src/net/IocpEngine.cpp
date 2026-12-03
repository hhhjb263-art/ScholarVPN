#include "net/IocpEngine.h"
#include "core/Log.h"

#include <algorithm>

namespace svpn {

IocpEngine::~IocpEngine()
{
    stop();
    if (m_iocp != nullptr) {
        ::CloseHandle(m_iocp);
        m_iocp = nullptr;
    }
}

bool IocpEngine::start(unsigned worker_count, CompletionHandler handler)
{
    if (m_iocp != nullptr) {
        return true;
    }
    // 0 = 由系统按 CPU 数决定并发度
    m_iocp = ::CreateIoCompletionPort(INVALID_HANDLE_VALUE, nullptr, 0, 0);
    if (m_iocp == nullptr) {
        LOG_ERR("[IOCP] CreateIoCompletionPort 失败: %lu", ::GetLastError());
        return false;
    }
    m_handler = std::move(handler);
    if (worker_count == 0) {
        worker_count = std::max(2u, std::thread::hardware_concurrency());
    }
    m_running.store(true);
    m_stop_slots.reserve(worker_count);
    for (unsigned i = 0; i < worker_count; ++i) {
        m_stop_slots.emplace_back(new IoContext(IoOp::Stop));
    }
    try {
        for (unsigned i = 0; i < worker_count; ++i) {
            m_threads.emplace_back(&IocpEngine::worker_main, this);
        }
    } catch (const std::exception& e) {
        LOG_ERR("[IOCP] 启动 worker 线程失败: %s", e.what());
        stop();
        return false;
    }
    LOG_INFO("[IOCP] 已启动，worker=%u", worker_count);
    return true;
}

bool IocpEngine::attach(SOCKET s, ULONG_PTR key)
{
    if (m_iocp == nullptr || s == INVALID_SOCKET) {
        return false;
    }
    HANDLE h = ::CreateIoCompletionPort(reinterpret_cast<HANDLE>(s), m_iocp, key, 0);
    if (h == nullptr) {
        LOG_ERR("[IOCP] 关联 socket 失败: %lu", ::GetLastError());
        return false;
    }
    return true;
}

void IocpEngine::post(IoContext* ctx, DWORD bytes, ULONG_PTR key)
{
    if (m_iocp == nullptr || ctx == nullptr) {
        return;
    }
    if (!::PostQueuedCompletionStatus(m_iocp, bytes, key, ctx->ov_ptr())) {
        LOG_ERR("[IOCP] PostQueuedCompletionStatus 失败: %lu", ::GetLastError());
    }
}

bool IocpEngine::get(IoContext*& ctx, DWORD& bytes, ULONG_PTR& key, DWORD timeout_ms)
{
    ctx = nullptr;
    bytes = 0;
    key = 0;
    if (m_iocp == nullptr) {
        return false;
    }
    OVERLAPPED* ov = nullptr;
    const BOOL ok = ::GetQueuedCompletionStatus(m_iocp, &bytes, &key, &ov, timeout_ms);
    if (ov == nullptr) {
        // 超时，或完成端口被关闭
        return false;
    }
    ctx = IoContext::from(ov);
    // ok == FALSE 时错误码在 GetLastError() 里；上层据此区分断开与异常
    ctx->io_error = ok ? 0 : ::GetLastError();
    return true;
}

void IocpEngine::worker_main()
{
    for (;;) {
        IoContext* ctx = nullptr;
        DWORD bytes = 0;
        ULONG_PTR key = 0;
        if (!get(ctx, bytes, key, INFINITE)) {
            return;
        }
        if (ctx->op == IoOp::Stop) {
            return;
        }
        if (m_handler) {
            m_handler(ctx, bytes, key);
        }
    }
}

void IocpEngine::stop()
{
    if (m_iocp == nullptr) {
        return;
    }
    const bool was_running = m_running.exchange(false);
    if (was_running) {
        // 每个 worker 一个 Stop，确保都醒
        for (auto& slot : m_stop_slots) {
            post(slot.get());
        }
    }
    for (auto& t : m_threads) {
        if (t.joinable()) {
            t.join();
        }
    }
    m_threads.clear();
}

} // namespace svpn
