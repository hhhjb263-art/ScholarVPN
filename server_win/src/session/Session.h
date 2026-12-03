#pragma once

#include "core/Protocol.h"

#include <winsock2.h>
#include <ws2tcpip.h>

#include <openssl/evp.h>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <deque>
#include <mutex>
#include <string>
#include <vector>

namespace svpn {

// 64 位滑动窗口，与 Linux 服务端 Session.h 的 ReplayWindow 语义一致
class ReplayWindow {
public:
    bool accept(uint32_t seq)
    {
        std::lock_guard<std::mutex> lock(m_mu);
        if (m_highest == kNone) {
            m_highest = seq;
            m_window = 1;
            return true;
        }
        const uint64_t s = seq;
        if (s > m_highest) {
            const uint64_t shift = s - m_highest;
            m_window = (shift >= kWin) ? 1 : ((m_window << shift) | 1);
            m_highest = s;
            return true;
        }
        const uint64_t age = m_highest - s;
        if (age >= kWin) return false;
        const uint64_t bit = 1ull << age;
        if (m_window & bit) return false;
        m_window |= bit;
        return true;
    }

    void reset()
    {
        std::lock_guard<std::mutex> lock(m_mu);
        m_highest = kNone;
        m_window = 0;
    }

private:
    static constexpr uint64_t kWin = 64;
    static constexpr uint64_t kNone = ~0ull;
    mutable std::mutex m_mu;
    uint64_t m_highest = kNone;
    uint64_t m_window = 0;
};

inline int64_t now_ms()
{
    return static_cast<int64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count());
}

class Session {
public:
    Session(const sockaddr_in& addr, bool tcp, SOCKET sock, uint64_t id);
    ~Session();

    Session(const Session&) = delete;
    Session& operator=(const Session&) = delete;

    static std::string make_key(const sockaddr_in& addr, bool tcp);

    // 热路径用的紧凑键：IPv4 左移 16 位拼端口，TCP 置最高位。
    // 每包都调，绝不能在这里构造 std::string。
    static uint64_t make_peer_id(const sockaddr_in& addr, bool tcp)
    {
        const uint64_t ip = ntohl(addr.sin_addr.s_addr);
        const uint64_t port = ntohs(addr.sin_port);
        return (ip << 16) | port | (tcp ? (1ull << 63) : 0ull);
    }

    // 逻辑上只读：构造后不再修改
    sockaddr_in peer{};
    uint64_t peer_id{ 0 };
    std::string peer_key;
    std::string peer_ip;
    bool is_tcp{ false };
    uint64_t id{ 0 };

    // TCP 连接句柄；UDP 会话为 INVALID_SOCKET（共用监听 socket）
    std::atomic<SOCKET> sock{ INVALID_SOCKET };
    std::atomic<bool> closed{ false };

    // ---- 握手态：由 hs_mu 串行化 ----
    // UDP 上没有"连接"，同一会话的多个报文可能被多个 worker 并发取到，
    // 所以握手相关的读改写必须持锁；数据面只读密钥，不加锁。
    std::mutex hs_mu;
    // 原子：写方持 hs_mu，读方（超时巡检线程）不加锁，避免无锁读普通 int
    std::atomic<int> hs_stage{ kStageNone };
    std::vector<uint8_t> nonce_c;
    std::vector<uint8_t> nonce_s;
    std::vector<uint8_t> dh_cli_pub;
    std::vector<uint8_t> dh_srv_pub;
    EVP_PKEY* dh_srv_priv{ nullptr };
    std::vector<uint8_t> server_hello;
    std::vector<uint8_t> key_c2s;   // 客户端 → 服务端
    std::vector<uint8_t> key_s2c;   // 服务端 → 客户端
    std::atomic<bool> enc_ready{ false };
    std::atomic<bool> authed{ false };

    std::string client_id;
    std::string cli_pub_hex;
    uint32_t vip{ 0 };              // 主机序

    // ---- 数据面 ----
    std::atomic<uint32_t> seq{ 0 };
    ReplayWindow replay;

    // ---- TCP 发送队列（同一连接同一时刻只有一次 WSASend 挂起）----
    std::mutex tx_mu;
    std::deque<std::vector<uint8_t>> tx_queue;
    size_t tx_bytes{ 0 };
    std::atomic<bool> tx_inflight{ false };
    static constexpr size_t kMaxTxBytes = 2 * 1024 * 1024;

    // ---- TCP 收流缓冲（流式分帧）----
    std::vector<uint8_t> rx;

    std::atomic<int64_t> last_rx_ms{ 0 };
    std::atomic<int64_t> created_ms{ 0 };
    std::atomic<uint64_t> rx_pkts{ 0 };
    std::atomic<uint64_t> tx_pkts{ 0 };

    void touch() { last_rx_ms.store(now_ms()); }
};

} // namespace svpn
