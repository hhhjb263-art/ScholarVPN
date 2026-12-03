#pragma once

#include "session/Session.h"

#include <atomic>
#include <mutex>
#include <random>
#include <set>
#include <shared_mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace svpn {

// 会话表 + 虚拟 IP 池。
//
// 性能约束（每个数据包都会走这里）：
//   · 查表必须走共享锁 + 紧凑键，绝不能构造成字符串；
//   · 只有建表/删表才需要独占锁；
//   · 字符串形式的对端标识只在会话创建时生成一次，用于日志。
class SessionTable {
public:
    SessionTable(uint32_t gateway_ip_host, int prefix, size_t max_sessions);

    // UDP 报文到达时调用；未知 peer 会新建会话（受 per-IP 与全局上限约束）
    std::shared_ptr<Session> get_or_create_udp(const sockaddr_in& addr, bool& rejected);

    // AcceptEx 完成后调用
    std::shared_ptr<Session> add_tcp(const sockaddr_in& addr, SOCKET s);

    void remove(uint64_t session_id);

    std::shared_ptr<Session> by_vip(uint32_t vip_host);

    uint32_t allocate_vip(const std::string& client_id);
    void release_vip(uint32_t vip_host);
    bool bind_vip(uint32_t vip_host, const std::shared_ptr<Session>& s);

    std::vector<std::shared_ptr<Session>> others_with_pubkey(const std::string& hex,
                                                             uint64_t except_id);

    std::vector<std::shared_ptr<Session>> snapshot();
    size_t size() const;
    size_t max_sessions() const { return m_max; }
    size_t vip_used() const;

private:
    // 调用方必须已持有独占锁
    void erase_locked(const std::shared_ptr<Session>& s);
    // 每 IP 超限时，回收该 IP 最老的未认证会话；找不到返回 nullptr
    std::shared_ptr<Session> oldest_unauth_of_ip_locked(uint32_t ip_host, bool tcp);

    mutable std::shared_mutex m_mu;
    std::unordered_map<uint64_t, std::shared_ptr<Session>> m_by_peer;   // peer_id -> session
    std::unordered_map<uint32_t, std::shared_ptr<Session>> m_by_vip;
    std::unordered_map<uint64_t, std::shared_ptr<Session>> m_by_id;
    std::unordered_map<uint32_t, size_t> m_per_ip;                      // ip(host order) -> 会话数

    std::set<uint32_t> m_used_vip;
    uint32_t m_first{ 0 };
    uint32_t m_last{ 0 };
    uint32_t m_gw{ 0 };
    std::mt19937 m_rng;

    size_t m_max{ 64 };
    std::atomic<uint64_t> m_next_id{ 1 };
};

} // namespace svpn
