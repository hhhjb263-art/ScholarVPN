#include "session/SessionTable.h"
#include "core/Log.h"

#include <algorithm>
#include <chrono>

namespace svpn {

SessionTable::SessionTable(uint32_t gateway_ip_host, int prefix, size_t max_sessions)
    : m_max(max_sessions == 0 ? 64 : max_sessions)
{
    if (prefix <= 0) prefix = 24;
    if (prefix > 32) prefix = 32;

    const uint32_t mask = (prefix >= 32) ? 0xFFFFFFFFu : (~((1u << (32 - prefix)) - 1));
    const uint32_t net = gateway_ip_host & mask;
    m_gw = gateway_ip_host;
    m_first = net + 1;
    m_last = (prefix >= 31) ? (net | (~mask)) : ((net | (~mask)) - 1);
    if (m_last < m_first) {
        m_first = m_last = 0;
    }

    m_rng.seed(static_cast<uint32_t>(
        std::chrono::steady_clock::now().time_since_epoch().count() ^
        reinterpret_cast<uintptr_t>(this)));
}

std::shared_ptr<Session> SessionTable::get_or_create_udp(const sockaddr_in& addr, bool& rejected)
{
    rejected = false;
    const uint64_t pid = Session::make_peer_id(addr, false);

    // 快路径：已存在的会话只取共享锁，不加写锁、不构造字符串
    {
        std::shared_lock<std::shared_mutex> lock(m_mu);
        auto it = m_by_peer.find(pid);
        if (it != m_by_peer.end()) {
            return it->second;
        }
    }

    std::unique_lock<std::shared_mutex> lock(m_mu);
    auto it = m_by_peer.find(pid);          // 双检：可能已被别的 worker 建好
    if (it != m_by_peer.end()) {
        return it->second;
    }

    const uint32_t ip_host = ntohl(addr.sin_addr.s_addr);

    if (m_by_peer.size() >= m_max) {
        rejected = true;
        return nullptr;
    }
    const size_t per_ip = [&]() {
        auto p = m_per_ip.find(ip_host);
        return (p == m_per_ip.end()) ? size_t(0) : p->second;
    }();
    if (per_ip >= kMaxSessionsPerIp) {
        // 客户端断开时若没能发出 disconnect（进程被杀/老版本），会话会挂着占名额。
        // 与其把新连接拒掉，不如回收该 IP 最老的未认证会话。
        auto victim = oldest_unauth_of_ip_locked(ip_host, false);
        if (victim == nullptr) {
            rejected = true;
            return nullptr;
        }
        LOG_INFO("[SESSION] 每 IP 会话达上限，回收最老的未认证会话 %s",
                 victim->peer_key.c_str());
        erase_locked(victim);
    }

    auto s = std::make_shared<Session>(addr, false, INVALID_SOCKET, m_next_id.fetch_add(1));
    m_by_peer.emplace(pid, s);
    m_by_id.emplace(s->id, s);
    ++m_per_ip[ip_host];
    LOG_INFO("[SESSION] 新建 UDP 会话 %s (id=%llu, 当前 %zu/%zu)",
             s->peer_key.c_str(), static_cast<unsigned long long>(s->id),
             m_by_peer.size(), m_max);
    return s;
}

std::shared_ptr<Session> SessionTable::add_tcp(const sockaddr_in& addr, SOCKET s)
{
    const uint64_t pid = Session::make_peer_id(addr, true);
    const uint32_t ip_host = ntohl(addr.sin_addr.s_addr);

    std::unique_lock<std::shared_mutex> lock(m_mu);

    auto it = m_by_peer.find(pid);
    if (it != m_by_peer.end()) {
        // 同一 4 元组重连：顶掉旧会话。
        // 注意必须同时释放它占的 VIP 与 IP 计数，否则池会被慢慢吃空。
        auto old = it->second;
        m_by_peer.erase(it);
        m_by_id.erase(old->id);
        if (old->vip != 0) {
            m_by_vip.erase(old->vip);
            m_used_vip.erase(old->vip);
        }
        auto pit = m_per_ip.find(ip_host);
        if (pit != m_per_ip.end()) {
            if (pit->second > 1) --pit->second;
            else m_per_ip.erase(pit);
        }
    }

    if (m_by_peer.size() >= m_max) {
        return nullptr;
    }
    // TCP 也受每 IP 上限约束（此前只有 UDP 有，等于给攻击者留了后门）
    const size_t per_ip = [&]() {
        auto p = m_per_ip.find(ip_host);
        return (p == m_per_ip.end()) ? size_t(0) : p->second;
    }();
    if (per_ip >= kMaxSessionsPerIp) {
        auto victim = oldest_unauth_of_ip_locked(ip_host, true);
        if (victim == nullptr) {
            return nullptr;
        }
        LOG_INFO("[SESSION] 每 IP 会话达上限，回收最老的未认证 TCP 会话 %s",
                 victim->peer_key.c_str());
        const SOCKET dead = victim->sock.exchange(INVALID_SOCKET);
        if (dead != INVALID_SOCKET) {
            ::shutdown(dead, SD_BOTH);
            ::closesocket(dead);
        }
        erase_locked(victim);
    }

    auto sess = std::make_shared<Session>(addr, true, s, m_next_id.fetch_add(1));
    m_by_peer.emplace(pid, sess);
    m_by_id.emplace(sess->id, sess);
    ++m_per_ip[ip_host];
    LOG_INFO("[SESSION] 新建 TCP 会话 %s (id=%llu)", sess->peer_key.c_str(),
             static_cast<unsigned long long>(sess->id));
    return sess;
}

void SessionTable::erase_locked(const std::shared_ptr<Session>& s)
{
    if (s == nullptr) {
        return;
    }
    m_by_peer.erase(s->peer_id);
    m_by_id.erase(s->id);

    const uint32_t ip_host = ntohl(s->peer.sin_addr.s_addr);
    auto pit = m_per_ip.find(ip_host);
    if (pit != m_per_ip.end()) {
        if (pit->second > 1) --pit->second;
        else m_per_ip.erase(pit);
    }
    if (s->vip != 0) {
        m_by_vip.erase(s->vip);
        m_used_vip.erase(s->vip);
    }
}

std::shared_ptr<Session> SessionTable::oldest_unauth_of_ip_locked(uint32_t ip_host, bool tcp)
{
    std::shared_ptr<Session> victim;
    for (auto& kv : m_by_peer) {
        const auto& c = kv.second;
        if (c->is_tcp != tcp) continue;
        if (c->authed.load()) continue;
        if (ntohl(c->peer.sin_addr.s_addr) != ip_host) continue;
        if (!victim || c->created_ms.load() < victim->created_ms.load()) {
            victim = c;
        }
    }
    return victim;
}

void SessionTable::remove(uint64_t session_id)
{
    std::unique_lock<std::shared_mutex> lock(m_mu);
    auto it = m_by_id.find(session_id);
    if (it == m_by_id.end()) {
        return;
    }
    erase_locked(it->second);
}

std::shared_ptr<Session> SessionTable::by_vip(uint32_t vip_host)
{
    std::shared_lock<std::shared_mutex> lock(m_mu);
    auto it = m_by_vip.find(vip_host);
    return (it == m_by_vip.end()) ? nullptr : it->second;
}

uint32_t SessionTable::allocate_vip(const std::string& client_id)
{
    (void)client_id;
    std::unique_lock<std::shared_mutex> lock(m_mu);
    if (m_first == 0 || m_last < m_first) {
        return 0;
    }
    std::uniform_int_distribution<uint32_t> dist(m_first, m_last);
    for (int i = 0; i < 32; ++i) {
        const uint32_t ip = dist(m_rng);
        if (ip != m_gw && m_used_vip.find(ip) == m_used_vip.end()) {
            m_used_vip.insert(ip);
            return ip;
        }
    }
    for (uint32_t ip = m_first; ip <= m_last; ++ip) {
        if (ip != m_gw && m_used_vip.find(ip) == m_used_vip.end()) {
            m_used_vip.insert(ip);
            return ip;
        }
        if (ip == 0xFFFFFFFFu) break;
    }
    return 0;
}

void SessionTable::release_vip(uint32_t vip_host)
{
    std::unique_lock<std::shared_mutex> lock(m_mu);
    m_used_vip.erase(vip_host);
    m_by_vip.erase(vip_host);
}

bool SessionTable::bind_vip(uint32_t vip_host, const std::shared_ptr<Session>& s)
{
    std::unique_lock<std::shared_mutex> lock(m_mu);
    if (s == nullptr || vip_host == 0) {
        return false;
    }
    auto it = m_by_vip.find(vip_host);
    if (it != m_by_vip.end() && it->second->id != s->id) {
        return false;
    }
    m_by_vip[vip_host] = s;
    return true;
}

std::vector<std::shared_ptr<Session>> SessionTable::others_with_pubkey(const std::string& hex,
                                                                      uint64_t except_id)
{
    std::vector<std::shared_ptr<Session>> out;
    std::shared_lock<std::shared_mutex> lock(m_mu);
    for (auto& kv : m_by_id) {
        if (kv.first == except_id) continue;
        if (kv.second->cli_pub_hex == hex) out.push_back(kv.second);
    }
    return out;
}

std::vector<std::shared_ptr<Session>> SessionTable::snapshot()
{
    std::vector<std::shared_ptr<Session>> out;
    std::shared_lock<std::shared_mutex> lock(m_mu);
    out.reserve(m_by_id.size());
    for (auto& kv : m_by_id) out.push_back(kv.second);
    return out;
}

size_t SessionTable::size() const
{
    std::shared_lock<std::shared_mutex> lock(m_mu);
    return m_by_id.size();
}

size_t SessionTable::vip_used() const
{
    std::shared_lock<std::shared_mutex> lock(m_mu);
    return m_used_vip.size();
}

} // namespace svpn
