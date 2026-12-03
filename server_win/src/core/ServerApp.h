#pragma once

#include "auth/AuthService.h"
#include "net/IocpEngine.h"
#include "session/SessionTable.h"
#include "net/TcpTransport.h"
#include "net/UdpTransport.h"
#include "platform/WintunDevice.h"

#include <atomic>
#include <memory>
#include <string>
#include <thread>

namespace svpn {

struct ServerConfig {
    std::string tun_name{ "ScholarVPNServer" };
    std::string tun_ip{ "10.8.0.1" };
    int tun_prefix{ 24 };
    int tun_mtu{ 1400 };

    std::string listen_ip{ "0.0.0.0" };
    uint16_t port{ 51820 };
    std::string transport{ "both" };   // both | udp | tcp

    std::string keys_dir{ "keys" };
    size_t max_clients{ 64 };

    bool no_tun{ false };
    bool quiet{ false };
    unsigned workers{ 0 };
};

class ServerApp {
public:
    explicit ServerApp(const ServerConfig& cfg);
    ~ServerApp();

    bool init();
    void wait();            // 阻塞到 request_stop()
    void request_stop();
    void shutdown();

    // ---- 供 UI 轮询的只读状态 ----
    bool running() const { return m_running.load(); }
    size_t session_count() const { return m_table.size(); }
    size_t max_sessions() const { return m_table.max_sessions(); }
    size_t vip_used() const { return m_table.vip_used(); }
    // 字节计数：ul=客户端上传，dl=服务端下发。UI 用它算实时速率。
    uint64_t ul_bytes() const { return m_ul_bytes.load(std::memory_order_relaxed); }
    uint64_t dl_bytes() const { return m_dl_bytes.load(std::memory_order_relaxed); }
    uint64_t data_frames() const { return m_data_frames.load(std::memory_order_relaxed); }
    AuthService* auth() const { return m_auth.get(); }
    const ServerConfig& config() const { return m_cfg; }

private:
    void on_frame(const std::shared_ptr<Session>& s, const TunnelHeader& hdr,
                  const uint8_t* payload, size_t payload_len);
    void on_data(const std::shared_ptr<Session>& s, const uint8_t* pkt, size_t len);
    void on_tun_packet(const uint8_t* pkt, size_t len);

    void send_frame(const std::shared_ptr<Session>& s, uint8_t type,
                    const uint8_t* data, size_t len);

    void drop_session(const std::shared_ptr<Session>& s, const char* why);
    void timer_loop();

    ServerConfig m_cfg;

    // 声明顺序即析构逆序：engine 必须最后销毁（transport 的完成回调跑在它的 worker 上）
    IocpEngine m_engine;
    SessionTable m_table;
    std::unique_ptr<AuthService> m_auth;
    std::unique_ptr<UdpTransport> m_udp;
    std::unique_ptr<TcpTransport> m_tcp;
    WintunDevice m_tun;

    std::thread m_timer;
    std::atomic<bool> m_running{ false };
    std::atomic<bool> m_shutdown_done{ false };
    std::atomic<uint64_t> m_data_frames{ 0 };
    std::atomic<uint64_t> m_ul_bytes{ 0 };
    std::atomic<uint64_t> m_dl_bytes{ 0 };
    std::atomic<uint64_t> m_bad_frames{ 0 };
    std::atomic<uint64_t> m_src_rejects{ 0 };
};

} // namespace svpn
