#include "session/Session.h"
#include "core/Log.h"

#include "crypt.h"   // server/Crypt/crypt.h（跨平台，Windows 分支已补）

namespace svpn {

std::string Session::make_key(const sockaddr_in& addr, bool tcp)
{
    char ip[INET_ADDRSTRLEN]{};
    inet_ntop(AF_INET, &addr.sin_addr, ip, sizeof(ip));
    return std::string(ip) + ":" + std::to_string(ntohs(addr.sin_port)) +
           (tcp ? "/tcp" : "/udp");
}

Session::Session(const sockaddr_in& addr, bool tcp, SOCKET s, uint64_t sid)
{
    peer = addr;
    peer_id = make_peer_id(addr, tcp);
    is_tcp = tcp;
    id = sid;
    sock.store(s);

    char ip[INET_ADDRSTRLEN]{};
    inet_ntop(AF_INET, &addr.sin_addr, ip, sizeof(ip));
    peer_ip = ip;
    peer_key = make_key(addr, tcp);

    const int64_t t = now_ms();
    last_rx_ms.store(t);
    created_ms.store(t);
}

Session::~Session()
{
    if (dh_srv_priv != nullptr) {
        EVP_PKEY_free(dh_srv_priv);
        dh_srv_priv = nullptr;
    }
    secure_wipe(key_c2s);
    secure_wipe(key_s2c);

    // 只有 TCP 会话拥有 socket；UDP 共用监听 socket，sock 为 INVALID_SOCKET
    const SOCKET s = sock.exchange(INVALID_SOCKET);
    if (s != INVALID_SOCKET) {
        ::closesocket(s);
    }
}

} // namespace svpn
