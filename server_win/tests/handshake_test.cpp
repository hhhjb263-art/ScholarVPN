// 最小握手测试客户端：只验证线协议与三阶段认证，不做 TUN、不改系统路由。
// 用途：在 --no-tun 模式下对 Windows IOCP 服务端做端到端联调。
//
//   handshake_test.exe --host 127.0.0.1 --port 51899 --keys <dir> --pub <server_sig.pub> [--token xxx] [--tcp]

#include "auth/Frame.h"
#include "core/Protocol.h"

#include "crypt.h"

#include <winsock2.h>
#include <ws2tcpip.h>

#include <chrono>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <string>
#include <vector>

using namespace svpn;

namespace {

int64_t now_ms_test()
{
    return static_cast<int64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count());
}

bool get_raw_pub(EVP_PKEY* key, std::vector<uint8_t>& out)
{
    size_t len = 0;
    if (EVP_PKEY_get_raw_public_key(key, nullptr, &len) != 1) return false;
    out.resize(len);
    if (EVP_PKEY_get_raw_public_key(key, out.data(), &len) != 1) return false;
    out.resize(len);
    return out.size() == kDhPubLen;
}

bool gen_x25519(EVP_PKEY*& priv, std::vector<uint8_t>& pub)
{
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_name(nullptr, "X25519", nullptr);
    if (ctx == nullptr) return false;
    if (EVP_PKEY_keygen_init(ctx) <= 0) { EVP_PKEY_CTX_free(ctx); return false; }
    EVP_PKEY* k = nullptr;
    if (EVP_PKEY_keygen(ctx, &k) <= 0) { EVP_PKEY_CTX_free(ctx); return false; }
    EVP_PKEY_CTX_free(ctx);
    if (!get_raw_pub(k, pub)) { EVP_PKEY_free(k); return false; }
    priv = k;
    return true;
}

bool send_all(SOCKET s, const std::vector<uint8_t>& f)
{
    const char* p = reinterpret_cast<const char*>(f.data());
    size_t left = f.size();
    while (left > 0) {
        const int n = ::send(s, p, static_cast<int>(left), 0);
        if (n <= 0) return false;
        p += n;
        left -= static_cast<size_t>(n);
    }
    return true;
}

bool recv_exact(SOCKET s, uint8_t* buf, size_t need)
{
    size_t got = 0;
    while (got < need) {
        const int n = ::recv(s, reinterpret_cast<char*>(buf + got),
                             static_cast<int>(need - got), 0);
        if (n <= 0) return false;
        got += static_cast<size_t>(n);
    }
    return true;
}

// UDP：一个报文就是一帧，必须整包收（分两次 recv 会把剩余部分丢掉）；
// TCP：流式，先读 12 字节头，再按 payload_len 精确读满。
bool recv_frame(SOCKET s, bool tcp, TunnelHeader& hdr, std::vector<uint8_t>& payload)
{
    if (!tcp) {
        std::vector<uint8_t> buf(2048);
        const int n = ::recv(s, reinterpret_cast<char*>(buf.data()),
                             static_cast<int>(buf.size()), 0);
        if (n <= 0) return false;
        const uint8_t* p = nullptr;
        size_t plen = 0;
        if (!parse_header(buf.data(), static_cast<size_t>(n), hdr, p, plen)) return false;
        payload.assign(p, p + plen);
        return true;
    }

    uint8_t hb[kHeaderLen];
    if (!recv_exact(s, hb, kHeaderLen)) return false;
    std::memcpy(&hdr, hb, kHeaderLen);
    if (hdr.magic != kMagic) {
        std::printf("  [x] magic 不匹配: %08X\n", hdr.magic);
        return false;
    }
    const size_t plen = ntohs(hdr.payload_len);
    payload.resize(plen);
    return plen == 0 || recv_exact(s, payload.data(), plen);
}

} // namespace

int main(int argc, char** argv)
{
    std::string host = "127.0.0.1";
    uint16_t port = 51899;
    std::string keys_dir = "client_keys";
    std::string pub_path = "server_sig.pub";
    std::string token;
    bool use_tcp = false;
    bool send_disconnect = false;
    uint32_t flood_count = 0;

    for (int i = 1; i < argc; ++i) {
        const std::string a = argv[i];
        auto next = [&]() -> const char* { return (i + 1 < argc) ? argv[++i] : ""; };
        if (a == "--host") host = next();
        else if (a == "--port") port = static_cast<uint16_t>(std::atoi(next()));
        else if (a == "--keys") keys_dir = next();
        else if (a == "--pub") pub_path = next();
        else if (a == "--token") token = next();
        else if (a == "--tcp") use_tcp = true;
        else if (a == "--disconnect") send_disconnect = true;
        else if (a == "--flood") flood_count = static_cast<uint32_t>(std::atoi(next()));
    }

    WSADATA wsa{};
    if (::WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        std::printf("[x] WSAStartup 失败\n");
        return 1;
    }

    std::error_code ec;
    std::filesystem::create_directories(keys_dir, ec);
    const std::string id_key = keys_dir + "/client_id.key";
    const std::string id_pub = keys_dir + "/client_id.pub";
    if (!std::filesystem::exists(id_key)) {
        std::string pem;
        if (!generate_ed25519_keypair(id_key, id_pub, pem)) {
            std::printf("[x] 生成客户端身份密钥失败\n");
            return 1;
        }
        std::printf("[*] 已生成客户端身份密钥: %s\n", id_pub.c_str());
    }

    EVP_PKEY* id_priv = load_ed25519_private_key(id_key);
    EVP_PKEY* srv_pub = load_ed25519_public_key(pub_path);
    if (id_priv == nullptr || srv_pub == nullptr) {
        std::printf("[x] 载入密钥失败（client_id.key / %s）\n", pub_path.c_str());
        return 1;
    }

    std::vector<uint8_t> cli_pub;
    if (!get_raw_pub(id_priv, cli_pub)) {
        std::printf("[x] 取客户端公钥失败\n");
        return 1;
    }

    SOCKET s = ::socket(AF_INET, use_tcp ? SOCK_STREAM : SOCK_DGRAM,
                        use_tcp ? IPPROTO_TCP : IPPROTO_UDP);
    if (s == INVALID_SOCKET) {
        std::printf("[x] socket 创建失败\n");
        return 1;
    }
    DWORD tmo = 3000;
    ::setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&tmo), sizeof(tmo));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    ::inet_pton(AF_INET, host.c_str(), &addr.sin_addr);
    if (use_tcp && ::connect(s, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
        std::printf("[x] TCP connect 失败: %d\n", ::WSAGetLastError());
        return 1;
    }

    const uint8_t ver = use_tcp ? kVerTcp : kVerUdp;
    uint32_t seq = 0;
    auto sendf = [&](const std::vector<uint8_t>& key, bool enc, uint8_t type,
                     const uint8_t* d, size_t n) -> bool {
        std::vector<uint8_t> f;
        if (!build_frame(key, enc, ver, type, d, n, seq++, f)) return false;
        if (use_tcp) return send_all(s, f);
        return ::sendto(s, reinterpret_cast<const char*>(f.data()), static_cast<int>(f.size()), 0,
                        reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == static_cast<int>(f.size());
    };

    std::printf("[1/3] auth_hello ->\n");
    const std::vector<uint8_t> nonce_c = generate_nonce(kNonceLen);
    if (!sendf({}, false, kAuthHello, nonce_c.data(), nonce_c.size())) {
        std::printf("[x] 发送 auth_hello 失败\n");
        return 1;
    }

    TunnelHeader hdr{};
    std::vector<uint8_t> payload;
    if (!recv_frame(s, use_tcp, hdr, payload) || hdr.type != kAuthServerHello) {
        std::printf("[x] 未收到 auth_server_hello（type=%u）\n", hdr.type);
        return 1;
    }
    if (payload.size() != kServerHelloLen) {
        std::printf("[x] ServerHello 长度错误: %zu\n", payload.size());
        return 1;
    }
    const std::vector<uint8_t> nonce_s(payload.begin(), payload.begin() + kNonceLen);
    const std::vector<uint8_t> dh_srv(payload.begin() + kNonceLen,
                                      payload.begin() + kNonceLen + kDhPubLen);
    const uint8_t* sig = payload.data() + kNonceLen + kDhPubLen;

    std::vector<uint8_t> signed_blob;
    signed_blob.insert(signed_blob.end(), nonce_c.begin(), nonce_c.end());
    signed_blob.insert(signed_blob.end(), nonce_s.begin(), nonce_s.end());
    signed_blob.insert(signed_blob.end(), dh_srv.begin(), dh_srv.end());
    if (!ed25519_verify(srv_pub, signed_blob.data(), signed_blob.size(), sig, kSigLen)) {
        std::printf("[x] 服务器身份验签失败\n");
        return 1;
    }
    std::printf("      ServerHello 验签通过\n");

    std::printf("[2/3] auth_client_hello ->\n");
    EVP_PKEY* dh_priv = nullptr;
    std::vector<uint8_t> dh_cli;
    if (!gen_x25519(dh_priv, dh_cli)) {
        std::printf("[x] 生成 X25519 失败\n");
        return 1;
    }
    if (!sendf({}, false, kAuthClientHello, dh_cli.data(), dh_cli.size())) {
        std::printf("[x] 发送 auth_client_hello 失败\n");
        return 1;
    }

    EVP_PKEY* srv_dh = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, nullptr,
                                                   dh_srv.data(), dh_srv.size());
    std::vector<uint8_t> ss = ecdh_derive_shared_secret(dh_priv, srv_dh);
    EVP_PKEY_free(srv_dh);
    EVP_PKEY_free(dh_priv);

    DirectionalSessionKeys keys = derive_directional_session_keys(ss, nonce_c, nonce_s);
    secure_wipe(ss);
    const std::vector<uint8_t>& key_c2s = keys.key_tx;   // 客户端：tx = c2s
    const std::vector<uint8_t>& key_s2c = keys.key_rx;
    std::printf("      会话密钥已派生\n");

    std::printf("[3/3] identity ->\n");
    std::vector<uint8_t> body;
    body.insert(body.end(), nonce_c.begin(), nonce_c.end());
    body.insert(body.end(), nonce_s.begin(), nonce_s.end());
    body.insert(body.end(), dh_cli.begin(), dh_cli.end());
    body.insert(body.end(), dh_srv.begin(), dh_srv.end());
    body.insert(body.end(), cli_pub.begin(), cli_pub.end());
    const std::string client_id = "iocp-test";
    body.push_back(static_cast<uint8_t>(client_id.size()));
    body.insert(body.end(), client_id.begin(), client_id.end());

    std::vector<uint8_t> id_sig = ed25519_sign(id_priv, body.data(), body.size());

    std::vector<uint8_t> msg;
    msg.push_back(token.empty() ? 0 : 1);
    msg.push_back(static_cast<uint8_t>(token.size()));
    msg.insert(msg.end(), token.begin(), token.end());
    msg.insert(msg.end(), body.begin(), body.end());
    msg.insert(msg.end(), id_sig.begin(), id_sig.end());

    if (!sendf(key_c2s, true, kIdentity, msg.data(), msg.size())) {
        std::printf("[x] 发送 identity 失败\n");
        return 1;
    }

    for (int attempt = 0; attempt < 3; ++attempt) {
        if (!recv_frame(s, use_tcp, hdr, payload)) {
            continue;   // UDP 可能丢包，重试
        }
        std::vector<uint8_t> plain;
        if (!open_encrypted(key_s2c, hdr, payload.data(), payload.size(), plain)) {
            std::printf("[x] 回包解密失败（密钥方向可能反了）\n");
            return 1;
        }
        if (plain.empty()) continue;
        if (plain[0] == kIdentityOk && plain.size() >= 5) {
            uint32_t vip_net = 0;
            std::memcpy(&vip_net, plain.data() + 1, 4);
            const uint32_t vip = ntohl(vip_net);
            char ip[INET_ADDRSTRLEN]{};
            in_addr a{};
            a.s_addr = htonl(vip);
            inet_ntop(AF_INET, &a, ip, sizeof(ip));
            std::printf("[OK] 认证通过，分配虚拟 IP: %s/%u（%s）\n",
                        ip, static_cast<unsigned>(plain[5]), use_tcp ? "TCP" : "UDP");

            if (flood_count > 0) {
                // 压测：连发已认证的加密数据帧，走完服务端「解析→查表→解密→重放」整条热路径。
                // 帧内容是一张 40 字节 IPv4 头，src = 本会话 VIP（否则服务端会因源地址不符丢弃）。
                std::vector<uint8_t> pkt(40, 0);
                pkt[0] = 0x45;
                pkt[2] = 0x00; pkt[3] = 0x28;      // total length = 40
                pkt[8] = 64;                       // TTL
                pkt[9] = 17;                       // UDP
                uint32_t vip_net2 = htonl(vip);
                std::memcpy(&pkt[12], &vip_net2, 4);   // src
                pkt[16] = 1; pkt[17] = 1; pkt[18] = 1; pkt[19] = 1;   // dst 1.1.1.1

                const int64_t t0 = now_ms_test();
                for (uint32_t i = 0; i < flood_count; ++i) {
                    if (!sendf(key_c2s, true, kData, pkt.data(), pkt.size())) {
                        std::printf("[x] 第 %u 帧发送失败\n", i);
                        break;
                    }
                }
                const int64_t dt = now_ms_test() - t0;
                const double secs = (dt <= 0) ? 0.001 : (dt / 1000.0);
                std::printf("[flood] 发送 %u 帧，用时 %lld ms，%.0f 帧/秒\n",
                            flood_count, static_cast<long long>(dt), flood_count / secs);
            }

            if (send_disconnect) {
                // 模拟客户端正常断开：服务端应立刻回收会话，而不是等 30 秒心跳超时
                if (sendf(key_c2s, true, kDisconnect, nullptr, 0)) {
                    std::printf("[*] 已发送 disconnect，服务端应立即清理会话\n");
                } else {
                    std::printf("[x] disconnect 发送失败\n");
                }
            }
            return 0;
        }
        if (plain[0] == kIdentityDeny) {
            std::printf("[x] 被拒绝，原因码=%u\n", plain.size() > 1 ? plain[1] : 0);
            return 2;
        }
    }

    std::printf("[x] 未收到 identity_ok\n");
    return 1;
}
