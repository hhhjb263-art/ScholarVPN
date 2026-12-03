#pragma once

#include "core/Protocol.h"
#include "session/Session.h"
#include "session/SessionTable.h"

#include <openssl/evp.h>

#include <functional>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace svpn {

// 从 PEM 文本算 Ed25519 公钥指纹（hex）。UI 展示公钥时用，不依赖服务是否在运行。
std::string fingerprint_of_pem(const std::string& pem);

// 读整个文本文件；失败返回空串
std::string read_text_file(const std::string& path);

// 三阶段认证：服务器身份签名 → X25519 密钥交换 → 客户端身份准入（令牌/公钥）。
// 逐字段对齐 server/UDP/UDP.cpp 的 handle_auth_hello / handle_auth_client_hello / handle_identity。
class AuthService {
public:
    using Reply = std::pair<uint8_t, std::vector<uint8_t>>;
    using SendFn = std::function<void(const std::shared_ptr<Session>&, uint8_t, const uint8_t*, size_t)>;

    AuthService(SessionTable& table, int tun_prefix);

    bool init(const std::string& keys_dir);

    // 只处理认证类帧；返回 true 表示该帧已被认证层消费
    bool handle(const std::shared_ptr<Session>& s, uint8_t type,
                const uint8_t* payload, size_t len, const SendFn& send);

    // ---- 供 UI 使用 ----
    const std::string& keys_dir() const { return m_dir; }
    const std::string& fingerprint() const { return m_fingerprint; }
    std::string public_key_pem() const;
    std::string tokens_path() const;
    size_t token_count() const;
    size_t client_count() const;

private:
    void on_auth_hello(const std::shared_ptr<Session>& s, const uint8_t* payload, size_t len,
                       std::vector<Reply>& out);
    void on_client_hello(const std::shared_ptr<Session>& s, const uint8_t* payload, size_t len,
                         std::vector<Reply>& out);
    void on_identity(const std::shared_ptr<Session>& s, const uint8_t* payload, size_t len,
                     std::vector<Reply>& out);

    bool consume_token(const std::string& token);
    bool is_registered(const std::string& hex);
    bool add_registered(const std::string& hex);
    void load_clients();
    void persist_clients() const;

    SessionTable& m_table;
    int m_prefix{ 24 };
    std::string m_dir;
    std::string m_fingerprint;
    std::shared_ptr<EVP_PKEY> m_sig;

    mutable std::mutex m_db_mu;
    std::set<std::string> m_clients;
};

} // namespace svpn
