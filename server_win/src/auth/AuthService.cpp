#include "auth/AuthService.h"
#include "auth/Frame.h"
#include "core/Log.h"
#include "auth/TokenStore.h"

#include "crypt.h"

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/bio.h>

#include <algorithm>
#include <cstring>
#include <filesystem>
#include <fstream>

namespace svpn {

namespace {

bool get_raw_pub(EVP_PKEY* key, std::vector<uint8_t>& out)
{
    if (key == nullptr) return false;
    size_t len = 0;
    if (EVP_PKEY_get_raw_public_key(key, nullptr, &len) != 1) return false;
    out.resize(len);
    if (EVP_PKEY_get_raw_public_key(key, out.data(), &len) != 1) return false;
    out.resize(len);
    return out.size() == kDhPubLen;
}

// 临时 X25519 密钥对：服务端的 dh_srv_priv / dh_srv_pub
bool gen_ephemeral_x25519(EVP_PKEY*& priv_out, std::vector<uint8_t>& pub_out)
{
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_name(nullptr, "X25519", nullptr);
    if (ctx == nullptr) return false;
    if (EVP_PKEY_keygen_init(ctx) <= 0) {
        EVP_PKEY_CTX_free(ctx);
        return false;
    }
    EVP_PKEY* key = nullptr;
    if (EVP_PKEY_keygen(ctx, &key) <= 0) {
        EVP_PKEY_CTX_free(ctx);
        return false;
    }
    EVP_PKEY_CTX_free(ctx);
    if (!get_raw_pub(key, pub_out)) {
        EVP_PKEY_free(key);
        return false;
    }
    priv_out = key;
    return true;
}

EVP_PKEY* make_x25519_pub(const uint8_t* raw, size_t len)
{
    return EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, nullptr, raw, len);
}

EVP_PKEY* make_ed25519_pub(const uint8_t* raw, size_t len)
{
    return EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, nullptr, raw, len);
}

std::string join_path(const std::string& dir, const char* name)
{
    if (dir.empty()) return std::string(name);
    const char last = dir.back();
    if (last == '/' || last == '\\') return dir + name;
    return dir + "/" + name;
}

bool read_lines(const std::string& path, std::set<std::string>& out)
{
    std::ifstream in(path);
    if (!in) return false;
    std::string line;
    while (std::getline(in, line)) {
        while (!line.empty() && (line.back() == '\r' || line.back() == ' ')) line.pop_back();
        if (!line.empty()) out.insert(line);
    }
    return true;
}

bool write_lines(const std::string& path, const std::set<std::string>& in)
{
    std::ofstream f(path, std::ios::binary | std::ios::trunc);
    if (!f) return false;
    for (const auto& s : in) {
        f << s << "\n";
    }
    f.flush();
    return static_cast<bool>(f);
}

} // namespace

AuthService::AuthService(SessionTable& table, int tun_prefix)
    : m_table(table), m_prefix(tun_prefix > 0 && tun_prefix <= 32 ? tun_prefix : 24)
{
}

bool AuthService::init(const std::string& keys_dir)
{
    m_dir = keys_dir;
    std::error_code ec;
    std::filesystem::create_directories(m_dir, ec);

    const std::string priv_path = join_path(m_dir, "server_sig.key");
    const std::string pub_path = join_path(m_dir, "server_sig.pub");

    if (!std::filesystem::exists(priv_path)) {
        std::string pub_pem;
        if (!generate_ed25519_keypair(priv_path, pub_path, pub_pem)) {
            LOG_ERR("[AUTH] 生成服务器身份密钥失败: %s", priv_path.c_str());
            return false;
        }
        LOG_INFO("[AUTH] 首次运行，已生成服务器身份密钥:\n%s", pub_pem.c_str());
        LOG_INFO("[AUTH] 请把上面这段公钥写入客户端 kServerSigPubPem，或填到服务器的 ServerPubKey 字段");
    }

    EVP_PKEY* raw = nullptr;
    try {
        raw = load_ed25519_private_key(priv_path);
    } catch (const std::exception& e) {
        LOG_ERR("[AUTH] 载入服务器身份私钥失败: %s", e.what());
        return false;
    }
    if (raw == nullptr) {
        LOG_ERR("[AUTH] 载入服务器身份私钥失败: %s", priv_path.c_str());
        return false;
    }
    m_sig.reset(raw, &EVP_PKEY_free);

    {
        std::vector<uint8_t> pub;
        if (get_raw_pub(m_sig.get(), pub)) {
            m_fingerprint = to_hex(pub.data(), pub.size());
            LOG_INFO("[AUTH] 服务器身份公钥指纹: %s", m_fingerprint.c_str());
        }
    }

    load_clients();
    LOG_INFO("[AUTH] 认证库已载入: 令牌 %zu 个，已注册设备 %zu 台", token_count(), client_count());
    return true;
}

size_t AuthService::token_count() const
{
    return token_list(tokens_path()).size();
}

std::string AuthService::tokens_path() const
{
    return join_path(m_dir, "register_tokens.txt");
}

std::string AuthService::public_key_pem() const
{
    return read_text_file(join_path(m_dir, "server_sig.pub"));
}

size_t AuthService::client_count() const
{
    std::lock_guard<std::mutex> lock(m_db_mu);
    return m_clients.size();
}

void AuthService::load_clients()
{
    std::lock_guard<std::mutex> lock(m_db_mu);
    m_clients.clear();
    read_lines(join_path(m_dir, "registered_clients.txt"), m_clients);
}

void AuthService::persist_clients() const
{
    write_lines(join_path(m_dir, "registered_clients.txt"), m_clients);
}

bool AuthService::consume_token(const std::string& token)
{
    // 走文件级存储：UI 在服务运行期间生成的令牌，这里下一次就能读到
    return token_consume(tokens_path(), token);
}

bool AuthService::is_registered(const std::string& hex)
{
    std::lock_guard<std::mutex> lock(m_db_mu);
    return m_clients.find(hex) != m_clients.end();
}

bool AuthService::add_registered(const std::string& hex)
{
    std::lock_guard<std::mutex> lock(m_db_mu);
    m_clients.insert(hex);
    persist_clients();
    return true;
}

bool AuthService::handle(const std::shared_ptr<Session>& s, uint8_t type,
                         const uint8_t* payload, size_t len, const SendFn& send)
{
    std::vector<Reply> out;
    switch (type) {
    case kAuthHello:
        on_auth_hello(s, payload, len, out);
        break;
    case kAuthClientHello:
        on_client_hello(s, payload, len, out);
        break;
    case kIdentity:
        on_identity(s, payload, len, out);
        break;
    default:
        return false;
    }
    for (const auto& r : out) {
        send(s, r.first, r.second.empty() ? nullptr : r.second.data(), r.second.size());
    }
    return true;
}

void AuthService::on_auth_hello(const std::shared_ptr<Session>& s, const uint8_t* payload,
                                size_t len, std::vector<Reply>& out)
{
    if (len != kNonceLen) {
        LOG_WARN("[AUTH] auth_hello 长度错误: %zu != %zu (%s)", len, kNonceLen, s->peer_key.c_str());
        return;
    }
    if (!m_sig) {
        LOG_ERR("[AUTH] 未配置服务器身份私钥，拒绝握手");
        return;
    }

    std::lock_guard<std::mutex> lock(s->hs_mu);

    if (s->hs_stage >= kStageAuthed || s->authed.load()) {
        LOG_WARN("[AUTH] 已认证会话拒绝明文 auth_hello (%s)", s->peer_key.c_str());
        return;
    }

    // 幂等：同一 nonce 的重传只重发 ServerHello，不重置密钥
    const bool same_nonce = (s->nonce_c.size() == kNonceLen) &&
                            (std::memcmp(s->nonce_c.data(), payload, kNonceLen) == 0);
    if (same_nonce && s->dh_srv_priv != nullptr && s->server_hello.size() == kServerHelloLen) {
        out.emplace_back(static_cast<uint8_t>(kAuthServerHello), s->server_hello);
        LOG_PKT("[AUTH] auth_hello 重传，幂等重发 ServerHello (%s)", s->peer_key.c_str());
        return;
    }
    if (s->hs_stage >= kStageKeys && !same_nonce && s->nonce_c.size() == kNonceLen) {
        LOG_WARN("[AUTH] 已建立密钥的会话收到不同 nonce，拒绝重置 (%s)", s->peer_key.c_str());
        return;
    }

    if (s->dh_srv_priv != nullptr) {
        EVP_PKEY_free(s->dh_srv_priv);
        s->dh_srv_priv = nullptr;
    }
    secure_wipe(s->key_c2s);
    secure_wipe(s->key_s2c);
    s->enc_ready.store(false);
    s->authed.store(false);
    s->server_hello.clear();

    s->nonce_c.assign(payload, payload + kNonceLen);
    s->nonce_s = generate_nonce(kNonceLen);
    s->dh_srv_pub.clear();
    if (!gen_ephemeral_x25519(s->dh_srv_priv, s->dh_srv_pub)) {
        LOG_ERR("[AUTH] 生成临时 X25519 密钥对失败 (%s)", s->peer_key.c_str());
        return;
    }

    // 签名覆盖 nonce_c || nonce_s || dh_srv_pub —— 与客户端校验顺序一致
    std::vector<uint8_t> to_sign;
    to_sign.reserve(kNonceLen * 2 + kDhPubLen);
    to_sign.insert(to_sign.end(), s->nonce_c.begin(), s->nonce_c.end());
    to_sign.insert(to_sign.end(), s->nonce_s.begin(), s->nonce_s.end());
    to_sign.insert(to_sign.end(), s->dh_srv_pub.begin(), s->dh_srv_pub.end());

    std::vector<uint8_t> sig;
    try {
        sig = ed25519_sign(m_sig.get(), to_sign.data(), to_sign.size());
    } catch (const std::exception& e) {
        LOG_ERR("[AUTH] 服务器签名失败: %s", e.what());
        return;
    }
    if (sig.size() != kSigLen) {
        LOG_ERR("[AUTH] 服务器签名长度异常: %zu", sig.size());
        return;
    }

    s->server_hello.clear();
    s->server_hello.reserve(kServerHelloLen);
    s->server_hello.insert(s->server_hello.end(), s->nonce_s.begin(), s->nonce_s.end());
    s->server_hello.insert(s->server_hello.end(), s->dh_srv_pub.begin(), s->dh_srv_pub.end());
    s->server_hello.insert(s->server_hello.end(), sig.begin(), sig.end());

    s->hs_stage = kStageHello;
    out.emplace_back(static_cast<uint8_t>(kAuthServerHello), s->server_hello);
    LOG_INFO("[AUTH] 已回复签名 ServerHello (%s)", s->peer_key.c_str());
}

void AuthService::on_client_hello(const std::shared_ptr<Session>& s, const uint8_t* payload,
                                  size_t len, std::vector<Reply>& out)
{
    (void)out;
    if (len != kDhPubLen) {
        LOG_WARN("[AUTH] auth_client_hello 长度错误: %zu != %zu", len, kDhPubLen);
        return;
    }

    std::lock_guard<std::mutex> lock(s->hs_mu);

    if (s->hs_stage != kStageHello) {
        LOG_WARN("[AUTH] 非法阶段的 auth_client_hello (stage=%d, %s)",
                 s->hs_stage.load(), s->peer_key.c_str());
        return;
    }
    if (s->dh_srv_priv == nullptr || s->nonce_c.empty() || s->nonce_s.empty()) {
        LOG_WARN("[AUTH] 会话状态不完整：未先收到 auth_hello (%s)", s->peer_key.c_str());
        return;
    }

    s->dh_cli_pub.assign(payload, payload + kDhPubLen);

    EVP_PKEY* cli_pub = make_x25519_pub(s->dh_cli_pub.data(), s->dh_cli_pub.size());
    if (cli_pub == nullptr) {
        LOG_ERR("[AUTH] 构造客户端临时公钥失败");
        return;
    }

    std::vector<uint8_t> ss;
    try {
        ss = ecdh_derive_shared_secret(s->dh_srv_priv, cli_pub);
    } catch (const std::exception& e) {
        EVP_PKEY_free(cli_pub);
        LOG_ERR("[AUTH] ECDH 失败: %s", e.what());
        return;
    }
    EVP_PKEY_free(cli_pub);

    try {
        DirectionalSessionKeys keys = derive_directional_session_keys(ss, s->nonce_c, s->nonce_s);
        secure_wipe(ss);
        // 注意：key_tx / key_rx 的名字是误导的 —— 它们只是 HKDF info="tx"/"rx" 的两路输出，
        // 两端约定 C2S 恒等于 tx、S2C 恒等于 rx。必须与 Linux 服务端、客户端保持同一映射，
        // 否则握手能过、数据面全部解不开。
        s->key_c2s = std::move(keys.key_tx);
        s->key_s2c = std::move(keys.key_rx);
    } catch (const std::exception& e) {
        secure_wipe(ss);
        LOG_ERR("[AUTH] 会话密钥派生失败: %s", e.what());
        return;
    }

    if (s->dh_srv_priv != nullptr) {
        EVP_PKEY_free(s->dh_srv_priv);
        s->dh_srv_priv = nullptr;   // 前向安全：用完即弃
    }
    s->hs_stage = kStageKeys;
    s->enc_ready.store(true);
    LOG_INFO("[AUTH] 加密隧道已建立（阶段2完成，等待身份报文）%s", s->peer_key.c_str());
}

void AuthService::on_identity(const std::shared_ptr<Session>& s, const uint8_t* payload,
                              size_t len, std::vector<Reply>& out)
{
    std::lock_guard<std::mutex> lock(s->hs_mu);

    auto deny = [&](uint8_t reason) {
        out.emplace_back(static_cast<uint8_t>(kIdentityDeny), std::vector<uint8_t>{ reason });
        s->authed.store(false);
    };

    // 已认证：幂等重发 identity_ok（VIP + 前缀）
    if (s->authed.load()) {
        std::vector<uint8_t> ok(5, 0);
        const uint32_t net = htonl(s->vip);
        std::memcpy(ok.data(), &net, 4);
        ok[4] = static_cast<uint8_t>(m_prefix);
        out.emplace_back(static_cast<uint8_t>(kIdentityOk), ok);
        return;
    }

    if (!s->enc_ready.load()) {
        LOG_WARN("[AUTH] 未完成密钥交换就发身份报文，拒绝 (%s)", s->peer_key.c_str());
        deny(kDenyGeneric);
        return;
    }
    if (len < 2 + kIdentityFixed + kSigLen) {
        LOG_WARN("[AUTH] 身份报文过短: %zu", len);
        deny(kDenyGeneric);
        return;
    }

    const uint8_t flags = payload[0];
    const size_t token_len = payload[1];
    if (len < 2 + token_len + kIdentityFixed + kSigLen) {
        LOG_WARN("[AUTH] 身份报文长度不匹配");
        deny(kDenyGeneric);
        return;
    }

    size_t pos = 2;
    const std::string token(reinterpret_cast<const char*>(payload + pos), token_len);
    pos += token_len;

    const uint8_t* body = payload + pos;
    const size_t body_len = len - kSigLen - pos;
    const uint8_t* sig = payload + len - kSigLen;
    if (body_len < kIdentityFixed) {
        deny(kDenyGeneric);
        return;
    }

    const uint8_t* p = body;
    std::vector<uint8_t> nc(p, p + kNonceLen);            p += kNonceLen;
    std::vector<uint8_t> ns(p, p + kNonceLen);            p += kNonceLen;
    std::vector<uint8_t> dc(p, p + kDhPubLen);            p += kDhPubLen;
    std::vector<uint8_t> ds(p, p + kDhPubLen);            p += kDhPubLen;
    std::vector<uint8_t> cli_pub(p, p + kDhPubLen);       p += kDhPubLen;
    const size_t id_len = *p;                             ++p;

    if (body_len != kIdentityFixed + id_len) {
        LOG_WARN("[AUTH] identity payload 长度不匹配: %zu != %zu",
                 body_len, kIdentityFixed + id_len);
        deny(kDenyGeneric);
        return;
    }
    const std::string client_id(reinterpret_cast<const char*>(p), id_len);

    // 会话上下文必须逐字节吻合，否则是重放或串话
    if (nc != s->nonce_c || ns != s->nonce_s || dc != s->dh_cli_pub || ds != s->dh_srv_pub) {
        LOG_WARN("[AUTH] 身份报文会话上下文不匹配，拒绝 (%s)", s->peer_key.c_str());
        deny(kDenyGeneric);
        return;
    }

    EVP_PKEY* cli_key = make_ed25519_pub(cli_pub.data(), cli_pub.size());
    if (cli_key == nullptr) {
        deny(kDenyGeneric);
        return;
    }
    bool sig_ok = false;
    try {
        sig_ok = ed25519_verify(cli_key, body, body_len, sig, kSigLen);
    } catch (const std::exception& e) {
        LOG_WARN("[AUTH] 身份签名校验异常: %s", e.what());
        sig_ok = false;
    }
    EVP_PKEY_free(cli_key);

    if (!sig_ok) {
        LOG_WARN("[AUTH] 客户端身份签名校验失败 peer=%s id=%s",
                 s->peer_key.c_str(), client_id.c_str());
        deny(kDenyGeneric);
        return;
    }

    const std::string hex = to_hex(cli_pub.data(), cli_pub.size());

    if (flags == 1) {
        // 注册模式：一次性令牌换登记
        if (token.empty()) {
            LOG_WARN("[AUTH] 注册模式缺少令牌 peer=%s", s->peer_key.c_str());
            deny(kDenyBadToken);
            return;
        }
        if (!consume_token(token)) {
            LOG_WARN("[AUTH] 注册令牌无效或已使用 peer=%s id=%s",
                     s->peer_key.c_str(), client_id.c_str());
            deny(kDenyBadToken);
            return;
        }
        add_registered(hex);
        LOG_INFO("[AUTH] 客户端注册成功 id=%s (%s)", client_id.c_str(), s->peer_key.c_str());
    } else {
        if (!is_registered(hex)) {
            LOG_WARN("[AUTH] 未注册的客户端身份，拒绝登录 peer=%s id=%s",
                     s->peer_key.c_str(), client_id.c_str());
            deny(kDenyGeneric);
            return;
        }
        LOG_INFO("[AUTH] 客户端登录成功 id=%s (%s)", client_id.c_str(), s->peer_key.c_str());
    }

    // 同一身份重复登录：踢掉旧会话（TCP 直接断，UDP 从表中移除）
    auto victims = m_table.others_with_pubkey(hex, s->id);
    for (auto& v : victims) {
        m_table.remove(v->id);
        const SOCKET sk = v->sock.exchange(INVALID_SOCKET);
        if (sk != INVALID_SOCKET) {
            ::shutdown(sk, SD_BOTH);
            ::closesocket(sk);
        }
        LOG_INFO("[AUTH] 同身份重复登录，已踢掉旧会话 %s", v->peer_key.c_str());
    }

    if (s->vip == 0) {
        const uint32_t vip = m_table.allocate_vip(client_id);
        if (vip == 0) {
            LOG_ERR("[AUTH] 虚拟 IP 池已满，拒绝 %s", client_id.c_str());
            deny(kDenyGeneric);
            return;
        }
        s->vip = vip;
        m_table.bind_vip(vip, s);
    }

    s->client_id = client_id;
    s->cli_pub_hex = hex;
    s->hs_stage = kStageAuthed;
    s->authed.store(true);
    s->touch();

    std::vector<uint8_t> ok(5, 0);
    const uint32_t net = htonl(s->vip);
    std::memcpy(ok.data(), &net, 4);
    ok[4] = static_cast<uint8_t>(m_prefix);
    out.emplace_back(static_cast<uint8_t>(kIdentityOk), ok);

    char vip_str[INET_ADDRSTRLEN]{};
    in_addr a{};
    a.s_addr = htonl(s->vip);
    inet_ntop(AF_INET, &a, vip_str, sizeof(vip_str));
    LOG_INFO("[AUTH] 身份认证通过，放行 TUN 流量：id=%s vip=%s/%d (%s)",
             client_id.c_str(), vip_str, m_prefix, s->peer_key.c_str());
}

std::string fingerprint_of_pem(const std::string& pem)
{
    if (pem.empty()) {
        return {};
    }
    // server/Crypt 只提供按路径加载，这里直接按内存 PEM 解析
    BIO* bio = BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size()));
    if (bio == nullptr) {
        return {};
    }
    EVP_PKEY* key = PEM_read_bio_PUBKEY(bio, nullptr, nullptr, nullptr);
    BIO_free(bio);
    if (key == nullptr) {
        return {};
    }
    std::vector<uint8_t> raw;
    const bool ok = get_raw_pub(key, raw);
    EVP_PKEY_free(key);
    return ok ? to_hex(raw.data(), raw.size()) : std::string();
}

std::string read_text_file(const std::string& path)
{
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        return {};
    }
    std::string content((std::istreambuf_iterator<char>(in)),
                        std::istreambuf_iterator<char>());
    return content;
}

} // namespace svpn
