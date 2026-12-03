#include "auth/Frame.h"
#include "core/Log.h"

#include <cstring>

#include "crypt.h"   // 复用 server/Crypt/crypt.cpp，保证与 Linux 端算法/参数一致

namespace svpn {

bool is_encrypted_type(uint8_t type)
{
    switch (type) {
    case kData:
    case kHeart:
    case kHeartResponse:
    case kIdentity:
    case kIdentityOk:
    case kIdentityDeny:
    case kDisconnect:
        return true;
    default:
        return false;
    }
}

bool build_frame(const std::vector<uint8_t>& key,
                 bool encrypt,
                 uint8_t version,
                 uint8_t type,
                 const uint8_t* data,
                 size_t len,
                 uint32_t seq,
                 std::vector<uint8_t>& out)
{
    if (len > kMaxDataPayload) {
        return false;
    }

    const size_t sealed_len = encrypt ? (1 + len + kAesNonceLen + kAesTagLen) : len;
    if (sealed_len > kMaxPayloadLen) {
        return false;
    }

    out.resize(kHeaderLen + sealed_len);
    TunnelHeader hdr{};
    hdr.magic = kMagic;                       // 主机序，与客户端一致
    hdr.version = version;
    hdr.type = type;
    hdr.payload_len = htons(static_cast<uint16_t>(sealed_len));
    hdr.sequence = htonl(seq);
    std::memcpy(out.data(), &hdr, kHeaderLen);

    if (!encrypt) {
        if (len != 0) {
            std::memcpy(out.data() + kHeaderLen, data, len);
        }
        return true;
    }

    size_t written = 0;
    try {
        written = aes256_gcm_seal(key,
                                  &type, 1,                    // [inner_type]
                                  len ? data : nullptr, len,   // [data]
                                  out.data(), kHeaderLen,      // AAD = 隧道头
                                  out.data() + kHeaderLen, out.size() - kHeaderLen);
    } catch (const std::exception& e) {
        LOG_ERR("[FRAME] 加密失败: %s", e.what());
        return false;
    }
    if (written != sealed_len) {
        LOG_ERR("[FRAME] 加密长度异常: %zu != %zu", written, sealed_len);
        return false;
    }
    return true;
}

bool parse_header(const uint8_t* buf, size_t n,
                  TunnelHeader& hdr,
                  const uint8_t*& payload,
                  size_t& payload_len)
{
    if (buf == nullptr || n < kHeaderLen) {
        return false;
    }
    std::memcpy(&hdr, buf, kHeaderLen);
    if (hdr.magic != kMagic) {
        return false;
    }
    payload_len = ntohs(hdr.payload_len);
    if (payload_len > kMaxPayloadLen) {
        return false;
    }
    if (n < kHeaderLen + payload_len) {
        return false;   // TCP 上半包，交给调用方继续攒
    }
    payload = buf + kHeaderLen;
    return true;
}

bool open_encrypted(const std::vector<uint8_t>& key,
                    const TunnelHeader& hdr,
                    const uint8_t* payload,
                    size_t payload_len,
                    std::vector<uint8_t>& plain)
{
    if (key.size() != AES256_KEY_LEN) {
        return false;
    }
    const uint32_t seq_host = ntohl(hdr.sequence);
    (void)seq_host;

    plain.resize(kMaxDataPayload + 1);
    size_t n = 0;
    try {
        n = aes256_gcm_open(key,
                            payload, payload_len,
                            reinterpret_cast<const uint8_t*>(&hdr), kHeaderLen,
                            plain.data(), plain.size());
    } catch (const std::exception& e) {
        LOG_PKT("[FRAME] 解密异常: %s", e.what());
        return false;
    }
    if (n == 0) {
        return false;
    }
    plain.resize(n);
    return true;
}

std::string to_hex(const uint8_t* data, size_t len)
{
    static const char* k = "0123456789abcdef";
    std::string out;
    out.reserve(len * 2);
    for (size_t i = 0; i < len; ++i) {
        out.push_back(k[(data[i] >> 4) & 0x0F]);
        out.push_back(k[data[i] & 0x0F]);
    }
    return out;
}

} // namespace svpn
