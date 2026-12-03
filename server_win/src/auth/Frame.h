#pragma once

#include "core/Protocol.h"

#include <winsock2.h>   // htons / htonl / ntohs / ntohl

#include <cstdint>
#include <string>
#include <vector>

namespace svpn {

// 是否需要加密的类型集合，与 Linux 服务端 send_packet 的判断完全一致
bool is_encrypted_type(uint8_t type);

// 组帧：encrypt=true 时 payload = nonce(12) || AES-256-GCM([inner_type][data]) || tag(16)，
// AAD 是 12 字节隧道头本身（含 seq），因此头字段被篡改必然解密失败。
bool build_frame(const std::vector<uint8_t>& key,
                 bool encrypt,
                 uint8_t version,
                 uint8_t type,
                 const uint8_t* data,
                 size_t len,
                 uint32_t seq,
                 std::vector<uint8_t>& out);

// 只做头部校验，不拷贝载荷；payload 指向 buf 内部
bool parse_header(const uint8_t* buf, size_t n,
                  TunnelHeader& hdr,
                  const uint8_t*& payload,
                  size_t& payload_len);

// 解密后得到 [inner_type][data...]
bool open_encrypted(const std::vector<uint8_t>& key,
                    const TunnelHeader& hdr,
                    const uint8_t* payload,
                    size_t payload_len,
                    std::vector<uint8_t>& plain);

std::string to_hex(const uint8_t* data, size_t len);

} // namespace svpn
