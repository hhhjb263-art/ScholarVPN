#pragma once

// 线协议定义：与客户端 src/tunnel_protoco.h、Linux 服务端 server/Buffer/tunnel_protoco.h 逐字节一致。
// 改这里等于改协议，客户端必须同步 —— 不要顺手改。

#include <cstddef>
#include <cstdint>

namespace svpn {

constexpr uint32_t kMagic = 0x4D56504E;   // 'MVPN'，主机序写入（两端均小端）
constexpr uint8_t  kVerUdp = 1;
constexpr uint8_t  kVerTcp = 2;

enum MsgType : uint8_t {
    kHandRequest    = 0,
    kHandResponse   = 1,
    kData           = 2,
    kHeart          = 3,
    kHeartResponse  = 4,
    kDisconnect     = 5,
    kKeyExchange    = 6,
    kKeyResponse    = 7,
    kAuthHello      = 8,
    kAuthServerHello = 9,
    kAuthClientHello = 10,
    kIdentity       = 11,
    kIdentityOk     = 12,
    kIdentityDeny   = 13,
};

#pragma pack(push, 1)
struct TunnelHeader {
    uint32_t magic;
    uint8_t  version;
    uint8_t  type;
    uint16_t payload_len;
    uint32_t sequence;
};
#pragma pack(pop)

static_assert(sizeof(TunnelHeader) == 12, "隧道头必须 12 字节");

constexpr size_t kHeaderLen       = sizeof(TunnelHeader);
constexpr size_t kMaxPayloadLen   = 1429;   // 单帧载荷上限（含 GCM nonce/tag）
constexpr size_t kMaxDataPayload  = 1400;
constexpr size_t kMaxPacket       = kHeaderLen + kMaxPayloadLen;

constexpr size_t kNonceLen        = 16;
constexpr size_t kDhPubLen        = 32;
constexpr size_t kSigLen          = 64;
constexpr size_t kServerHelloLen  = kNonceLen + kDhPubLen + kSigLen;                 // 112
constexpr size_t kClientHelloLen  = kDhPubLen;                                        // 32
constexpr size_t kIdentityFixed   = kNonceLen * 2 + kDhPubLen * 3 + 1;                // 129

constexpr size_t kAesNonceLen     = 12;
constexpr size_t kAesTagLen       = 16;
constexpr uint32_t kSeqRekeyLimit = 0x80000000u;

constexpr uint64_t kHeartbeatIntervalMs = 10'000;
constexpr uint64_t kHeartbeatTimeoutMs  = 30'000;
constexpr uint64_t kHandshakeTimeoutMs  = 30'000;

constexpr size_t kMaxSessionsPerIp = 8;
constexpr size_t kVipLeaseQueueMax = 4096;

// 握手阶段：与 Linux 服务端 Session::hs_stage 对齐
enum HandshakeStage : int {
    kStageNone      = 0,
    kStageHello     = 1,
    kStageKeys      = 2,
    kStageAuthed    = 3,
};

// 拒绝原因码（与客户端 auth_deny_reason 对齐）
enum DenyReason : uint8_t {
    kDenyGeneric     = 0,   // 未注册 / 签名失败 / 上下文不匹配
    kDenyBadToken    = 1,   // 注册令牌无效或已使用
    kDenyOutOfScope  = 2,   // 超配额 / 过期 / 被拉黑
};

} // namespace svpn
