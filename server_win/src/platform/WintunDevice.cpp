#include "platform/WintunDevice.h"
#include "core/Log.h"

#include <cstring>
#include <vector>

namespace svpn {

namespace {
constexpr DWORD kRingCapacity = 0x400000;   // 4MB，Wintun 允许的最大值

// 清掉本网卡上不属于当前配置的 IPv4 地址。
// Wintun 适配器是持久化的，改过 -a 网段或重装后旧地址会留在网卡上，
// 转发时可能取到旧地址做源，导致"能连上但上不了网"。PC 客户端有同样的清理逻辑。
bool clear_stale_ipv4(const NET_LUID& luid, const std::string& keep_ip, int& removed)
{
    removed = 0;
    PMIB_UNICASTIPADDRESS_TABLE table = nullptr;
    if (::GetUnicastIpAddressTable(AF_INET, &table) != NO_ERROR || table == nullptr) {
        return false;
    }
    for (ULONG i = 0; i < table->NumEntries; ++i) {
        MIB_UNICASTIPADDRESS_ROW row = table->Table[i];
        if (row.InterfaceLuid.Value != luid.Value) {
            continue;
        }
        if (row.Address.si_family != AF_INET) {
            continue;
        }
        char buf[INET_ADDRSTRLEN]{};
        if (::inet_ntop(AF_INET, &row.Address.Ipv4.sin_addr, buf, sizeof(buf)) == nullptr) {
            continue;
        }
        if (keep_ip == buf) {
            continue;
        }
        if (::DeleteUnicastIpAddressEntry(&row) == NO_ERROR) {
            ++removed;
            LOG_INFO("[TUN] 已清理残留地址 %s", buf);
        } else {
            LOG_WARN("[TUN] 清理残留地址 %s 失败: %lu", buf, ::GetLastError());
        }
    }
    ::FreeMibTable(table);
    return true;
}

std::wstring utf8_to_wide(const std::string& s)
{
    if (s.empty()) return std::wstring();
    const int n = ::MultiByteToWideChar(CP_UTF8, 0, s.c_str(), -1, nullptr, 0);
    if (n <= 0) return std::wstring();
    std::wstring out(static_cast<size_t>(n - 1), L'\0');
    ::MultiByteToWideChar(CP_UTF8, 0, s.c_str(), -1, out.data(), n);
    return out;
}
} // namespace

WintunDevice::~WintunDevice()
{
    close();
}

bool WintunDevice::load_api()
{
    if (m_dll != nullptr) {
        return true;
    }
    m_dll = ::LoadLibraryW(L"wintun.dll");
    if (m_dll == nullptr) {
        LOG_ERR("[TUN] 加载 wintun.dll 失败 err=%lu（dll 必须与 exe 同目录）", ::GetLastError());
        return false;
    }
    auto get = [this](const char* name) -> FARPROC {
        FARPROC p = ::GetProcAddress(m_dll, name);
        if (p == nullptr) {
            LOG_ERR("[TUN] wintun.dll 缺少导出函数 %s", name);
        }
        return p;
    };
    m_create_adapter = reinterpret_cast<WINTUN_CREATE_ADAPTER_FUNC*>(get("WintunCreateAdapter"));
    m_close_adapter  = reinterpret_cast<WINTUN_CLOSE_ADAPTER_FUNC*>(get("WintunCloseAdapter"));
    m_get_luid       = reinterpret_cast<WINTUN_GET_ADAPTER_LUID_FUNC*>(get("WintunGetAdapterLUID"));
    m_start_session  = reinterpret_cast<WINTUN_START_SESSION_FUNC*>(get("WintunStartSession"));
    m_end_session    = reinterpret_cast<WINTUN_END_SESSION_FUNC*>(get("WintunEndSession"));
    m_get_read_event = reinterpret_cast<WINTUN_GET_READ_WAIT_EVENT_FUNC*>(get("WintunGetReadWaitEvent"));
    m_receive        = reinterpret_cast<WINTUN_RECEIVE_PACKET_FUNC*>(get("WintunReceivePacket"));
    m_release        = reinterpret_cast<WINTUN_RELEASE_RECEIVE_PACKET_FUNC*>(get("WintunReleaseReceivePacket"));
    m_allocate       = reinterpret_cast<WINTUN_ALLOCATE_SEND_PACKET_FUNC*>(get("WintunAllocateSendPacket"));
    m_send           = reinterpret_cast<WINTUN_SEND_PACKET_FUNC*>(get("WintunSendPacket"));

    const bool ok = m_create_adapter && m_close_adapter && m_get_luid && m_start_session &&
                    m_end_session && m_get_read_event && m_receive && m_release &&
                    m_allocate && m_send;
    if (!ok) {
        ::FreeLibrary(m_dll);
        m_dll = nullptr;
        return false;
    }
    return true;
}

bool WintunDevice::open(const std::string& name_utf8, const std::string& ip, int prefix, int mtu)
{
    if (!load_api()) {
        return false;
    }

    const std::wstring name = utf8_to_wide(name_utf8);
    m_adapter = m_create_adapter(name.c_str(), L"ScholarVPN Server", nullptr);
    if (m_adapter == nullptr) {
        const DWORD err = ::GetLastError();
        LOG_ERR("[TUN] WintunCreateAdapter 失败 err=%lu%s", err,
                err == ERROR_ACCESS_DENIED ? "（需要以管理员身份运行）" : "");
        return false;
    }

    m_session = m_start_session(m_adapter, kRingCapacity);
    if (m_session == nullptr) {
        LOG_ERR("[TUN] WintunStartSession 失败 err=%lu", ::GetLastError());
        close();
        return false;
    }
    m_read_event = m_get_read_event(m_session);
    if (m_read_event == nullptr) {
        LOG_ERR("[TUN] WintunGetReadWaitEvent 失败");
        close();
        return false;
    }

    NET_LUID luid{};
    m_get_luid(m_adapter, &luid);
    if (!configure_interface(luid, ip, prefix, mtu)) {
        // 配置失败不直接放弃：TUN 句柄仍然可读写，但客户端会连不通，必须显式提示
        LOG_ERR("[TUN] 网卡地址配置失败（ip=%s/%d mtu=%d），隧道无法工作", ip.c_str(), prefix, mtu);
        close();
        return false;
    }

    LOG_INFO("[TUN] 已创建 %s，地址 %s/%d，MTU %d", name_utf8.c_str(), ip.c_str(), prefix, mtu);
    return true;
}

bool WintunDevice::configure_interface(const NET_LUID& luid, const std::string& ip,
                                       int prefix, int mtu)
{
    // 先清残留：适配器持久化，上一次运行（或旧配置）的地址可能还挂着
    int removed = 0;
    if (clear_stale_ipv4(luid, ip, removed) && removed > 0) {
        LOG_INFO("[TUN] 已清理 %d 个不属于当前配置的残留地址", removed);
    }

    MIB_UNICASTIPADDRESS_ROW row{};
    ::InitializeUnicastIpAddressEntry(&row);
    row.InterfaceLuid = luid;
    row.Address.si_family = AF_INET;
    if (::inet_pton(AF_INET, ip.c_str(), &row.Address.Ipv4.sin_addr) != 1) {
        return false;
    }
    row.OnLinkPrefixLength = static_cast<UINT8>(prefix);
    row.DadState = IpDadStatePreferred;
    row.SkipAsSource = FALSE;

    const DWORD rc = ::CreateUnicastIpAddressEntry(&row);
    if (rc != NO_ERROR && rc != ERROR_OBJECT_ALREADY_EXISTS) {
        LOG_ERR("[TUN] CreateUnicastIpAddressEntry 失败: %lu", rc);
        return false;
    }

    // 设置 MTU 并回读确认。
    // Wintun 的默认 MTU 是 1500，若没设上，超过 1400 的包会在 Frame::build_frame 被拒，
    // 症状是「能 ping、能开小网页、大页面卡死」——带病运行比直接报错更难查。
    // 但刚 CreateAdapter 完接口可能还没就绪，Get/Set 会瞬时失败，
    // 所以重试若干次再判定，避免在正常机器上误杀启动。
    ULONG applied = 0;
    DWORD last_err = NO_ERROR;
    bool mtu_ok = false;
    for (int attempt = 0; attempt < 10; ++attempt) {
        MIB_IPINTERFACE_ROW ifrow{};
        ::InitializeIpInterfaceEntry(&ifrow);
        ifrow.InterfaceLuid = luid;
        ifrow.Family = AF_INET;

        last_err = ::GetIpInterfaceEntry(&ifrow);
        if (last_err == NO_ERROR) {
            ifrow.NlMtu = static_cast<ULONG>(mtu);
            ifrow.SitePrefixLength = 0;
            last_err = ::SetIpInterfaceEntry(&ifrow);
            if (last_err == NO_ERROR) {
                MIB_IPINTERFACE_ROW chk{};
                ::InitializeIpInterfaceEntry(&chk);
                chk.InterfaceLuid = luid;
                chk.Family = AF_INET;
                if (::GetIpInterfaceEntry(&chk) == NO_ERROR) {
                    applied = chk.NlMtu;
                    if (chk.NlMtu == static_cast<ULONG>(mtu)) {
                        mtu_ok = true;
                        break;
                    }
                }
            }
        }
        ::Sleep(50);
    }

    if (!mtu_ok) {
        LOG_ERR("[TUN] MTU 设置失败（期望 %d，实际 %lu，错误码 %lu）。"
                "超过 1400 的包会被丢弃，表现为「能 ping 不能开网页」，拒绝启动",
                mtu, applied, last_err);
        return false;
    }
    LOG_INFO("[TUN] MTU 已生效: %lu", applied);
    return true;
}

void WintunDevice::start_reader(std::function<void(const uint8_t*, size_t)> cb)
{
    if (m_session == nullptr || m_reading.load()) {
        return;
    }
    m_cb = std::move(cb);
    m_reading.store(true);
    m_thread = std::thread([this]() {
        while (m_reading.load()) {
            const DWORD wait = ::WaitForSingleObject(m_read_event, 200);
            if (!m_reading.load()) {
                break;
            }
            if (wait != WAIT_OBJECT_0) {
                continue;
            }
            for (;;) {
                DWORD size = 0;
                BYTE* pkt = m_receive(m_session, &size);
                if (pkt == nullptr) {
                    break;   // ERROR_NO_MORE_ITEMS
                }
                if (m_cb) {
                    m_cb(pkt, size);
                }
                m_release(m_session, pkt);
            }
        }
    });
}

void WintunDevice::stop_reader()
{
    m_reading.store(false);
    if (m_thread.joinable()) {
        m_thread.join();
    }
}

bool WintunDevice::write_packet(const uint8_t* data, size_t len)
{
    if (m_session == nullptr || data == nullptr || len == 0) {
        return false;
    }
    BYTE* pkt = m_allocate(m_session, static_cast<DWORD>(len));
    if (pkt == nullptr) {
        LOG_PKT("[TUN] WintunAllocateSendPacket 失败（ring 满？）");
        return false;
    }
    std::memcpy(pkt, data, len);
    m_send(m_session, pkt);
    return true;
}

void WintunDevice::close()
{
    stop_reader();
    if (m_session != nullptr && m_end_session != nullptr) {
        m_end_session(m_session);
        m_session = nullptr;
    }
    m_read_event = nullptr;
    if (m_adapter != nullptr && m_close_adapter != nullptr) {
        m_close_adapter(m_adapter);
        m_adapter = nullptr;
    }
    if (m_dll != nullptr) {
        ::FreeLibrary(m_dll);
        m_dll = nullptr;
    }
}

} // namespace svpn
