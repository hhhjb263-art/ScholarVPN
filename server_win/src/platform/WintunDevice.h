#pragma once

#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00   // netioapi.h 的 MIB_UNICASTIPADDRESS_ROW 需要 Vista+
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <netioapi.h>

#include "wintun.h"

#include <atomic>
#include <cstdint>
#include <functional>
#include <string>
#include <thread>

namespace svpn {

// Wintun 虚拟网卡封装。
// 注意：Wintun 是 ring buffer + 事件唤醒，不是 overlapped IO，
// 因此 TUN 收包走独立线程，不挂在完成端口上 —— IOCP 只管 socket。
class WintunDevice {
public:
    WintunDevice() = default;
    ~WintunDevice();

    WintunDevice(const WintunDevice&) = delete;
    WintunDevice& operator=(const WintunDevice&) = delete;

    bool open(const std::string& name_utf8, const std::string& ip, int prefix, int mtu);
    void close();

    bool write_packet(const uint8_t* data, size_t len);

    void start_reader(std::function<void(const uint8_t*, size_t)> cb);
    void stop_reader();

    bool is_open() const { return m_session != nullptr; }

private:
    bool load_api();
    bool configure_interface(const NET_LUID& luid, const std::string& ip, int prefix, int mtu);

    HMODULE m_dll{ nullptr };
    WINTUN_ADAPTER_HANDLE m_adapter{ nullptr };
    WINTUN_SESSION_HANDLE m_session{ nullptr };
    HANDLE m_read_event{ nullptr };

    WINTUN_CREATE_ADAPTER_FUNC*   m_create_adapter{ nullptr };
    WINTUN_CLOSE_ADAPTER_FUNC*    m_close_adapter{ nullptr };
    WINTUN_GET_ADAPTER_LUID_FUNC* m_get_luid{ nullptr };
    WINTUN_START_SESSION_FUNC*    m_start_session{ nullptr };
    WINTUN_END_SESSION_FUNC*      m_end_session{ nullptr };
    WINTUN_GET_READ_WAIT_EVENT_FUNC* m_get_read_event{ nullptr };
    WINTUN_RECEIVE_PACKET_FUNC*   m_receive{ nullptr };
    WINTUN_RELEASE_RECEIVE_PACKET_FUNC* m_release{ nullptr };
    WINTUN_ALLOCATE_SEND_PACKET_FUNC*   m_allocate{ nullptr };
    WINTUN_SEND_PACKET_FUNC*      m_send{ nullptr };

    std::function<void(const uint8_t*, size_t)> m_cb;
    std::thread m_thread;
    std::atomic<bool> m_reading{ false };
};

} // namespace svpn
