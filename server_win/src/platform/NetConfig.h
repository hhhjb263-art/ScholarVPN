#pragma once

#include <string>

namespace svpn {

// 数据面能否出网，取决于两件事：
//   1) 内核 IP 转发（Windows 默认关闭）
//   2) SNAT（把 10.8.0.0/24 转成出口网卡地址）
// 两者缺一个，表现都是"客户端连上了但上不了网"，且服务端没有任何报错——
// 所以必须显式检测并展示，不能靠猜。

struct NetStatus {
    bool elevated{ false };        // 当前进程是否管理员
    bool ip_router{ false };       // 注册表 IPEnableRouter 是否为 1
    int  forwarding_ifaces{ -1 };  // 已开启转发的接口数；-1 = 未查询
    bool winnat_cmdlet{ false };   // 本机是否存在可用的 NetNat（WinNAT）
    bool nat_present{ false };     // 是否已存在本服务创建的 NAT
    std::string nat_prefix;        // 已存在的 NAT 内部网段
    std::string os_name;           // 例：Windows 11 Pro / Windows Server 2022
    std::string detail;            // 最近一次探测/操作的原始输出（给 UI 显示）
};

bool is_elevated();

// query_nat=false 时跳过调 PowerShell（启动阶段用，避免拖慢界面）
NetStatus probe_net(bool query_nat);

// 下面三个都需要管理员；失败时 err 带可读原因
bool enable_forwarding(std::string& err);
bool enable_nat(const std::string& internal_cidr, std::string& err);
bool remove_nat(std::string& err);

} // namespace svpn
