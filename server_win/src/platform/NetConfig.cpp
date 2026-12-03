#include "platform/NetConfig.h"
#include "core/Log.h"

#include <windows.h>

#include <cstdio>
#include <cstdlib>
#include <string>
#include <vector>

namespace svpn {

namespace {

std::wstring to_wide(const std::string& s)
{
    if (s.empty()) return {};
    const int n = ::MultiByteToWideChar(CP_UTF8, 0, s.c_str(), -1, nullptr, 0);
    if (n <= 0) return {};
    std::wstring w(static_cast<size_t>(n - 1), L'\0');
    ::MultiByteToWideChar(CP_UTF8, 0, s.c_str(), -1, w.data(), n);
    return w;
}

std::string to_utf8(const std::wstring& w)
{
    if (w.empty()) return {};
    const int n = ::WideCharToMultiByte(CP_UTF8, 0, w.c_str(), -1, nullptr, 0, nullptr, nullptr);
    if (n <= 0) return {};
    std::string s(static_cast<size_t>(n - 1), '\0');
    ::WideCharToMultiByte(CP_UTF8, 0, w.c_str(), -1, s.data(), n, nullptr, nullptr);
    return s;
}

std::string trim(std::string s)
{
    while (!s.empty() && (s.back() == '\r' || s.back() == '\n' || s.back() == ' ' || s.back() == '\t')) {
        s.pop_back();
    }
    size_t i = 0;
    while (i < s.size() && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r' || s[i] == '\n')) ++i;
    return s.substr(i);
}

// 跑一条 PowerShell 命令，捕获 stdout+stderr。
// 前置 OutputEncoding=UTF8，否则中文输出在管道里会是 GBK，显示成乱码。
bool run_powershell(const std::string& body, std::string& out, DWORD& exit_code)
{
    out.clear();
    exit_code = static_cast<DWORD>(-1);

    const std::wstring args =
        L"-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "
        L"\"$OutputEncoding=[Console]::OutputEncoding=[Text.Encoding]::UTF8; " +
        to_wide(body) + L"\"";

    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;

    HANDLE rd = nullptr;
    HANDLE wr = nullptr;
    if (!::CreatePipe(&rd, &wr, &sa, 0)) {
        return false;
    }
    ::SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    si.hStdOutput = wr;
    si.hStdError = wr;

    PROCESS_INFORMATION pi{};
    std::wstring cmd = L"powershell.exe " + args;
    std::vector<wchar_t> buf(cmd.begin(), cmd.end());
    buf.push_back(L'\0');

    const BOOL ok = ::CreateProcessW(nullptr, buf.data(), nullptr, nullptr, TRUE,
                                     CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
    ::CloseHandle(wr);
    if (!ok) {
        ::CloseHandle(rd);
        return false;
    }

    char tmp[4096];
    DWORD n = 0;
    while (::ReadFile(rd, tmp, sizeof(tmp), &n, nullptr) && n > 0) {
        out.append(tmp, n);
    }
    ::WaitForSingleObject(pi.hProcess, 30000);
    ::GetExitCodeProcess(pi.hProcess, &exit_code);
    ::CloseHandle(pi.hProcess);
    ::CloseHandle(pi.hThread);
    ::CloseHandle(rd);

    out = trim(out);
    return true;
}

DWORD read_reg_dword(const wchar_t* subkey, const wchar_t* name, DWORD def)
{
    DWORD value = def;
    DWORD size = sizeof(value);
    if (::RegGetValueW(HKEY_LOCAL_MACHINE, subkey, name, RRF_RT_REG_DWORD, nullptr,
                       &value, &size) != ERROR_SUCCESS) {
        return def;
    }
    return value;
}

std::string read_reg_string(const wchar_t* subkey, const wchar_t* name)
{
    wchar_t buf[512]{};
    DWORD size = sizeof(buf);
    if (::RegGetValueW(HKEY_LOCAL_MACHINE, subkey, name, RRF_RT_REG_SZ, nullptr,
                       buf, &size) != ERROR_SUCCESS) {
        return {};
    }
    return to_utf8(buf);
}

bool looks_like_missing_cmdlet(const std::string& s)
{
    return s.find("无法识别") != std::string::npos ||
           s.find("not recognized") != std::string::npos ||
           s.find("指定的类不存在") != std::string::npos ||
           s.find("Invalid class") != std::string::npos ||
           s.find("CommandNotFoundException") != std::string::npos;
}

} // namespace

bool is_elevated()
{
    HANDLE token = nullptr;
    if (!::OpenProcessToken(::GetCurrentProcess(), TOKEN_QUERY, &token)) {
        return false;
    }
    TOKEN_ELEVATION elevation{};
    DWORD size = sizeof(elevation);
    const BOOL ok = ::GetTokenInformation(token, TokenElevation, &elevation, size, &size);
    ::CloseHandle(token);
    return ok && elevation.TokenIsElevated != 0;
}

NetStatus probe_net(bool query_nat)
{
    NetStatus st;
    st.elevated = is_elevated();
    st.ip_router = read_reg_dword(L"SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters",
                                  L"IPEnableRouter", 0) != 0;
    st.os_name = read_reg_string(L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion",
                                 L"ProductName");

    if (!query_nat) {
        return st;
    }

    std::string out;
    DWORD code = 0;
    if (!run_powershell(
            "Get-NetNat -ErrorAction Stop | ForEach-Object { $_.Name + '|' + $_.InternalIPInterfaceAddressPrefix }",
            out, code)) {
        st.detail = "无法启动 PowerShell，跳过 NAT 检测";
        return st;
    }

    // 顺便查一下真实转发状态：注册表 IPEnableRouter 是按网卡的旧开关，
    // 实际生效的是 Get-NetIPInterface 的 Forwarding 字段
    {
        std::string fout;
        DWORD fcode = 0;
        if (run_powershell(
                "(Get-NetIPInterface -AddressFamily IPv4 | "
                "Where-Object { $_.Forwarding -eq 'Enabled' } | Measure-Object).Count",
                fout, fcode) && fcode == 0) {
            st.forwarding_ifaces = std::atoi(fout.c_str());
        }
    }

    if (code == 0 && !out.empty()) {
        st.winnat_cmdlet = true;
        st.nat_present = true;
        // 多行时取第一行
        const size_t nl = out.find('\n');
        const std::string first = trim(nl == std::string::npos ? out : out.substr(0, nl));
        const size_t bar = first.find('|');
        st.nat_prefix = (bar == std::string::npos) ? first : trim(first.substr(bar + 1));
        st.detail = first;
    } else if (looks_like_missing_cmdlet(out)) {
        st.winnat_cmdlet = false;
        st.nat_present = false;
        st.detail = "本机没有可用的 NetNat（WinNAT 仅 Windows Server 提供）";
    } else {
        // 命令存在但没有 NAT 条目
        st.winnat_cmdlet = true;
        st.nat_present = false;
        st.detail = out.empty() ? "尚未配置 NAT" : out;
    }
    return st;
}

bool enable_forwarding(std::string& err)
{
    if (!is_elevated()) {
        err = "需要管理员权限";
        return false;
    }
    std::string out;
    DWORD code = 0;
    if (!run_powershell(
            "Set-NetIPInterface -Forwarding Enabled -AddressFamily IPv4 -ErrorAction Stop; "
            "Write-Output 'ok'",
            out, code)) {
        err = "无法启动 PowerShell";
        return false;
    }
    if (code != 0) {
        err = out.empty() ? "Set-NetIPInterface 失败" : out;
        LOG_ERR("[NET] 启用 IP 转发失败: %s", err.c_str());
        return false;
    }
    LOG_INFO("[NET] 已启用 IPv4 转发（Set-NetIPInterface -Forwarding Enabled）");
    return true;
}

bool enable_nat(const std::string& internal_cidr, std::string& err)
{
    if (!is_elevated()) {
        err = "需要管理员权限";
        return false;
    }
    if (internal_cidr.empty()) {
        err = "内部网段为空";
        return false;
    }

    std::string out;
    DWORD code = 0;
    const std::string body =
        "if (Get-NetNat -Name ScholarVPN -ErrorAction SilentlyContinue) { "
        "  Write-Output 'exists' "
        "} else { "
        "  New-NetNat -Name ScholarVPN -InternalIPInterfaceAddressPrefix '" + internal_cidr +
        "' -ErrorAction Stop | Out-Null; Write-Output 'created' }";

    if (!run_powershell(body, out, code)) {
        err = "无法启动 PowerShell";
        return false;
    }

    if (looks_like_missing_cmdlet(out)) {
        err = "本机没有 WinNAT（NetNat），无法做 SNAT。\n"
              "WinNAT 只在 Windows Server 上提供；客户机系统请改由上游设备做 NAT。";
        LOG_ERR("[NET] 配置 NAT 失败: %s", err.c_str());
        return false;
    }
    if (code != 0) {
        err = out.empty() ? "New-NetNat 失败" : out;
        LOG_ERR("[NET] 配置 NAT 失败: %s", err.c_str());
        return false;
    }

    LOG_INFO("[NET] NAT 就绪：%s（%s）", internal_cidr.c_str(),
             out.find("exists") != std::string::npos ? "已存在，复用" : "已创建");
    return true;
}

bool remove_nat(std::string& err)
{
    if (!is_elevated()) {
        err = "需要管理员权限";
        return false;
    }
    std::string out;
    DWORD code = 0;
    if (!run_powershell(
            "Remove-NetNat -Name ScholarVPN -Confirm:$false -ErrorAction Stop; Write-Output 'ok'",
            out, code)) {
        err = "无法启动 PowerShell";
        return false;
    }
    if (code != 0) {
        err = out.empty() ? "Remove-NetNat 失败" : out;
        return false;
    }
    LOG_INFO("[NET] 已移除 NAT");
    return true;
}

} // namespace svpn
