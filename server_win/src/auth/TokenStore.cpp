#include "auth/TokenStore.h"
#include "core/Log.h"

#include "crypt.h"

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <set>

namespace svpn {

namespace {

std::mutex g_mu;

std::string normalize(std::string s)
{
    while (!s.empty() && (s.back() == '\r' || s.back() == '\n' || s.back() == ' ' || s.back() == '\t')) {
        s.pop_back();
    }
    return s;
}

bool load_locked(const std::string& path, std::set<std::string>& out)
{
    out.clear();
    std::ifstream in(path);
    if (!in) {
        return false;   // 文件不存在 = 没有令牌，不算错误
    }
    std::string line;
    while (std::getline(in, line)) {
        const std::string t = normalize(line);
        if (!t.empty()) {
            out.insert(t);
        }
    }
    return true;
}

bool save_locked(const std::string& path, const std::set<std::string>& in)
{
    std::error_code ec;
    const std::filesystem::path p(path);
    if (p.has_parent_path()) {
        std::filesystem::create_directories(p.parent_path(), ec);
    }
    std::ofstream f(path, std::ios::binary | std::ios::trunc);
    if (!f) {
        LOG_ERR("[TOKEN] 写入失败: %s", path.c_str());
        return false;
    }
    for (const auto& t : in) {
        f << t << "\n";
    }
    f.flush();
    return static_cast<bool>(f);
}

} // namespace

std::vector<std::string> token_list(const std::string& path)
{
    std::lock_guard<std::mutex> lock(g_mu);
    std::set<std::string> s;
    load_locked(path, s);
    return std::vector<std::string>(s.begin(), s.end());
}

std::vector<std::string> token_generate(const std::string& path, int count)
{
    if (count <= 0) {
        return {};
    }
    if (count > 1000) {
        count = 1000;
    }
    std::lock_guard<std::mutex> lock(g_mu);
    std::set<std::string> s;
    load_locked(path, s);

    std::vector<std::string> made;
    made.reserve(static_cast<size_t>(count));
    for (int i = 0; i < count; ++i) {
        // generate_register_token 返回 64 位 hex；理论上不会撞，撞了就再取一次
        std::string t = generate_register_token();
        for (int retry = 0; s.count(t) != 0 && retry < 4; ++retry) {
            t = generate_register_token();
        }
        s.insert(t);
        made.push_back(t);
    }
    save_locked(path, s);
    LOG_INFO("[TOKEN] 已生成 %d 个注册令牌（当前共 %zu 个）", count, s.size());
    return made;
}

bool token_remove(const std::string& path, const std::string& token)
{
    std::lock_guard<std::mutex> lock(g_mu);
    std::set<std::string> s;
    load_locked(path, s);
    const std::string t = normalize(token);
    if (s.erase(t) == 0) {
        return false;
    }
    save_locked(path, s);
    return true;
}

bool token_consume(const std::string& path, const std::string& token)
{
    std::lock_guard<std::mutex> lock(g_mu);
    std::set<std::string> s;
    load_locked(path, s);
    if (s.erase(token) == 0) {
        return false;
    }
    save_locked(path, s);
    return true;
}

} // namespace svpn
