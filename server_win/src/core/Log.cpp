#include "core/Log.h"

#include <atomic>
#include <chrono>
#include <cstring>
#include <memory>
#include <mutex>

namespace svpn {

namespace {
std::atomic<bool> g_packet_log{ false };
std::mutex g_log_mutex;
std::shared_ptr<LogSink> g_sink;   // shared_ptr 便于在锁外安全调用

const char* level_tag(LogLevel l)
{
    switch (l) {
    case LogLevel::Info:  return "INFO";
    case LogLevel::Warn:  return "WARN";
    case LogLevel::Error: return "ERR ";
    }
    return "????";
}
} // namespace

void log_set_packet(bool on) { g_packet_log.store(on); }
bool log_packet_enabled() { return g_packet_log.load(); }

void log_set_sink(LogSink sink)
{
    std::lock_guard<std::mutex> lock(g_log_mutex);
    if (sink) {
        g_sink = std::make_shared<LogSink>(std::move(sink));
    } else {
        g_sink.reset();
    }
}

void log_write(LogLevel level, const char* fmt, ...)
{
    char body[2048];
    va_list ap;
    va_start(ap, fmt);
    std::vsnprintf(body, sizeof(body), fmt, ap);
    va_end(ap);

    // %m-%d %H:%M:%S.mmm
    const auto now = std::chrono::system_clock::now();
    const auto t = std::chrono::system_clock::to_time_t(now);
    const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                        now.time_since_epoch()).count() % 1000;

    std::tm tmv{};
    localtime_s(&tmv, &t);

    char line[2200];
    std::snprintf(line, sizeof(line), "%02d-%02d %02d:%02d:%02d.%03d [%s] %s",
                  tmv.tm_mon + 1, tmv.tm_mday, tmv.tm_hour, tmv.tm_min, tmv.tm_sec,
                  static_cast<int>(ms), level_tag(level), body);

    std::shared_ptr<LogSink> sink;
    {
        std::lock_guard<std::mutex> lock(g_log_mutex);
        std::fputs(line, stderr);
        if (std::strchr(line, '\n') == nullptr) {
            std::fputc('\n', stderr);
        }
        std::fflush(stderr);
        sink = g_sink;
    }

    // 在锁外调用：UI 侧可能较慢，不能让日志把数据面拖住
    if (sink) {
        try {
            (*sink)(static_cast<int>(level), std::string(line));
        } catch (...) {
            // 旁路异常不能影响主流程
        }
    }
}

} // namespace svpn
