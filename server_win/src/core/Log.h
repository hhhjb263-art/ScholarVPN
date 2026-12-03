#pragma once

#include <cstdarg>
#include <cstdio>
#include <functional>
#include <string>

namespace svpn {

enum class LogLevel : int { Info = 0, Warn = 1, Error = 2 };

// 日志旁路：GUI 用它把日志搬进界面。回调可能在任意工作线程触发，
// 实现方必须自行投递到 UI 线程（Qt 的信号槽自动完成这一点）。
using LogSink = std::function<void(int level, const std::string& line)>;

void log_set_packet(bool on);
bool log_packet_enabled();
void log_set_sink(LogSink sink);
void log_write(LogLevel level, const char* fmt, ...);

#define LOG_INFO(...)  ::svpn::log_write(::svpn::LogLevel::Info,  __VA_ARGS__)
#define LOG_WARN(...)  ::svpn::log_write(::svpn::LogLevel::Warn,  __VA_ARGS__)
#define LOG_ERR(...)   ::svpn::log_write(::svpn::LogLevel::Error, __VA_ARGS__)
#define LOG_PKT(...)   do { if (::svpn::log_packet_enabled()) ::svpn::log_write(::svpn::LogLevel::Info, __VA_ARGS__); } while (0)

} // namespace svpn
