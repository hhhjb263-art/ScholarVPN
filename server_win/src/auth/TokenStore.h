#pragma once

#include <string>
#include <vector>

namespace svpn {

// 一次性注册令牌的文件存储。
//
// 为什么放在文件里而不是内存：UI 生成令牌时服务端可能正在运行。
// 所有入口（服务端校验 / 界面展示 / 界面生成）共用同一份文件 + 同一把全局锁，
// 界面写完，服务端下一次校验就能读到 —— 不需要重启，也不需要跨线程共享对象。
//
// 文件格式：每行一个令牌，空行忽略。

std::vector<std::string> token_list(const std::string& path);

// 生成 count 个新令牌并追加，返回本次生成的列表
std::vector<std::string> token_generate(const std::string& path, int count);

bool token_remove(const std::string& path, const std::string& token);

// 注册时消费：存在则删除并返回 true
bool token_consume(const std::string& path, const std::string& token);

} // namespace svpn
