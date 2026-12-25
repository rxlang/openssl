// xwrap.hpp - x-lang ABI 2 C++ 扩展公共辅助头
// 所有函数通过 lax_api 函数指针表与宿主通信，不依赖宿主导出符号。
#pragma once
#include "abi.h"

#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <fcntl.h>
#include <memory>
#include <mutex>
#include <poll.h>
#include <string>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#include <unordered_map>
#include <utility>
#include <vector>

namespace xw {

// 期望中的错误：guarded 捕获后调用宿主 lax_raise，转为 x 侧对应异常类实例。
struct XFail {
    std::string type;
    std::string msg;
};

[[noreturn]] inline void fail(const std::string& type, const std::string& msg) {
    throw XFail{type, msg};
}

[[noreturn]] inline void failOSError(const std::string& prefix, int errNo = errno) {
    fail("OSError", prefix + ": " + std::strerror(errNo) + " (errno=" + std::to_string(errNo) + ")");
}

template <class F>
LaxValue* guarded(LaxVM* vm, F&& fn) {
    try {
        return fn();
    } catch (const XFail& f) {
        // lax_raise 在宿主内抛出 RuntimeError 并继续向外传播；在 catch 块体内调用
        // 不会被下面其它 catch 捕获。
        lax_raise(vm, f.type.c_str(), f.msg.c_str());
        return nullptr;
    } catch (const std::exception& e) {
        lax_raise(vm, "RuntimeError", e.what());
        return nullptr;
    } catch (...) {
        lax_raise(vm, "RuntimeError", "native unknown exception");
        return nullptr;
    }
}

#define XW_FN(fnName) \
    static LaxValue* fnName(LaxVM* vm, LaxValue** args, int argc, void*) { \
        return ::xw::guarded(vm, [&]() -> LaxValue* {

#define XW_END } ); }

// ---------------- 参数读取 ----------------
inline void need(int argc, int n, const char* fnName) {
    if (argc < n) fail("TypeError", std::string(fnName) + " 参数不足：需要至少 " + std::to_string(n) + " 个");
}

inline bool isNone(LaxValue* v) { return !v || lax_is_none(v); }

inline bool typeIs(LaxValue* v, const char* name) {
    if (!v) return false;
    const char* tn = lax_value_type_name(v);
    return tn && std::strcmp(tn, name) == 0;
}
inline bool isBytesVal(LaxValue* v) {
    return typeIs(v, "bytes") || typeIs(v, "bytearray");
}
inline bool isListVal(LaxValue* v) {
    return typeIs(v, "list") || typeIs(v, "tuple");
}

inline int64_t toInt(LaxValue* v, const char* what = "int") {
    if (!v) fail("TypeError", std::string("参数应为整数 (") + what + ")");
    if (lax_is_int(v) || lax_is_bool(v)) return lax_value_as_int(v);
    if (lax_is_float(v)) return (int64_t)lax_value_as_float(v);
    fail("TypeError", std::string("参数应为整数 (") + what + ")，实际为 " + lax_value_type_name(v));
}

inline double toFloat(LaxValue* v) {
    if (!v) fail("TypeError", "参数应为数字");
    return lax_value_as_float(v);
}

inline int64_t optInt(LaxValue** args, int argc, int idx, int64_t def) {
    if (idx >= argc || isNone(args[idx])) return def;
    return toInt(args[idx]);
}

inline bool optBool(LaxValue** args, int argc, int idx, bool def) {
    if (idx >= argc || isNone(args[idx])) return def;
    return lax_value_truthy(args[idx]) != 0;
}

inline double optFloat(LaxValue** args, int argc, int idx, double def) {
    if (idx >= argc || isNone(args[idx])) return def;
    return toFloat(args[idx]);
}

// 字符串参数（String 原样；Bytes 按字节构造）
inline std::string toStr(LaxValue* v) {
    if (!v) return "";
    if (lax_is_string(v)) {
        int len = 0;
        const char* p = lax_value_string_data(v, &len);
        return std::string(p ? p : "", len > 0 ? (size_t)len : 0);
    }
    if (isBytesVal(v)) {
        int len = 0;
        const uint8_t* p = lax_bytes_data(v, &len);
        return std::string((const char*)p, len > 0 ? (size_t)len : 0);
    }
    fail("TypeError", std::string("参数应为字符串，实际为 ") + lax_value_type_name(v));
}

inline std::string optStr(LaxValue** args, int argc, int idx, const std::string& def) {
    if (idx >= argc || isNone(args[idx])) return def;
    return toStr(args[idx]);
}

// 二进制数据参数：接受 bytes / str / list(int) / tuple(int)
inline std::string toBytes(LaxValue* v) {
    if (!v || lax_is_none(v)) return "";
    if (lax_is_string(v)) {
        int len = 0;
        const char* p = lax_value_string_data(v, &len);
        return std::string(p ? p : "", len > 0 ? (size_t)len : 0);
    }
    if (isBytesVal(v)) {
        int len = 0;
        const uint8_t* p = lax_bytes_data(v, &len);
        return std::string((const char*)(p ? p : (const uint8_t*)""), len > 0 ? (size_t)len : 0);
    }
    if (isListVal(v)) {
        int t = lax_value_type(v); (void)t;
        int n = typeIs(v, "list") ? lax_list_len(v) : lax_tuple_len(v);
        std::string out;
        out.reserve((size_t)n);
        for (int i = 0; i < n; i++) {
            LaxValue* it = typeIs(v, "list") ? lax_list_get(v, i) : lax_tuple_get(v, i);
            int64_t x = it ? toInt(it) : 0;
            if (it) lax_value_release(it);
            out.push_back((char)(x & 0xff));
        }
        return out;
    }
    fail("TypeError", std::string("参数应为 bytes/str/list[int]，实际为 ") + lax_value_type_name(v));
}

inline std::vector<int64_t> toIntList(LaxValue* v) {
    std::vector<int64_t> out;
    if (!v || lax_is_none(v)) return out;
    bool isL = typeIs(v, "list"), isT = typeIs(v, "tuple");
    if (!isL && !isT) fail("TypeError", "参数应为列表/元组");
    int n = isL ? lax_list_len(v) : lax_tuple_len(v);
    for (int i = 0; i < n; i++) {
        LaxValue* it = isL ? lax_list_get(v, i) : lax_tuple_get(v, i);
        int64_t x = it ? toInt(it) : 0;
        if (it) lax_value_release(it);
        out.push_back(x);
    }
    return out;
}

inline std::vector<std::string> toStrList(LaxValue* v) {
    std::vector<std::string> out;
    if (!v || lax_is_none(v)) return out;
    bool isL = typeIs(v, "list"), isT = typeIs(v, "tuple");
    if (!isL && !isT) fail("TypeError", "参数应为字符串列表");
    int n = isL ? lax_list_len(v) : lax_tuple_len(v);
    for (int i = 0; i < n; i++) {
        LaxValue* it = isL ? lax_list_get(v, i) : lax_tuple_get(v, i);
        if (it) { out.push_back(toStr(it)); lax_value_release(it); }
        else out.push_back("");
    }
    return out;
}

// ---------------- 返回值构造 ----------------
inline LaxValue* retInt(int64_t v) { return lax_value_int(v); }
inline LaxValue* retBool(bool v) { return lax_value_bool(v ? 1 : 0); }
inline LaxValue* retFloat(double v) { return lax_value_float(v); }
inline LaxValue* retStr(const std::string& s) { return lax_value_string_len(s.data(), (int)s.size()); }
inline LaxValue* retBytes(const void* p, size_t n) { return lax_value_bytes((const uint8_t*)p, (int)n); }
inline LaxValue* retBytes(const std::string& s) { return retBytes(s.data(), s.size()); }

// RAII dict 构造器：析构自动释放（若已移交所有权则不再释放）
class DictB {
    LaxValue* d_ = nullptr;
public:
    DictB() : d_(lax_value_dict()) {}
    ~DictB() { if (d_) lax_value_release(d_); }
    DictB(const DictB&) = delete;
    DictB& operator=(const DictB&) = delete;
    DictB(DictB&& o) noexcept : d_(o.d_) { o.d_ = nullptr; }
    DictB& operator=(DictB&& o) noexcept { if (this != &o) { if (d_) lax_value_release(d_); d_ = o.d_; o.d_ = nullptr; } return *this; }
    void set(const char* k, LaxValue* v) { lax_dict_set(d_, k, v ? v : lax_value_none()); }
    void setI(const char* k, int64_t v) { set(k, lax_value_int(v)); }
    void setB(const char* k, bool v) { set(k, lax_value_bool(v ? 1 : 0)); }
    void setF(const char* k, double v) { set(k, lax_value_float(v)); }
    void setS(const char* k, const std::string& v) { set(k, lax_value_string_len(v.data(), (int)v.size())); }
    void setBytes(const char* k, const void* p, size_t n) { set(k, lax_value_bytes((const uint8_t*)p, (int)n)); }
    LaxValue* raw() { LaxValue* r = d_; d_ = nullptr; return r; }
};

class ListB {
    LaxValue* l_ = nullptr;
public:
    ListB() : l_(lax_value_list()) {}
    ~ListB() { if (l_) lax_value_release(l_); }
    ListB(const ListB&) = delete;
    ListB& operator=(const ListB&) = delete;
    ListB(ListB&& o) noexcept : l_(o.l_) { o.l_ = nullptr; }
    ListB& operator=(ListB&& o) noexcept { if (this != &o) { if (l_) lax_value_release(l_); l_ = o.l_; o.l_ = nullptr; } return *this; }
    void add(LaxValue* v) { lax_list_append(l_, v ? v : lax_value_none()); }
    void addI(int64_t v) { add(lax_value_int(v)); }
    void addB(bool v) { add(lax_value_bool(v ? 1 : 0)); }
    void addF(double v) { add(lax_value_float(v)); }
    void addS(const std::string& v) { add(lax_value_string_len(v.data(), (int)v.size())); }
    void addBytes(const void* p, size_t n) { add(lax_value_bytes((const uint8_t*)p, (int)n)); }
    void addBytes(const std::string& s) { addBytes(s.data(), s.size()); }
    LaxValue* raw() { LaxValue* r = l_; l_ = nullptr; return r; }
};

// 从 dict 读取整型字段（带默认值，缺省字段释放临时值）
inline int64_t dictGetInt(LaxValue* d, const char* key, int64_t def = 0) {
    LaxValue* v = lax_dict_get(d, key);
    int64_t r = (v && !lax_is_none(v)) ? lax_value_as_int(v) : def;
    if (v) lax_value_release(v);
    return r;
}

inline std::string dictGetStr(LaxValue* d, const char* key, const std::string& def = "") {
    LaxValue* v = lax_dict_get(d, key);
    std::string r = (v && !lax_is_none(v)) ? toStr(v) : def;
    if (v) lax_value_release(v);
    return r;
}

// ---------------- 句柄表（shared_ptr 生命周期 + 类型安全 + 并发安全） ----------------
struct HandleBase {
    virtual ~HandleBase() = default;
};

class HandleTable {
    mutable std::mutex mu_;
    std::unordered_map<int64_t, std::shared_ptr<HandleBase>> map_;
    int64_t next_ = 1;
public:
    int64_t add(const std::shared_ptr<HandleBase>& p) {
        std::lock_guard<std::mutex> lk(mu_);
        int64_t id = next_++;
        map_.emplace(id, p);
        return id;
    }
    std::shared_ptr<HandleBase> get(int64_t id) {
        std::lock_guard<std::mutex> lk(mu_);
        auto it = map_.find(id);
        if (it == map_.end()) return nullptr;
        return it->second;
    }
    bool remove(int64_t id) {
        std::lock_guard<std::mutex> lk(mu_);
        return map_.erase(id) > 0;
    }
    size_t size() const {
        std::lock_guard<std::mutex> lk(mu_);
        return map_.size();
    }
    template <class T>
    std::shared_ptr<T> getAs(int64_t id, const char* kind) {
        auto p = std::dynamic_pointer_cast<T>(get(id));
        if (!p) fail("ValueError", std::string("无效的") + kind + "句柄: " + std::to_string(id));
        return p;
    }
};

// ---------------- fd / 超时工具 ----------------
inline void setNonblockFd(int fd, bool nb) {
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl < 0) failOSError("fcntl(F_GETFL)");
    if (fcntl(fd, F_SETFL, nb ? (fl | O_NONBLOCK) : (fl & ~O_NONBLOCK)) < 0) failOSError("fcntl(F_SETFL)");
}

inline void setCloexecFd(int fd) {
    int fl = fcntl(fd, F_GETFD, 0);
    if (fl >= 0) fcntl(fd, F_SETFD, fl | FD_CLOEXEC);
}

// 等待 fd 事件（POLLIN/POLLOUT 等）。返回 revents 掩码；超时返回 0；EINTR 内按截止时间续等。
inline int waitFdEvents(int fd, short events, int timeoutMs) {
    auto t0 = std::chrono::steady_clock::now();
    for (;;) {
        struct pollfd pfd{};
        pfd.fd = fd;
        pfd.events = events;
        int remain = -1;
        if (timeoutMs >= 0) {
            auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                               std::chrono::steady_clock::now() - t0).count();
            int64_t r = (int64_t)timeoutMs - elapsed;
            if (r < 0) r = 0;
            remain = (int)(r > 2147483647 ? 2147483647 : r);
        }
        int rc = poll(&pfd, 1, remain);
        if (rc < 0) {
            if (errno == EINTR) continue;
            failOSError("poll");
        }
        if (rc == 0) return 0;
        return pfd.revents;
    }
}

// 判断 dict/list 类型
inline bool isDict(LaxValue* v) { return typeIs(v, "dict"); }
inline bool isList(LaxValue* v) { return isListVal(v); }

// 调用 x 回调：errMsg 非空表示 x 侧抛了异常
inline LaxValue* callCallback(LaxVM* vm, LaxValue* fn, LaxValue** args, int argc, std::string& errMsg) {
    const char* err = nullptr;
    LaxValue* r = lax_call(vm, fn, args, argc, &err);
    if (!r && err && *err) errMsg = err;
    return r;
}

} // namespace xw
