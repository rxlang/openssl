// abi.h - x-lang 扩展 ABI 2（稳定 C 接口，支持用 C/C++ 对 .x 扩展）
//
// 扩展通过「函数指针表」与 VM 通信：扩展源码保持老式写法（lax_value_int 等），
// abi.h 用宏把这些名字重定向到 VM 加载时注入的函数指针表。因此扩展 .so 不引用
// 宿主程序的任何符号 —— 静态链接的 lax 也能 dlopen 加载扩展。
//
// ABI 1（v1）：标量构造与读取（表前 14 项，布局永久固定）。
// ABI 2（v2）：追加容器/字节/可调用类型、类型谓词、调用回调、迭代、异常与 JSON。
//             所有新增字段追加在 LaxApi 末尾，v1 扩展只访问前缀，二进制兼容。
//
//   #include "abi.h"
//   static LaxValue* my_fn(LaxVM* vm, LaxValue** args, int argc, void* ud) {
//       return lax_value_int(42);
//   }
//   extern "C" void lax_extension_register(LaxVM* vm) {
//       lax_register_function(vm, "mymod", "answer", my_fn, NULL);
//   }
//
// 编译：g++ -shared -fPIC -O2 -std=c++17 -I<abi目录> -o mymod.so mymod.cpp
#pragma once
#include <stdint.h>

#define LAX_ABI_VERSION 2

#ifdef __cplusplus
extern "C" {
#endif

// 不透明句柄
typedef struct LaxVM LaxVM;
typedef struct LaxValue LaxValue;

// 值类型标签（与运行时标签一致；v1 只用前 5 个）
enum {
    LAX_T_NONE  = 0,
    LAX_T_BOOL  = 1,
    LAX_T_INT   = 2,
    LAX_T_FLOAT = 3,
    LAX_T_OBJ   = 4,   // 字符串等对象（v1）
    // ABI 2 精确标签
    LAX_T_LIST  = 5,
    LAX_T_DICT  = 6,
    LAX_T_TUPLE = 7,
    LAX_T_SET   = 8,
    LAX_T_BYTES = 9,
    LAX_T_FUNC  = 10
};

// 扩展函数签名：args 为位置参数数组（VM 拥有，只读）；
// 返回值：若返回非 NULL，VM 接管该值（转移引用）；返回 NULL 表示 None。
typedef LaxValue* (*LaxNativeFn)(LaxVM* vm, LaxValue** args, int argc, void* userdata);

// 扩展 CLI 指令签名（xen <name> 派发）。返回进程退出码。
typedef int (*LaxCommandFn)(LaxVM* vm, int argc, const char** argv, void* userdata);

// ---- API 函数指针表 ----
// VM 加载扩展时通过 dlsym("lax_set_api") 把自己的 API 表注入进来。
typedef struct LaxApi {
    // ===== ABI 1：前 14 项，布局永久固定 =====
    LaxValue* (*value_none)(void);
    LaxValue* (*value_int)(int64_t v);
    LaxValue* (*value_float)(double v);
    LaxValue* (*value_bool)(int v);
    LaxValue* (*value_string)(const char* s);
    LaxValue* (*value_string_len)(const char* s, int len);
    int (*value_type)(LaxValue* v);
    int64_t (*value_as_int)(LaxValue* v);
    double (*value_as_float)(LaxValue* v);
    int (*value_truthy)(LaxValue* v);
    const char* (*value_string_data)(LaxValue* v, int* len);
    const char* (*value_type_name)(LaxValue* v);
    void (*register_function)(LaxVM* vm, const char* module, const char* name,
                              LaxNativeFn fn, void* userdata);
    void (*register_command)(LaxVM* vm, const char* name, const char* help,
                             LaxCommandFn fn, void* userdata);
    // ===== ABI 2：追加，v1 前缀不变 =====
    // 容器构造
    LaxValue* (*value_list)(void);
    LaxValue* (*value_dict)(void);
    LaxValue* (*value_tuple)(LaxValue** items, int n);
    LaxValue* (*value_set)(void);
    LaxValue* (*value_bytes)(const uint8_t* data, int len);
    // 容器读取（get 返回新引用，调用方用 value_release 释放；缺失返回 NULL）
    int (*list_len)(LaxValue* v);
    LaxValue* (*list_get)(LaxValue* v, int i);
    void (*list_append)(LaxValue* v, LaxValue* item);        // 接管 item
    int (*dict_len)(LaxValue* v);
    LaxValue* (*dict_get)(LaxValue* v, const char* key);     // 新引用 / NULL
    void (*dict_set)(LaxValue* v, const char* key, LaxValue* val); // 接管 val
    LaxValue* (*dict_keys)(LaxValue* v);                     // 新引用：字符串 list
    int (*tuple_len)(LaxValue* v);
    LaxValue* (*tuple_get)(LaxValue* v, int i);              // 新引用
    int (*set_len)(LaxValue* v);
    int (*set_contains)(LaxValue* v, LaxValue* item);
    void (*set_add)(LaxValue* v, LaxValue* item);            // 接管 item
    int (*bytes_len)(LaxValue* v);
    const uint8_t* (*bytes_data)(LaxValue* v, int* len);     // 借用，生命周期随 v
    // 类型谓词
    int (*is_none)(LaxValue* v);
    int (*is_bool)(LaxValue* v);
    int (*is_int)(LaxValue* v);
    int (*is_float)(LaxValue* v);
    int (*is_string)(LaxValue* v);
    int (*is_callable)(LaxValue* v);
    // 调用回调与迭代扩展点
    // call: 调用一个 x 函数/可调用对象，返回新值；失败返回 NULL 并置 err（可 NULL）
    LaxValue* (*call)(LaxVM* vm, LaxValue* fn, LaxValue** args, int argc, const char** err);
    // value_iter: 为可迭代对象创建迭代器（新引用，调用方 release）；失败返回 NULL
    LaxValue* (*value_iter)(LaxVM* vm, LaxValue* iterable);
    // iter_next: 推进一步；iter 为 value_iter 返回的迭代器（内部游标就地推进）；
    //           返回新引用，调用方释放；迭代结束返回 NULL
    LaxValue* (*iter_next)(LaxVM* vm, LaxValue* iter, const char** err);
    // 异常扩展点：在 x 侧抛出 RuntimeError（调用后不应继续返回）
    void (*raise)(LaxVM* vm, const char* type, const char* message);
    // 引用管理：扩展长期持有某值时 incref，释放时 decref
    void (*value_incref)(LaxValue* v);
    void (*value_release)(LaxValue* v);
    // JSON
    LaxValue* (*value_from_json)(const char* s, int len);    // JSON 文本 → Value
    const char* (*value_to_json)(LaxValue* v, int* len);     // Value → JSON 文本（线程局部缓冲）
} LaxApi;

// 宿主（实现这些 API 的 VM 侧代码）在 include 前定义 LAX_ABI_HOST，
// 以关闭下面的重定向宏，保留真实函数声明/定义。扩展侧默认启用重定向。
#ifndef LAX_ABI_HOST
#ifdef __cplusplus
#if defined(__GNUC__)
#define LAX_USED __attribute__((used))
#else
#define LAX_USED
#endif
// 扩展持有的 API 表指针；VM 通过 lax_set_api 注入。
inline LAX_USED LaxApi* lax_api = nullptr;
inline LAX_USED void lax_set_api(LaxApi* api) { lax_api = api; }
#endif

// ---- 兼容宏：自由函数名重定向到函数指针表 ----
#define lax_value_none         (lax_api->value_none)
#define lax_value_int          (lax_api->value_int)
#define lax_value_float        (lax_api->value_float)
#define lax_value_bool         (lax_api->value_bool)
#define lax_value_string       (lax_api->value_string)
#define lax_value_string_len   (lax_api->value_string_len)
#define lax_value_type         (lax_api->value_type)
#define lax_value_as_int       (lax_api->value_as_int)
#define lax_value_as_float     (lax_api->value_as_float)
#define lax_value_truthy       (lax_api->value_truthy)
#define lax_value_string_data  (lax_api->value_string_data)
#define lax_value_type_name    (lax_api->value_type_name)
#define lax_register_function  (lax_api->register_function)
#define lax_register_command   (lax_api->register_command)
// ABI 2
#define lax_value_list         (lax_api->value_list)
#define lax_value_dict         (lax_api->value_dict)
#define lax_value_tuple        (lax_api->value_tuple)
#define lax_value_set          (lax_api->value_set)
#define lax_value_bytes        (lax_api->value_bytes)
#define lax_list_len           (lax_api->list_len)
#define lax_list_get           (lax_api->list_get)
#define lax_list_append        (lax_api->list_append)
#define lax_dict_len           (lax_api->dict_len)
#define lax_dict_get           (lax_api->dict_get)
#define lax_dict_set           (lax_api->dict_set)
#define lax_dict_keys          (lax_api->dict_keys)
#define lax_tuple_len          (lax_api->tuple_len)
#define lax_tuple_get          (lax_api->tuple_get)
#define lax_set_len            (lax_api->set_len)
#define lax_set_contains       (lax_api->set_contains)
#define lax_set_add            (lax_api->set_add)
#define lax_bytes_len          (lax_api->bytes_len)
#define lax_bytes_data         (lax_api->bytes_data)
#define lax_is_none            (lax_api->is_none)
#define lax_is_bool            (lax_api->is_bool)
#define lax_is_int             (lax_api->is_int)
#define lax_is_float           (lax_api->is_float)
#define lax_is_string          (lax_api->is_string)
#define lax_is_callable        (lax_api->is_callable)
#define lax_call               (lax_api->call)
#define lax_value_iter         (lax_api->value_iter)
#define lax_iter_next          (lax_api->iter_next)
#define lax_raise              (lax_api->raise)
#define lax_value_incref       (lax_api->value_incref)
#define lax_value_release      (lax_api->value_release)
#define lax_value_from_json    (lax_api->value_from_json)
#define lax_value_to_json      (lax_api->value_to_json)
#endif // !LAX_ABI_HOST

// ---- 扩展入口（每个扩展必须导出）----
// extern "C" void lax_extension_register(LaxVM* vm);

#ifdef __cplusplus
} // extern "C"
#endif
