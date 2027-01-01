#include <android/log.h>
#include <dlfcn.h>
#include <jni.h>
#include <link.h>
#include <netdb.h>
#include <sys/mman.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstdarg>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <mutex>
#include <string>
#include <vector>

#define LOG_TAG "ReedenHook.Native"

namespace {

void log_message(int priority, const char *fmt, ...) {
    char message[1024] {};
    va_list args;
    va_start(args, fmt);
    vsnprintf(message, sizeof(message), fmt, args);
    va_end(args);

    __android_log_print(priority, LOG_TAG, "%s", message);
}

#define LOGI(...) log_message(ANDROID_LOG_INFO, __VA_ARGS__)
#define LOGW(...) log_message(ANDROID_LOG_WARN, __VA_ARGS__)
#define LOGE(...) log_message(ANDROID_LOG_ERROR, __VA_ARGS__)

// Native unlock layer for Reeden >= 2.1.1-beta (arm64-v8a):
//
// 1) Network guard: hook libflutter.so's getaddrinfo GOT slot (in writable
//    PT_LOAD segment so libflutter.so RX hash stays intact) to block license
//    verification domains.
// 2) Native integrity neutralization: patch libflutter_icu.so!rt_q to return 1
//    before Dart FFI resolves it.
// 3) License-status bypass: dynamically locate the unique Ed25519 token-check
//    function in libapp.so (fail-closed if match count != 1) and branch past
//    signature verification to its `valid` enum return.

constexpr const char *kLibApp = "libapp.so";
constexpr const char *kLibFlutter = "libflutter.so";
constexpr const char *kMode = "reeden_2_1_1_plus";

struct ExecutableSegment {
    uint8_t *start;
    size_t size;
};

struct ImageInfo {
    void *base = nullptr;
    size_t image_size = 0;
    std::vector<ExecutableSegment> executable_segments;
    std::vector<ExecutableSegment> readable_segments;
};

struct LicenseStatusBypassSite {
    uint32_t *branch;
    uint32_t *valid_return;
    uintptr_t rva;
    uintptr_t target_rva;
    size_t return_count;
};

struct LicenseEntitlementGateSite {
    uint32_t *entry;
    uintptr_t rva;
};

struct IntegrityGateBypassSite {
    uint32_t *branch;
    uint32_t *target;
    uintptr_t rva;
};

struct PremiumStateReadSite {
    uint32_t *load;
    uint32_t static_field_offset;
    uint32_t compressed_true;
};

using GetAddrInfoFn = int (*)(
    const char *node,
    const char *service,
    const struct addrinfo *hints,
    struct addrinfo **res);

std::mutex g_mu;
void *g_libapp_base = nullptr;
size_t g_libapp_size = 0;

std::atomic<bool> g_network_guard_enabled{true};
std::atomic<bool> g_network_guard_installed{false};
std::atomic<int> g_network_guard_hits{0};
std::atomic<int> g_network_guard_attempts{0};
void **g_getaddrinfo_slot = nullptr;
GetAddrInfoFn g_real_getaddrinfo = nullptr;

std::atomic<bool> g_icu_rtq_neutralized{false};
constexpr uint32_t kIcuMovW0One = 0x52800020u;
constexpr uint32_t kIcuRet = 0xD65F03C0u;

std::atomic<bool> g_license_status_bypass_installed{false};
std::atomic<bool> g_recovery_required{false};
uintptr_t g_license_status_rva = 0;
uintptr_t g_license_status_target_rva = 0;
uintptr_t g_license_gate_rva = 0;
size_t g_integrity_gate_patch_count = 0;

bool is_license_host(const char *node) {
    if (node == nullptr) {
        return false;
    }
    return strcmp(node, "license.reeden.cn") == 0 ||
        strcmp(node, "license-cn.reeden.app") == 0;
}

int hooked_getaddrinfo(
    const char *node,
    const char *service,
    const struct addrinfo *hints,
    struct addrinfo **res) {
    if (g_network_guard_enabled.load() && is_license_host(node)) {
        const int hit = g_network_guard_hits.fetch_add(1) + 1;
        if (hit <= 8 || hit % 20 == 0) {
            LOGI(
                "license getaddrinfo blocked #%d host=%s service=%s",
                hit,
                node,
                service ? service : "");
        }
        if (res != nullptr) {
            *res = nullptr;
        }
        return EAI_NONAME;
    }
    GetAddrInfoFn real = g_real_getaddrinfo;
    if (real == nullptr) {
        real = reinterpret_cast<GetAddrInfoFn>(dlsym(RTLD_NEXT, "getaddrinfo"));
    }
    return real ? real(node, service, hints, res) : EAI_FAIL;
}

struct ImportHookRequest {
    const char *library_name;
    const char *symbol_name;
    void *replacement;
    void **original;
    void ***slot_out;
    bool patched;
    bool library_seen;
};

template <typename T>
T *dynamic_ptr(ElfW(Addr) value, ElfW(Addr) base) {
    const uintptr_t raw = static_cast<uintptr_t>(value);
    if (raw >= static_cast<uintptr_t>(base)) {
        return reinterpret_cast<T *>(raw);
    }
    return reinterpret_cast<T *>(static_cast<uintptr_t>(base) + raw);
}

int query_page_protection(const void *addr) {
    const uintptr_t target = reinterpret_cast<uintptr_t>(addr);
    std::ifstream maps("/proc/self/maps");
    if (!maps.is_open()) {
        return -1;
    }
    std::string line;
    while (std::getline(maps, line)) {
        unsigned long long start = 0;
        unsigned long long end = 0;
        char perms[5] = {0, 0, 0, 0, 0};
        if (sscanf(line.c_str(), "%llx-%llx %4s", &start, &end, perms) == 3) {
            if (target >= static_cast<uintptr_t>(start) && target < static_cast<uintptr_t>(end)) {
                int prot = 0;
                if (perms[0] == 'r') prot |= PROT_READ;
                if (perms[1] == 'w') prot |= PROT_WRITE;
                if (perms[2] == 'x') prot |= PROT_EXEC;
                return prot;
            }
        }
    }
    return -1;
}

bool patch_pointer_slot(void **slot, void *replacement, void **original) {
    if (slot == nullptr || replacement == nullptr) {
        return false;
    }
    if (*slot == replacement) {
        return true;
    }
    if (original != nullptr && *original == nullptr) {
        *original = *slot;
    }

    const int original_prot = query_page_protection(slot);
    if (original_prot < 0) {
        LOGE("network guard query page prot failed slot=%p", slot);
        return false;
    }
    const size_t page = static_cast<size_t>(sysconf(_SC_PAGESIZE));
    const uintptr_t start = reinterpret_cast<uintptr_t>(slot) & ~(page - 1);
    if (mprotect(reinterpret_cast<void *>(start), page, PROT_READ | PROT_WRITE) != 0) {
        LOGE("network guard mprotect RW failed slot=%p errno=%d", slot, errno);
        return false;
    }
    *slot = replacement;
    __sync_synchronize();
    const bool written = *slot == replacement;
    if (mprotect(reinterpret_cast<void *>(start), page, original_prot) != 0) {
        LOGE("network guard mprotect restore failed slot=%p prot=0x%x errno=%d", slot, original_prot, errno);
        return false;
    }
    return written;
}

int hook_import_cb(struct dl_phdr_info *info, size_t, void *data) {
    auto *request = static_cast<ImportHookRequest *>(data);
    if (info->dlpi_name == nullptr) {
        return 0;
    }
    const char *slash = strrchr(info->dlpi_name, '/');
    const char *base_name = slash ? slash + 1 : info->dlpi_name;
    if (strcmp(base_name, request->library_name) != 0) {
        return 0;
    }
    request->library_seen = true;

    auto *dynamic = static_cast<ElfW(Dyn) *>(nullptr);
    for (size_t i = 0; i < info->dlpi_phnum; ++i) {
        const ElfW(Phdr) &phdr = info->dlpi_phdr[i];
        if (phdr.p_type == PT_DYNAMIC) {
            dynamic = reinterpret_cast<ElfW(Dyn) *>(info->dlpi_addr + phdr.p_vaddr);
            break;
        }
    }
    if (dynamic == nullptr) {
        LOGW("network guard: PT_DYNAMIC not found for %s", request->library_name);
        return 1;
    }

    auto *symtab = static_cast<ElfW(Sym) *>(nullptr);
    auto *strtab = static_cast<const char *>(nullptr);
    auto *rela = static_cast<ElfW(Rela) *>(nullptr);
    size_t rela_count = 0;

    for (ElfW(Dyn) *entry = dynamic; entry->d_tag != DT_NULL; ++entry) {
        switch (entry->d_tag) {
            case DT_SYMTAB:
                symtab = dynamic_ptr<ElfW(Sym)>(entry->d_un.d_ptr, info->dlpi_addr);
                break;
            case DT_STRTAB:
                strtab = dynamic_ptr<const char>(entry->d_un.d_ptr, info->dlpi_addr);
                break;
            case DT_JMPREL:
                rela = dynamic_ptr<ElfW(Rela)>(entry->d_un.d_ptr, info->dlpi_addr);
                break;
            case DT_PLTRELSZ:
                rela_count = static_cast<size_t>(entry->d_un.d_val) / sizeof(ElfW(Rela));
                break;
            default:
                break;
        }
    }

    if (symtab == nullptr || strtab == nullptr || rela == nullptr || rela_count == 0) {
        LOGW(
            "network guard: relocation data incomplete for %s symtab=%p strtab=%p rela=%p count=%zu",
            request->library_name,
            symtab,
            strtab,
            rela,
            rela_count);
        return 1;
    }

    for (size_t i = 0; i < rela_count; ++i) {
        const auto type = ELF64_R_TYPE(rela[i].r_info);
        if (type != R_AARCH64_JUMP_SLOT && type != R_AARCH64_GLOB_DAT) {
            continue;
        }
        const auto symbol_index = ELF64_R_SYM(rela[i].r_info);
        const char *name = strtab + symtab[symbol_index].st_name;
        if (strcmp(name, request->symbol_name) != 0) {
            continue;
        }

        auto **slot = reinterpret_cast<void **>(info->dlpi_addr + rela[i].r_offset);
        if (patch_pointer_slot(slot, request->replacement, request->original)) {
            if (request->slot_out != nullptr) {
                *request->slot_out = slot;
            }
            request->patched = true;
            LOGI(
                "network guard hooked %s!%s slot=%p original=%p replacement=%p",
                request->library_name,
                request->symbol_name,
                slot,
                request->original ? *request->original : nullptr,
                request->replacement);
        } else {
            LOGE(
                "network guard failed to hook %s!%s slot=%p",
                request->library_name,
                request->symbol_name,
                slot);
        }
        return 1;
    }

    LOGW(
        "network guard: symbol %s not found in %s PLT relocations",
        request->symbol_name,
        request->library_name);
    return 1;
}

int install_network_guard_locked() {
    g_network_guard_attempts.fetch_add(1);
    if (g_network_guard_installed.load()) {
        return 0;
    }

    void *real = dlsym(RTLD_NEXT, "getaddrinfo");
    if (real == nullptr) {
        real = dlsym(RTLD_DEFAULT, "getaddrinfo");
    }
    if (real == nullptr) {
        LOGE("network guard: dlsym(getaddrinfo) failed");
        return -2;
    }
    g_real_getaddrinfo = reinterpret_cast<GetAddrInfoFn>(real);

    void *original = reinterpret_cast<void *>(g_real_getaddrinfo);
    ImportHookRequest request{
        kLibFlutter,
        "getaddrinfo",
        reinterpret_cast<void *>(hooked_getaddrinfo),
        &original,
        &g_getaddrinfo_slot,
        false,
        false,
    };
    dl_iterate_phdr(hook_import_cb, &request);

    if (!request.library_seen) {
        LOGW("network guard: %s not loaded yet", kLibFlutter);
        return -1;
    }
    if (!request.patched) {
        return -3;
    }

    g_real_getaddrinfo = reinterpret_cast<GetAddrInfoFn>(original);
    g_network_guard_installed.store(true);
    LOGI(
        "network guard installed mode=flutter_getaddrinfo_block slot=%p attempts=%d",
        g_getaddrinfo_slot,
        g_network_guard_attempts.load());
    return 0;
}

int find_lib_cb(struct dl_phdr_info *info, size_t, void *data) {
    auto *out = static_cast<ImageInfo *>(data);
    if (info->dlpi_name == nullptr) {
        return 0;
    }

    const char *slash = strrchr(info->dlpi_name, '/');
    const char *base_name = slash ? slash + 1 : info->dlpi_name;
    if (strcmp(base_name, kLibApp) != 0) {
        return 0;
    }

    out->base = reinterpret_cast<void *>(info->dlpi_addr);
    for (size_t i = 0; i < info->dlpi_phnum; ++i) {
        const ElfW(Phdr) &phdr = info->dlpi_phdr[i];
        if (phdr.p_type != PT_LOAD) {
            continue;
        }

        const size_t end = static_cast<size_t>(phdr.p_vaddr + phdr.p_memsz);
        if (end > out->image_size) {
            out->image_size = end;
        }

        if ((phdr.p_flags & PF_R) != 0 && phdr.p_filesz > 0 && phdr.p_filesz <= phdr.p_memsz) {
            auto *rstart = reinterpret_cast<uint8_t *>(info->dlpi_addr + phdr.p_vaddr);
            out->readable_segments.push_back(
                ExecutableSegment{rstart, static_cast<size_t>(phdr.p_filesz)});
        }

        if ((phdr.p_flags & PF_X) == 0 || phdr.p_memsz < 24) {
            continue;
        }

        auto *start = reinterpret_cast<uint8_t *>(info->dlpi_addr + phdr.p_vaddr);
        out->executable_segments.push_back(
            ExecutableSegment{start, static_cast<size_t>(phdr.p_memsz)});
    }
    return 1;
}

bool find_libapp(ImageInfo *out) {
    dl_iterate_phdr(find_lib_cb, out);
    return out->base != nullptr && !out->executable_segments.empty();
}

bool set_page_permissions(void *addr, size_t len, int permissions) {
    const long page_sz = sysconf(_SC_PAGESIZE);
    if (page_sz <= 0) {
        return false;
    }
    const size_t page = static_cast<size_t>(page_sz);
    const uintptr_t begin = reinterpret_cast<uintptr_t>(addr);
    if (len > SIZE_MAX - (begin & (page - 1))) {
        return false;
    }
    const uintptr_t start = begin & ~(page - 1);
    const uintptr_t end = (begin + len + page - 1) & ~(page - 1);
    if (end <= start || mprotect(reinterpret_cast<void *>(start), end - start, permissions) != 0) {
        LOGE("mprotect failed addr=%p permissions=0x%x errno=%d", addr, permissions, errno);
        return false;
    }
    return true;
}

bool write_words_verified(uint32_t *addr, const uint32_t *words, size_t count) {
    const int original_prot = query_page_protection(addr);
    if (original_prot < 0) {
        LOGE("query page prot failed addr=%p", addr);
        return false;
    }
    const int rw_prot = PROT_READ | PROT_WRITE | (original_prot & PROT_EXEC);
    if (!set_page_permissions(addr, count * sizeof(uint32_t), rw_prot)) {
        return false;
    }
    for (size_t i = 0; i < count; ++i) {
        addr[i] = words[i];
    }
    __builtin___clear_cache(
        reinterpret_cast<char *>(addr),
        reinterpret_cast<char *>(addr) + count * sizeof(uint32_t));
    const bool perm_restored = set_page_permissions(addr, count * sizeof(uint32_t), original_prot);
    bool values_match = true;
    for (size_t i = 0; i < count; ++i) {
        if (addr[i] != words[i]) {
            values_match = false;
        }
    }
    if (!values_match || !perm_restored) {
        LOGE("write_words_verified failed addr=%p values_ok=%d perm_ok=%d", addr, values_match ? 1 : 0, perm_restored ? 1 : 0);
        return false;
    }
    return true;
}

struct RestoreUnit {
    uint32_t *addr;
    uint32_t values[2];
    size_t count;
};

std::vector<RestoreUnit> g_restore_units;

void rollback_units_locked(std::vector<RestoreUnit> &units, size_t keep_from_index) {
    for (size_t i = units.size(); i > keep_from_index; --i) {
        RestoreUnit &unit = units[i - 1];
        if (write_words_verified(unit.addr, unit.values, unit.count)) {
            units.erase(units.begin() + static_cast<std::ptrdiff_t>(i - 1));
        } else {
            LOGE("restore unit failed addr=%p count=%zu (retained for recovery)", unit.addr, unit.count);
            g_recovery_required.store(true);
        }
    }
}

bool has_snapshot_anchor(const ImageInfo &image) {
    static const char kAnchor[] = "ace654289f5abc240509fc941453ebc5";
    constexpr size_t kAnchorLen = sizeof(kAnchor) - 1;
    for (const ExecutableSegment &seg : image.readable_segments) {
        if (seg.size < kAnchorLen) {
            continue;
        }
        const uint8_t *p = seg.start;
        for (size_t i = 0; i <= seg.size - kAnchorLen; ++i) {
            if (p[i] == static_cast<uint8_t>('a') && memcmp(p + i, kAnchor, kAnchorLen) == 0) {
                return true;
            }
        }
    }
    return false;
}

bool is_ldur_w_imm(uint32_t insn, uint32_t imm9) {
    return ((insn >> 21) & 0x7FFu) == 0x5C2u &&
        ((insn >> 12) & 0x1FFu) == imm9 &&
        ((insn >> 10) & 0x3u) == 0;
}

bool is_bl(uint32_t insn) {
    return ((insn >> 26) & 0x3Fu) == 0x25u;
}

bool is_add_x0_pp(uint32_t insn) {
    // ADD x0, x27, #imm12 (, lsl #12)
    return (insn & 0xFF8003FFu) == 0x91000360u;
}

bool is_ldr_x0_x0_imm(uint32_t insn) {
    // LDR x0, [x0, #imm]
    return ((insn >> 22) & 0x3FFu) == 0x3E5u && (insn & 0x3FFu) == 0u;
}

bool is_ldr_x1_x1_imm(uint32_t insn) {
    // LDR x1, [x1, #imm]
    return ((insn >> 22) & 0x3FFu) == 0x3E5u &&
        (insn & 0x3FFu) == ((1u << 5) | 1u);
}

bool is_ldr_x0_pp_imm(uint32_t insn) {
    // LDR x0, [x27, #imm]
    return ((insn >> 22) & 0x3FFu) == 0x3E5u && (insn & 0x3FFu) == (27u << 5);
}

bool is_dart_ret_epilogue(const uint32_t *insns) {
    // mov x15, x29; ldp x29, x30, [x15], #0x10; ret
    return insns[0] == 0xAA1D03EFu &&
        insns[1] == 0xA8C179FDu &&
        insns[2] == 0xD65F03C0u;
}

bool match_pp_return(const uint32_t *insns, size_t remaining, size_t *length_out) {
    if (remaining >= 5 &&
        is_add_x0_pp(insns[0]) &&
        is_ldr_x0_x0_imm(insns[1]) &&
        is_dart_ret_epilogue(&insns[2])) {
        *length_out = 5;
        return true;
    }
    if (remaining >= 4 &&
        is_ldr_x0_pp_imm(insns[0]) &&
        is_dart_ret_epilogue(&insns[1])) {
        *length_out = 4;
        return true;
    }
    return false;
}

bool encode_unconditional_b(const uint32_t *from, const uint32_t *to, uint32_t *out_b) {
    const int64_t delta = to - from;
    if (delta < -(1 << 25) || delta >= (1 << 25)) {
        return false;
    }
    *out_b = 0x14000000u | (static_cast<uint32_t>(delta) & 0x03FFFFFFu);
    return true;
}

std::vector<LicenseStatusBypassSite> scan_license_status_sites(const ImageInfo &image) {
    std::vector<LicenseStatusBypassSite> sites;
    for (const ExecutableSegment &segment : image.executable_segments) {
        const size_t total_insns = segment.size / sizeof(uint32_t);
        if (total_insns < 120) {
            continue;
        }
        auto *words = reinterpret_cast<uint32_t *>(segment.start);
        for (size_t i = 0; i + 120 <= total_insns; ++i) {
            if (words[i] != 0x6B16003Fu ||        // cmp w1, w22
                words[i + 1] != 0x54000060u ||    // b.eq +0x0c
                !is_ldur_w_imm(words[i + 2], 7u) ||
                ((words[i + 2] >> 5) & 0x1Fu) != 1u) {
                continue;
            }
            size_t missing_len = 0;
            if (!match_pp_return(&words[i + 4], total_insns - (i + 4), &missing_len)) {
                continue;
            }
            const uint32_t reg = words[i + 2] & 0x1Fu;
            const uint32_t cbnz_imm19 = static_cast<uint32_t>(1 + missing_len);
            if (words[i + 3] != (0x35000000u | (cbnz_imm19 << 5) | reg)) {
                continue;
            }
            const size_t bl_idx = i + 4 + missing_len;
            if (bl_idx >= total_insns || !is_bl(words[bl_idx])) {
                continue;
            }
            const size_t scan_end =
                (i + 140 < total_insns) ? (i + 140) : total_insns;
            std::vector<size_t> rets;
            bool has_sdiv = false;
            for (size_t j = bl_idx + 1; j < scan_end; ++j) {
                if ((words[j] & 0xFFE0FC00u) == 0x9AC00C00u) {
                    has_sdiv = true;
                }
                size_t ret_len = 0;
                if (match_pp_return(&words[j], scan_end - j, &ret_len)) {
                    rets.push_back(j);
                    j += ret_len - 1;
                }
            }
            if (rets.size() >= 5 && has_sdiv) {
                uint32_t *branch = &words[bl_idx];
                uint32_t *target = &words[rets.back()];
                const uintptr_t base_addr = reinterpret_cast<uintptr_t>(image.base);
                sites.push_back(LicenseStatusBypassSite{
                    branch,
                    target,
                    reinterpret_cast<uintptr_t>(branch) - base_addr,
                    reinterpret_cast<uintptr_t>(target) - base_addr,
                    rets.size(),
                });
            }
        }
    }
    return sites;
}

std::vector<LicenseEntitlementGateSite> scan_license_entitlement_gates(const ImageInfo &image) {
    std::vector<LicenseEntitlementGateSite> sites;
    for (const ExecutableSegment &segment : image.executable_segments) {
        const size_t total_insns = segment.size / sizeof(uint32_t);
        if (total_insns < 32) {
            continue;
        }
        auto *words = reinterpret_cast<uint32_t *>(segment.start);
        for (size_t i = 1; i + 5 <= total_insns; ++i) {
            if (!is_bl(words[i - 1]) ||
                words[i] != 0xD27C0001u ||        // eor x1, x0, #0x10
                words[i + 1] != 0xAA0103E0u ||    // mov x0, x1
                !is_dart_ret_epilogue(&words[i + 2])) {
                continue;
            }
            size_t entry = 0;
            bool found_entry = false;
            const size_t scan_begin = (i > 32) ? (i - 32) : 0;
            for (size_t j = i; j > scan_begin; --j) {
                const size_t candidate = j - 1;
                if (words[candidate] == 0xA9BF79FDu &&
                    candidate + 1 < total_insns &&
                    words[candidate + 1] == 0xAA0F03FDu) {
                    entry = candidate;
                    found_entry = true;
                    break;
                }
            }
            if (!found_entry) {
                continue;
            }
            bool saw_license_false = false;
            bool saw_field_table = false;
            bool saw_blocked_flag = false;
            bool saw_blocked_false = false;
            bool saw_false_return = false;
            for (size_t j = entry; j < i; ++j) {
                if (!saw_license_false && words[j] == 0x37200080u) {
                    saw_license_false = true;
                } else if (saw_license_false && !saw_field_table &&
                    words[j] == 0xF9403F40u) {
                    saw_field_table = true;
                } else if (saw_field_table && !saw_blocked_flag &&
                    is_ldr_x0_x0_imm(words[j])) {
                    saw_blocked_flag = true;
                } else if (saw_blocked_flag && !saw_blocked_false &&
                    words[j] == 0x372000A0u) {
                    saw_blocked_false = true;
                } else if (saw_blocked_false && !saw_false_return &&
                    words[j] == 0x9100C2C0u) {
                    saw_false_return = true;
                }
            }
            if (!saw_false_return) {
                continue;
            }
            const uintptr_t base_addr = reinterpret_cast<uintptr_t>(image.base);
            sites.push_back(LicenseEntitlementGateSite{
                &words[entry],
                reinterpret_cast<uintptr_t>(&words[entry]) - base_addr,
            });
        }
    }
    return sites;
}

std::vector<IntegrityGateBypassSite> scan_integrity_gate_bypass_sites(const ImageInfo &image) {
    std::vector<IntegrityGateBypassSite> sites;
    for (const ExecutableSegment &segment : image.executable_segments) {
        const size_t total_insns = segment.size / sizeof(uint32_t);
        if (total_insns < 16) {
            continue;
        }
        auto *words = reinterpret_cast<uint32_t *>(segment.start);
        for (size_t i = 0; i + 16 <= total_insns; ++i) {
            if (words[i] != 0xF9403F41u ||        // ldr x1, [x26, #0x78]
                !is_ldr_x1_x1_imm(words[i + 1]) ||
                words[i + 2] != 0x372000A1u ||    // tbnz w1, #4
                words[i + 3] != 0xF9403F41u ||    // ldr x1, [x26, #0x78]
                !is_ldr_x1_x1_imm(words[i + 4]) ||
                words[i + 5] != 0xAA0103E0u) {    // mov x0, x1
                continue;
            }
            for (size_t j = i + 6; j + 2 <= total_insns && j < i + 14; ++j) {
                if (words[j] != 0x6B16001Fu ||    // cmp w0, NULL
                    (words[j + 1] & 0xFF00001Fu) != 0x54000000u) { // b.eq
                    continue;
                }
                int32_t imm19 = static_cast<int32_t>((words[j + 1] >> 5) & 0x7FFFFu);
                if ((imm19 & 0x40000) != 0) {
                    imm19 |= ~0x7FFFF;
                }
                const int64_t delta_insns = static_cast<int64_t>(imm19);
                uint32_t *branch = &words[j + 1];
                uint32_t *target = branch + 1 + delta_insns;
                if (target < words || target >= words + total_insns) {
                    break;
                }
                const uintptr_t base_addr = reinterpret_cast<uintptr_t>(image.base);
                sites.push_back(IntegrityGateBypassSite{
                    branch,
                    target,
                    reinterpret_cast<uintptr_t>(branch) - base_addr,
                });
                break;
            }
        }
    }
    std::sort(
        sites.begin(),
        sites.end(),
        [](const IntegrityGateBypassSite &left, const IntegrityGateBypassSite &right) {
            return left.branch < right.branch;
        });
    sites.erase(
        std::unique(
            sites.begin(),
            sites.end(),
            [](const IntegrityGateBypassSite &left, const IntegrityGateBypassSite &right) {
                return left.branch == right.branch;
            }),
        sites.end());
    return sites;
}

struct PremiumStateFieldCount {
    uint32_t offset;
    size_t count;
};

bool is_thr_field_table_load(uint32_t insn, uint32_t reg) {
    return insn == (0xF9403F40u | reg);
}

bool is_ldr_x_from_reg(uint32_t insn, uint32_t reg, uint32_t *offset_out) {
    if ((insn & 0xFFC00000u) != 0xF9400000u ||
        ((insn >> 5) & 0x1Fu) != reg ||
        (insn & 0x1Fu) != reg) {
        return false;
    }
    *offset_out = ((insn >> 10) & 0xFFFu) * 8u;
    return true;
}

bool is_premium_field_load(uint32_t insn, uint32_t object_reg, uint32_t *field_reg) {
    if (((insn >> 21) & 0x7FFu) != 0x5C2u ||
        ((insn >> 12) & 0x1FFu) != 0x27u ||
        ((insn >> 10) & 0x3u) != 0 ||
        ((insn >> 5) & 0x1Fu) != object_reg) {
        return false;
    }
    *field_reg = insn & 0x1Fu;
    return true;
}

bool is_decompress_add(uint32_t insn, uint32_t reg) {
    return insn == (0x8B1C8000u | (reg << 5) | reg);
}

bool is_stack_store_including_reg(uint32_t insn, uint32_t reg) {
    if ((insn & 0xFFC00000u) == 0xA9000000u &&
        ((insn >> 5) & 0x1Fu) == 15u &&
        ((insn & 0x1Fu) == reg || ((insn >> 10) & 0x1Fu) == reg)) {
        return true;
    }
    return (insn & 0xFFC00000u) == 0xF9000000u &&
        ((insn >> 5) & 0x1Fu) == 15u &&
        (insn & 0x1Fu) == reg;
}

std::vector<PremiumStateReadSite> scan_premium_state_reads(const ImageInfo &image) {
    std::vector<PremiumStateReadSite> sites;
    for (const ExecutableSegment &segment : image.executable_segments) {
        const size_t total_insns = segment.size / sizeof(uint32_t);
        if (total_insns < 16) {
            continue;
        }
        auto *words = reinterpret_cast<uint32_t *>(segment.start);
        for (size_t i = 0; i + 16 <= total_insns; ++i) {
            const uint32_t object_reg = words[i] & 0x1Fu;
            if (!is_thr_field_table_load(words[i], object_reg)) {
                continue;
            }
            uint32_t static_field_offset = 0;
            if (!is_ldr_x_from_reg(words[i + 1], object_reg, &static_field_offset)) {
                continue;
            }
            for (size_t j = i + 2; j < i + 15; ++j) {
                uint32_t field_reg = 0;
                if (!is_premium_field_load(words[j], object_reg, &field_reg)) {
                    continue;
                }
                if (!is_decompress_add(words[j + 1], field_reg)) {
                    continue;
                }
                sites.push_back(PremiumStateReadSite{
                    &words[j],
                    static_field_offset,
                    0x52800400u | field_reg,
                });
                break;
            }

            bool object_stored = false;
            for (size_t j = i + 2; j < i + 32 && j + 8 < total_insns; ++j) {
                if (is_stack_store_including_reg(words[j], object_reg)) {
                    object_stored = true;
                }
                if (!object_stored) {
                    continue;
                }
                if (!is_bl(words[j])) {
                    continue;
                }
                for (size_t k = j + 1; k < j + 8; ++k) {
                    uint32_t field_reg = 0;
                    if (!is_premium_field_load(words[k], 0, &field_reg) ||
                        !is_decompress_add(words[k + 1], field_reg)) {
                        continue;
                    }
                    sites.push_back(PremiumStateReadSite{
                        &words[k],
                        static_field_offset,
                        0x52800400u | field_reg,
                    });
                    break;
                }
                break;
            }
        }
    }
    std::sort(
        sites.begin(),
        sites.end(),
        [](const PremiumStateReadSite &left, const PremiumStateReadSite &right) {
            return left.load < right.load;
        });
    sites.erase(
        std::unique(
            sites.begin(),
            sites.end(),
            [](const PremiumStateReadSite &left, const PremiumStateReadSite &right) {
                return left.load == right.load;
            }),
        sites.end());
    return sites;
}

int prepare_premium_state_patches_locked(
    const ImageInfo &image,
    std::vector<uint32_t *> *loads_out,
    uint32_t *best_offset_out,
    size_t *best_count_out,
    size_t *second_count_out) {
    const std::vector<PremiumStateReadSite> sites = scan_premium_state_reads(image);
    if (sites.empty()) {
        LOGE("premium state override scan failed: no field_27 reads");
        return -1;
    }

    std::vector<PremiumStateFieldCount> counts;
    for (const PremiumStateReadSite &site : sites) {
        bool found = false;
        for (PremiumStateFieldCount &count : counts) {
            if (count.offset == site.static_field_offset) {
                count.count += 1;
                found = true;
                break;
            }
        }
        if (!found) {
            counts.push_back(PremiumStateFieldCount{site.static_field_offset, 1});
        }
    }

    uint32_t best_offset = 0;
    size_t best_count = 0;
    size_t second_count = 0;
    for (const PremiumStateFieldCount &count : counts) {
        if (count.count > best_count) {
            second_count = best_count;
            best_count = count.count;
            best_offset = count.offset;
        } else if (count.count > second_count) {
            second_count = count.count;
        }
    }
    if (best_count < 32 || (second_count > 0 && best_count < second_count * 2)) {
        LOGE(
            "premium state override scan failed: dominant field=0x%x count=%zu second=%zu",
            best_offset,
            best_count,
            second_count);
        return -2;
    }

    for (const PremiumStateReadSite &site : sites) {
        if (site.static_field_offset != best_offset) {
            continue;
        }
        uint32_t reg_out = 0;
        bool valid_ldur = false;
        for (uint32_t obj_reg = 0; obj_reg < 31; ++obj_reg) {
            if (is_premium_field_load(*site.load, obj_reg, &reg_out) &&
                (0x52800400u | reg_out) == site.compressed_true) {
                valid_ldur = true;
                break;
            }
        }
        if (!valid_ldur) {
            LOGE("premium state site has unexpected instruction 0x%08x at %p", *site.load, site.load);
            return -4;
        }
        loads_out->push_back(site.load);
    }
    if (loads_out->size() < 32) {
        return -2;
    }
    *best_offset_out = best_offset;
    *best_count_out = best_count;
    *second_count_out = second_count;
    return 0;
}

uint32_t *g_icu_rtq_ptr = nullptr;

bool find_icu_rtq_locked(const char *library_path, uint32_t **code_out) {
    if (g_icu_rtq_ptr != nullptr) {
        *code_out = g_icu_rtq_ptr;
        return true;
    }
    const char *target = (library_path != nullptr && library_path[0] != '\0')
        ? library_path
        : "libflutter_icu.so";
    void *handle = dlopen(target, RTLD_NOW);
    if (handle == nullptr) {
        handle = dlopen("libflutter_icu.so", RTLD_NOW);
    }
    if (handle == nullptr) {
        LOGW("icu rt_q dlopen failed: %s", dlerror());
        return false;
    }
    void *sym = dlsym(handle, "rt_q");
    if (sym == nullptr) {
        LOGW("icu rt_q symbol not found");
        return false;
    }
    *code_out = reinterpret_cast<uint32_t *>(sym);
    return true;
}

// Atomic transaction commit helper: writes all units (must not already be recorded),
// appends them to g_restore_units on full success, or rolls back all on any failure.
int commit_units_locked(std::vector<RestoreUnit> &&batch, int failure_code) {
    if (g_recovery_required.load()) {
        LOGE("refusing native transaction while recovery is incomplete");
        return -20;
    }
    std::vector<RestoreUnit> applied;
    applied.reserve(batch.size());
    for (RestoreUnit &unit : batch) {
        if (unit.count != 1 && unit.count != 2) {
            return -20;
        }
    }
    g_restore_units.reserve(g_restore_units.size() + batch.size());

    std::vector<uint32_t> target_words;
    target_words.reserve(batch.size() * 2);
    for (const RestoreUnit &unit : batch) {
        target_words.push_back(unit.values[0]);
        if (unit.count == 2) {
            target_words.push_back(unit.values[1]);
        }
    }

    size_t tw = 0;
    for (const RestoreUnit &unit : batch) {
        uint32_t orig[2] = {unit.addr[0], unit.count == 2 ? unit.addr[1] : 0u};
        applied.push_back(RestoreUnit{unit.addr, {orig[0], orig[1]}, unit.count});
        const uint32_t *target_ptr = &target_words[tw];
        tw += unit.count;
        if (!write_words_verified(unit.addr, target_ptr, unit.count)) {
            LOGE("transaction write failed at %p; rolling back %zu units (incl. current)", unit.addr, applied.size());
            rollback_units_locked(applied, 0);
            return failure_code;
        }
    }

    if (g_recovery_required.load()) {
        rollback_units_locked(applied, 0);
        return -20;
    }
    for (const RestoreUnit &u : applied) {
        g_restore_units.push_back(u);
    }
    return 0;
}

int neutralize_icu_locked(const char *library_path) {
    if (g_recovery_required.load()) {
        return -20;
    }
    if (g_icu_rtq_neutralized.load()) {
        return 0;
    }
    uint32_t *icu_code = nullptr;
    if (!find_icu_rtq_locked(library_path, &icu_code)) {
        return -11;
    }
    if (icu_code[0] == kIcuMovW0One && icu_code[1] == kIcuRet) {
        LOGE("icu rt_q already modified by unknown source; refusing ownership");
        return -12;
    }
    std::vector<RestoreUnit> batch;
    batch.push_back(RestoreUnit{icu_code, {kIcuMovW0One, kIcuRet}, 2});
    const int rc = commit_units_locked(std::move(batch), -13);
    if (rc != 0) {
        return rc;
    }
    g_icu_rtq_ptr = icu_code;
    g_icu_rtq_neutralized.store(true);
    LOGI("icu rt_q neutralized atomically addr=%p", icu_code);
    return 0;
}

int install_libapp_patches_locked() {
    if (g_recovery_required.load()) {
        return -20;
    }
    if (g_license_status_bypass_installed.load()) {
        return 0;
    }
    ImageInfo image;
    if (!find_libapp(&image)) {
        return -1;
    }
    if (!has_snapshot_anchor(image)) {
        LOGE("libapp.so snapshot baseline anchor missing (fail-closed)");
        return -10;
    }

    const std::vector<LicenseStatusBypassSite> sites = scan_license_status_sites(image);
    if (sites.size() != 1) {
        LOGE("license status bypass scan failed matches=%zu (fail-closed)", sites.size());
        return sites.empty() ? -2 : -3;
    }
    const std::vector<LicenseEntitlementGateSite> gates = scan_license_entitlement_gates(image);
    if (gates.size() != 1) {
        LOGE("license entitlement gate scan failed matches=%zu (fail-closed)", gates.size());
        return gates.empty() ? -14 : -15;
    }
    const LicenseEntitlementGateSite &gate = gates.front();
    if (gate.entry[0] == 0x910082C0u && gate.entry[1] == 0xD65F03C0u) {
        LOGE("license entitlement gate already modified by unknown source; refusing ownership");
        return -16;
    }
    const std::vector<IntegrityGateBypassSite> integrity_sites =
        scan_integrity_gate_bypass_sites(image);
    if (integrity_sites.empty()) {
        LOGW("integrity gate bypass scan matches=0 (skipped)");
    }
    const LicenseStatusBypassSite &site = sites.front();
    uint32_t branch_patched = 0;
    if (!encode_unconditional_b(site.branch, site.valid_return, &branch_patched)) {
        LOGE("license status bypass branch out of range");
        return -4;
    }
    if (!is_bl(*site.branch)) {
        LOGE("license status site branch is not bl: 0x%08x", *site.branch);
        return -5;
    }

    std::vector<uint32_t *> loads;
    loads.reserve(256);
    uint32_t best_offset = 0;
    size_t best_count = 0;
    size_t second_count = 0;
    const int premium_rc = prepare_premium_state_patches_locked(
        image, &loads, &best_offset, &best_count, &second_count);
    if (premium_rc != 0) {
        return -6;
    }

    std::vector<RestoreUnit> batch;
    batch.reserve(loads.size() + integrity_sites.size() + 2);
    for (uint32_t *load : loads) {
        const uint32_t patched_word = 0x52800400u | (*load & 0x1Fu);
        batch.push_back(RestoreUnit{load, {patched_word, 0}, 1});
    }
    for (const IntegrityGateBypassSite &integrity_site : integrity_sites) {
        uint32_t patched_branch = 0;
        if (!encode_unconditional_b(
                integrity_site.branch,
                integrity_site.target,
                &patched_branch)) {
            LOGE("integrity gate bypass branch out of range");
            return -17;
        }
        batch.push_back(RestoreUnit{integrity_site.branch, {patched_branch, 0}, 1});
    }
    batch.push_back(RestoreUnit{site.branch, {branch_patched, 0}, 1});
    batch.push_back(RestoreUnit{gate.entry, {0x910082C0u, 0xD65F03C0u}, 2});

    const int rc = commit_units_locked(std::move(batch), -7);
    if (rc != 0) {
        return rc;
    }
    g_libapp_base = image.base;
    g_libapp_size = image.image_size;
    g_license_status_rva = site.rva;
    g_license_status_target_rva = site.target_rva;
    g_license_gate_rva = gate.rva;
    g_integrity_gate_patch_count = integrity_sites.size();
    g_license_status_bypass_installed.store(true);
    LOGI(
        "libapp bypass installed branch=0x%zx->0x%zx field=0x%x reads=%zu second=%zu "
        "gate=0x%zx integrity=%zu total_committed=%zu icu=%d",
        static_cast<size_t>(site.rva),
        static_cast<size_t>(site.target_rva),
        best_offset,
        best_count,
        second_count,
        static_cast<size_t>(gate.rva),
        integrity_sites.size(),
        g_restore_units.size(),
        g_icu_rtq_neutralized.load() ? 1 : 0);
    return 0;
}

void do_uninstall_locked() {
    rollback_units_locked(g_restore_units, 0);
    const bool icu_still_patched = g_icu_rtq_neutralized.load() && g_icu_rtq_ptr != nullptr &&
        g_icu_rtq_ptr[0] == kIcuMovW0One && g_icu_rtq_ptr[1] == kIcuRet;
    g_icu_rtq_neutralized.store(icu_still_patched);
    if (g_restore_units.empty()) {
        g_license_status_bypass_installed.store(false);
        g_recovery_required.store(false);
        g_license_status_rva = 0;
        g_license_status_target_rva = 0;
        g_license_gate_rva = 0;
        g_integrity_gate_patch_count = 0;
        LOGI("uninstall completed; all native instructions restored");
    } else {
        g_recovery_required.store(true);
        LOGE("uninstall incomplete: pending_restore=%zu", g_restore_units.size());
    }
}

std::string premium_status_locked() {
    char buf[360];
    snprintf(
        buf,
        sizeof(buf),
        "mode=%s bypass_installed=%d icu_neutralized=%d recovery_required=%d pending_restore=%zu "
        "base=%p site=0x%zx->0x%zx gate=0x%zx integrity=%zu",
        kMode,
        g_license_status_bypass_installed.load() ? 1 : 0,
        g_icu_rtq_neutralized.load() ? 1 : 0,
        g_recovery_required.load() ? 1 : 0,
        g_restore_units.size(),
        g_libapp_base,
        static_cast<size_t>(g_license_status_rva),
        static_cast<size_t>(g_license_status_target_rva),
        static_cast<size_t>(g_license_gate_rva),
        g_integrity_gate_patch_count);
    return std::string(buf);
}

std::string network_status_locked() {
    char buf[320];
    snprintf(
        buf,
        sizeof(buf),
        "mode=flutter_getaddrinfo_block installed=%d enabled=%d attempts=%d hits=%d slot=%p",
        g_network_guard_installed.load() ? 1 : 0,
        g_network_guard_enabled.load() ? 1 : 0,
        g_network_guard_attempts.load(),
        g_network_guard_hits.load(),
        g_getaddrinfo_slot);
    return std::string(buf);
}

}  // namespace

extern "C" JNIEXPORT jint JNICALL
Java_com_xiyunmn_reedenhook_feature_premium_NativePremiumUnlock_nativeInstallLicenseStatusBypass(
    JNIEnv *,
    jclass) {
    std::lock_guard<std::mutex> lock(g_mu);
    return install_libapp_patches_locked();
}

extern "C" JNIEXPORT jboolean JNICALL
Java_com_xiyunmn_reedenhook_feature_premium_NativePremiumUnlock_nativeIsLicenseStatusBypassInstalled(
    JNIEnv *,
    jclass) {
    std::lock_guard<std::mutex> lock(g_mu);
    return (g_license_status_bypass_installed.load() && !g_recovery_required.load()) ? JNI_TRUE : JNI_FALSE;
}

extern "C" JNIEXPORT void JNICALL
Java_com_xiyunmn_reedenhook_feature_premium_NativePremiumUnlock_nativeUninstall(
    JNIEnv *,
    jclass) {
    std::lock_guard<std::mutex> lock(g_mu);
    do_uninstall_locked();
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_xiyunmn_reedenhook_feature_premium_NativePremiumUnlock_nativeStatus(
    JNIEnv *env,
    jclass) {
    std::lock_guard<std::mutex> lock(g_mu);
    const std::string text = premium_status_locked();
    return env->NewStringUTF(text.c_str());
}

extern "C" JNIEXPORT jint JNICALL
Java_com_xiyunmn_reedenhook_feature_premium_NativeNetworkGuard_nativeInstall(
    JNIEnv *,
    jclass) {
    std::lock_guard<std::mutex> lock(g_mu);
    return install_network_guard_locked();
}

extern "C" JNIEXPORT jint JNICALL
Java_com_xiyunmn_reedenhook_feature_premium_NativeNetworkGuard_nativeNeutralizeIcuRtq(
    JNIEnv *env,
    jclass,
    jstring library_path) {
    std::lock_guard<std::mutex> lock(g_mu);
    const char *raw = library_path ? env->GetStringUTFChars(library_path, nullptr) : nullptr;
    const int rc = neutralize_icu_locked(raw);
    if (raw != nullptr) {
        env->ReleaseStringUTFChars(library_path, raw);
    }
    return rc;
}

extern "C" JNIEXPORT void JNICALL
Java_com_xiyunmn_reedenhook_feature_premium_NativeNetworkGuard_nativeSetEnabled(
    JNIEnv *,
    jclass,
    jboolean enabled) {
    g_network_guard_enabled.store(enabled == JNI_TRUE);
    LOGI(
        "network guard enabled=%d installed=%d hits=%d",
        enabled == JNI_TRUE,
        g_network_guard_installed.load() ? 1 : 0,
        g_network_guard_hits.load());
}

extern "C" JNIEXPORT jboolean JNICALL
Java_com_xiyunmn_reedenhook_feature_premium_NativeNetworkGuard_nativeIsInstalled(
    JNIEnv *,
    jclass) {
    return g_network_guard_installed.load() ? JNI_TRUE : JNI_FALSE;
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_xiyunmn_reedenhook_feature_premium_NativeNetworkGuard_nativeStatus(
    JNIEnv *env,
    jclass) {
    std::lock_guard<std::mutex> lock(g_mu);
    const std::string text = network_status_locked();
    return env->NewStringUTF(text.c_str());
}

JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void *) {
    JNIEnv *env = nullptr;
    if (vm->GetEnv(reinterpret_cast<void **>(&env), JNI_VERSION_1_6) != JNI_OK) {
        return JNI_ERR;
    }
    LOGI("JNI_OnLoad reeden_unlock v0.7.3 (Reeden >= 2.1.1-beta)");
    return JNI_VERSION_1_6;
}
