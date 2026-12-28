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
#include <mutex>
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
};

struct Patch {
    uint32_t *addr;
    uint32_t original;
    uint32_t patched;
};

struct LicenseStatusBypassSite {
    uint32_t *branch;
    uint32_t *valid_return;
    uintptr_t rva;
    uintptr_t target_rva;
    size_t return_count;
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
std::vector<Patch> g_patches;

std::atomic<bool> g_network_guard_enabled{true};
std::atomic<bool> g_network_guard_installed{false};
std::atomic<int> g_network_guard_hits{0};
std::atomic<int> g_network_guard_attempts{0};
void **g_getaddrinfo_slot = nullptr;
GetAddrInfoFn g_real_getaddrinfo = nullptr;

std::atomic<bool> g_icu_rtq_neutralized{false};
uint32_t *g_icu_rtq_addr = nullptr;
uint32_t g_icu_rtq_orig[2]{0, 0};
bool g_icu_rtq_has_orig = false;

std::atomic<bool> g_license_status_bypass_installed{false};
uintptr_t g_license_status_rva = 0;
uintptr_t g_license_status_target_rva = 0;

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

    const size_t page = static_cast<size_t>(sysconf(_SC_PAGESIZE));
    const uintptr_t start = reinterpret_cast<uintptr_t>(slot) & ~(page - 1);
    if (mprotect(reinterpret_cast<void *>(start), page, PROT_READ | PROT_WRITE) != 0) {
        LOGE("network guard mprotect RW failed slot=%p errno=%d", slot, errno);
        return false;
    }
    *slot = replacement;
    return *slot == replacement;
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
    g_network_guard_enabled.store(true);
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
    const size_t page = static_cast<size_t>(sysconf(_SC_PAGESIZE));
    const uintptr_t start = reinterpret_cast<uintptr_t>(addr) & ~(page - 1);
    const uintptr_t end =
        (reinterpret_cast<uintptr_t>(addr) + len + page - 1) & ~(page - 1);
    if (mprotect(reinterpret_cast<void *>(start), end - start, permissions) != 0) {
        LOGE("mprotect failed addr=%p permissions=0x%x errno=%d", addr, permissions, errno);
        return false;
    }
    return true;
}

bool patch_instruction(uint32_t *addr, uint32_t patched) {
    const uint32_t original = *addr;
    if (original == patched) {
        return true;
    }
    if (!set_page_permissions(addr, sizeof(*addr), PROT_READ | PROT_WRITE | PROT_EXEC)) {
        return false;
    }

    *addr = patched;
    __builtin___clear_cache(
        reinterpret_cast<char *>(addr),
        reinterpret_cast<char *>(addr) + sizeof(*addr));
    set_page_permissions(addr, sizeof(*addr), PROT_READ | PROT_EXEC);

    if (*addr != patched) {
        LOGE("patch readback failed at %p wrote=0x%08x read=0x%08x", addr, patched, *addr);
        return false;
    }
    g_patches.push_back(Patch{addr, original, patched});
    return true;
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

int install_premium_state_override_locked(const ImageInfo &image) {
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

    size_t patched_count = 0;
    for (const PremiumStateReadSite &site : sites) {
        if (site.static_field_offset != best_offset) {
            continue;
        }
        if (!patch_instruction(site.load, site.compressed_true)) {
            return -3;
        }
        patched_count += 1;
    }
    LOGI(
        "premium state override installed field=0x%x reads=%zu second=%zu patches=%zu",
        best_offset,
        best_count,
        second_count,
        patched_count);
    return 0;
}

int neutralize_icu_rtq_locked(const char *library_path) {
    if (g_icu_rtq_neutralized.load()) {
        return 0;
    }
    const char *target = (library_path != nullptr && library_path[0] != '\0')
        ? library_path
        : "libflutter_icu.so";
    void *handle = dlopen(target, RTLD_NOW);
    if (handle == nullptr && target != library_path) {
        LOGW("icu rt_q dlopen failed path=%s err=%s", target, dlerror());
        return -1;
    }
    if (handle == nullptr) {
        handle = dlopen("libflutter_icu.so", RTLD_NOW);
    }
    if (handle == nullptr) {
        LOGW("icu rt_q dlopen failed path=%s err=%s", target, dlerror());
        return -1;
    }
    void *sym = dlsym(handle, "rt_q");
    if (sym == nullptr) {
        LOGW("icu rt_q symbol not found");
        return -2;
    }
    auto *code = reinterpret_cast<uint32_t *>(sym);
    constexpr uint32_t kMovW0One = 0x52800020u;
    constexpr uint32_t kRet = 0xD65F03C0u;
    if (code[0] == kMovW0One && code[1] == kRet) {
        g_icu_rtq_addr = code;
        g_icu_rtq_neutralized.store(true);
        LOGI("icu rt_q already neutralized addr=%p has_orig=%d", code, g_icu_rtq_has_orig ? 1 : 0);
        return 0;
    }
    if (!set_page_permissions(code, 8, PROT_READ | PROT_WRITE | PROT_EXEC)) {
        return -3;
    }
    g_icu_rtq_orig[0] = code[0];
    g_icu_rtq_orig[1] = code[1];
    g_icu_rtq_has_orig = true;
    code[0] = kMovW0One;
    code[1] = kRet;
    __builtin___clear_cache(
        reinterpret_cast<char *>(code),
        reinterpret_cast<char *>(code) + 8);
    set_page_permissions(code, 8, PROT_READ | PROT_EXEC);
    if (code[0] != kMovW0One || code[1] != kRet) {
        LOGE("icu rt_q patch readback failed addr=%p", code);
        return -4;
    }
    g_icu_rtq_addr = code;
    g_icu_rtq_neutralized.store(true);
    LOGI("icu rt_q neutralized addr=%p orig=0x%08x,0x%08x", code, g_icu_rtq_orig[0], g_icu_rtq_orig[1]);
    return 0;
}

int install_license_status_bypass_locked() {
    if (g_license_status_bypass_installed.load()) {
        return 0;
    }
    ImageInfo image;
    if (!find_libapp(&image)) {
        LOGW("license status bypass: libapp.so not loaded yet");
        return -1;
    }
    g_libapp_base = image.base;
    g_libapp_size = image.image_size;

    const std::vector<LicenseStatusBypassSite> sites = scan_license_status_sites(image);
    if (sites.size() != 1) {
        LOGE("license status bypass scan failed matches=%zu (fail-closed)", sites.size());
        return sites.empty() ? -2 : -3;
    }
    const LicenseStatusBypassSite &site = sites.front();
    uint32_t patched = 0;
    if (!encode_unconditional_b(site.branch, site.valid_return, &patched)) {
        LOGE(
            "license status bypass branch out of range rva=0x%zx -> 0x%zx",
            static_cast<size_t>(site.rva),
            static_cast<size_t>(site.target_rva));
        return -4;
    }
    if (!patch_instruction(site.branch, patched)) {
        return -5;
    }
    const int premium_state_code = install_premium_state_override_locked(image);
    if (premium_state_code != 0) {
        return -6;
    }
    g_license_status_rva = site.rva;
    g_license_status_target_rva = site.target_rva;
    g_license_status_bypass_installed.store(true);
    LOGI(
        "license status bypass installed rva=0x%zx -> 0x%zx insn=0x%08x rets=%zu",
        static_cast<size_t>(site.rva),
        static_cast<size_t>(site.target_rva),
        patched,
        site.return_count);
    return 0;
}

void do_uninstall_locked() {
    for (auto it = g_patches.rbegin(); it != g_patches.rend(); ++it) {
        const Patch &patch = *it;
        if (!set_page_permissions(
                patch.addr,
                sizeof(*patch.addr),
                PROT_READ | PROT_WRITE | PROT_EXEC)) {
            continue;
        }
        *patch.addr = patch.original;
        __builtin___clear_cache(
            reinterpret_cast<char *>(patch.addr),
            reinterpret_cast<char *>(patch.addr) + sizeof(*patch.addr));
        set_page_permissions(patch.addr, sizeof(*patch.addr), PROT_READ | PROT_EXEC);
    }
    g_patches.clear();
    g_license_status_rva = 0;
    g_license_status_target_rva = 0;
    g_license_status_bypass_installed.store(false);
    if (g_icu_rtq_neutralized.load() && g_icu_rtq_addr != nullptr) {
        if (g_icu_rtq_has_orig &&
            set_page_permissions(g_icu_rtq_addr, 8, PROT_READ | PROT_WRITE | PROT_EXEC)) {
            g_icu_rtq_addr[0] = g_icu_rtq_orig[0];
            g_icu_rtq_addr[1] = g_icu_rtq_orig[1];
            __builtin___clear_cache(
                reinterpret_cast<char *>(g_icu_rtq_addr),
                reinterpret_cast<char *>(g_icu_rtq_addr) + 8);
            set_page_permissions(g_icu_rtq_addr, 8, PROT_READ | PROT_EXEC);
            g_icu_rtq_has_orig = false;
            g_icu_rtq_orig[0] = 0;
            g_icu_rtq_orig[1] = 0;
        } else if (!g_icu_rtq_has_orig) {
            LOGW("icu rt_q restore skipped: original instructions were not captured");
        }
        g_icu_rtq_neutralized.store(false);
    }
    LOGI("uninstalled and restored patches");
}

}  // namespace

extern "C" JNIEXPORT jint JNICALL
Java_com_xiyunmn_reedenhook_feature_premium_NativePremiumUnlock_nativeInstallLicenseStatusBypass(
    JNIEnv *,
    jclass) {
    std::lock_guard<std::mutex> lock(g_mu);
    return install_license_status_bypass_locked();
}

extern "C" JNIEXPORT jboolean JNICALL
Java_com_xiyunmn_reedenhook_feature_premium_NativePremiumUnlock_nativeIsLicenseStatusBypassInstalled(
    JNIEnv *,
    jclass) {
    return g_license_status_bypass_installed.load() ? JNI_TRUE : JNI_FALSE;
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
    char buf[320];
    snprintf(
        buf,
        sizeof(buf),
        "mode=%s bypass_installed=%d icu_neutralized=%d base=%p size=0x%zx "
        "site=0x%zx->0x%zx patches=%zu",
        kMode,
        g_license_status_bypass_installed.load() ? 1 : 0,
        g_icu_rtq_neutralized.load() ? 1 : 0,
        g_libapp_base,
        g_libapp_size,
        static_cast<size_t>(g_license_status_rva),
        static_cast<size_t>(g_license_status_target_rva),
        g_patches.size());
    return env->NewStringUTF(buf);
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
    const int rc = neutralize_icu_rtq_locked(raw);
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
    char buf[320];
    snprintf(
        buf,
        sizeof(buf),
        "mode=flutter_getaddrinfo_block installed=%d enabled=%d attempts=%d "
        "hits=%d slot=%p real=%p",
        g_network_guard_installed.load() ? 1 : 0,
        g_network_guard_enabled.load() ? 1 : 0,
        g_network_guard_attempts.load(),
        g_network_guard_hits.load(),
        g_getaddrinfo_slot,
        reinterpret_cast<void *>(g_real_getaddrinfo));
    return env->NewStringUTF(buf);
}

JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void *) {
    JNIEnv *env = nullptr;
    if (vm->GetEnv(reinterpret_cast<void **>(&env), JNI_VERSION_1_6) != JNI_OK) {
        return JNI_ERR;
    }
    LOGI("JNI_OnLoad reeden_unlock v0.7.2 (Reeden >= 2.1.1-beta)");
    return JNI_VERSION_1_6;
}
