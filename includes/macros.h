#ifndef _MACROS_H_
#define _MACROS_H_

#include <windows.h>
#include "native.h"

// ============================================================================
// HASHING
// ============================================================================

namespace hash {

constexpr DWORD A(const char* s, DWORD h = 0) { 
    return *s ? A(s + 1, (h << 6) + (h << 16) - h + (unsigned char)*s) : h; 
}

constexpr DWORD W(const wchar_t* s, DWORD h = 0) { 
    return *s ? W(s + 1, (h << 6) + (h << 16) - h + (unsigned char)*s) : h; 
}

inline DWORD RA(const char* s) { 
    DWORD h = 0; 
    while (*s) h = (h << 6) + (h << 16) - h + (unsigned char)*s++; 
    return h; 
}

inline DWORD RW(const wchar_t* s) { 
    DWORD h = 0; 
    while (*s) h = (h << 6) + (h << 16) - h + (unsigned char)*s++; 
    return h; 
}

}

#define HASH_A(s) (::hash::A(s))
#define HASH_W(s) (::hash::W(s))

// ============================================================================
// STRING OBFUSCATION
// ============================================================================

namespace obfstr {

constexpr unsigned char key(size_t i) {
    unsigned int h = 0x5A;
    h = (h << 6) + (h << 16) - h + (i & 0xFF);
    h = (h << 6) + (h << 16) - h + ((i >> 8) & 0xFF);
    return h & 0xFF;
}

constexpr wchar_t wkey(size_t i) {
    unsigned int h = 0x5A;
    h = (h << 6) + (h << 16) - h + (i & 0xFF);
    h = (h << 6) + (h << 16) - h + ((i >> 8) & 0xFF);
    return h & 0xFFFF;
}

template<size_t... Is> struct seq {};
template<size_t N, size_t... Is> struct gen : gen<N - 1, N - 1, Is...> {};
template<size_t... Is> struct gen<0, Is...> { using type = seq<Is...>; };

template<size_t N> struct Str  { char d[N]; };
template<size_t N> struct WStr { wchar_t d[N]; };

template<size_t N, size_t... I> 
constexpr Str<N> enc(const char (&s)[N], seq<I...>) { 
    return {{ char(s[I] ^ key(I))... }}; 
}

template<size_t N> 
constexpr Str<N> enc(const char (&s)[N]) { 
    return enc(s, typename gen<N>::type{}); 
}

template<size_t N, size_t... I> 
constexpr WStr<N> wenc(const wchar_t (&s)[N], seq<I...>) { 
    return {{ wchar_t(s[I] ^ wkey(I))... }}; 
}

template<size_t N> 
constexpr WStr<N> wenc(const wchar_t (&s)[N]) { 
    return wenc(s, typename gen<N>::type{}); 
}

}

#ifdef DEBUG
    #define OBF_STR(s)  (s)
    #define OBF_WSTR(s) (s)
#else
    #define OBF_STR(s) ([]() -> char* { \
        constexpr auto o = ::obfstr::enc(s); \
        static volatile char b[sizeof(s)] = {0}; \
        for (size_t i = 0; i < sizeof(s); i++) \
            b[i] = o.d[i] ^ ::obfstr::key(i); \
        return const_cast<char*>(b); \
    }())

    #define OBF_WSTR(s) ([]() -> wchar_t* { \
        constexpr auto o = ::obfstr::wenc(s); \
        static volatile wchar_t b[sizeof(s) / sizeof(wchar_t)] = {0}; \
        for (size_t i = 0; i < sizeof(s) / sizeof(wchar_t); i++) \
            b[i] = o.d[i] ^ ::obfstr::wkey(i); \
        return const_cast<wchar_t*>(b); \
    }())
#endif

// ============================================================================
// API RESOLUTION
// ============================================================================

#define D_API(fn) decltype(fn)* fn = nullptr

#define DEREF_API_H(module, fn) \
    fn = reinterpret_cast<decltype(fn)>(GetProcAddressByHash(module, HASH_A(#fn)))

// ============================================================================
// PE PARSING
// ============================================================================

inline FARPROC GetProcAddressByHash(HMODULE m, DWORD h) {
    if (!m) return nullptr;
    
    auto dos = (PIMAGE_DOS_HEADER)m;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return nullptr;
    
    auto nt = (PIMAGE_NT_HEADERS)((BYTE*)m + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return nullptr;
    
    DWORD rva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
    if (!rva) return nullptr;
    
    auto exp = (PIMAGE_EXPORT_DIRECTORY)((BYTE*)m + rva);
    auto fn  = (PDWORD)((BYTE*)m + exp->AddressOfFunctions);
    auto nm  = (PDWORD)((BYTE*)m + exp->AddressOfNames);
    auto od  = (PWORD)((BYTE*)m + exp->AddressOfNameOrdinals);
    
    for (DWORD i = 0; i < exp->NumberOfNames; i++) {
        if (::hash::RA((char*)m + nm[i]) == h) {
            return (FARPROC)((BYTE*)m + fn[od[i]]);
        }
    }
    
    return nullptr;
}

enum ModuleValidation {
    MOD_VALID           = 0,
    MOD_INVALID_ENTRY   = 1,
    MOD_NOT_SYSTEM32    = 2,
    MOD_INVALID_DOS     = 3,
    MOD_INVALID_NT      = 4
};

inline ModuleValidation IsValidSystemModule(LDR_DATA_TABLE_ENTRY* ent, const wchar_t** outPath = nullptr) {
    if (!ent || !ent->DllBase || !ent->FullDllName.Buffer) {
        return MOD_INVALID_ENTRY;
    }
    
    auto name = ent->FullDllName.Buffer;
    auto len  = ent->FullDllName.Length / sizeof(wchar_t);
    
    if (outPath) *outPath = name;
    
    bool hasSystem32 = false;
    for (size_t i = 0; i + 8 < len; i++) {
        if ((name[i]   == L's' || name[i]   == L'S') &&
            (name[i+1] == L'y' || name[i+1] == L'Y') &&
            (name[i+2] == L's' || name[i+2] == L'S') &&
            (name[i+3] == L't' || name[i+3] == L'T') &&
            (name[i+4] == L'e' || name[i+4] == L'E') &&
            (name[i+5] == L'm' || name[i+5] == L'M') &&
            (name[i+6] == L'3' ) &&
            (name[i+7] == L'2' ) &&
            (name[i+8] == L'\\')) {
            hasSystem32 = true;
            break;
        }
    }
    
    if (!hasSystem32) {
        return MOD_NOT_SYSTEM32;
    }
    
    auto dos = (PIMAGE_DOS_HEADER)ent->DllBase;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) {
        return MOD_INVALID_DOS;
    }
    
    auto nt = (PIMAGE_NT_HEADERS)((BYTE*)ent->DllBase + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) {
        return MOD_INVALID_NT;
    }
    
    return MOD_VALID;
}

inline HMODULE GetModuleHandleByHash(DWORD h, ModuleValidation* outResult = nullptr, const wchar_t** outPath = nullptr) {
    auto peb = NtCurrentPeb();
    if (!peb || !peb->Ldr) return nullptr;
    
    auto head = &peb->Ldr->InMemoryOrderModuleList;
    
    for (auto e = head->Flink; e != head; e = e->Flink) {
        auto ent = CONTAINING_RECORD(e, LDR_DATA_TABLE_ENTRY, InMemoryOrderLinks);
        
        if (ent->BaseDllName.Buffer && ::hash::RW(ent->BaseDllName.Buffer) == h) {
            const wchar_t* path = nullptr;
            ModuleValidation result = IsValidSystemModule(ent, &path);
            
            if (outPath) *outPath = path;
            if (outResult) *outResult = result;
            
            if (result != MOD_VALID) continue;
            return (HMODULE)ent->DllBase;
        }
    }
    
    return nullptr;
}

#endif