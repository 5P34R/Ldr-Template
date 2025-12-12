#ifndef _COMMON_H_
#define _COMMON_H_

#include <windows.h>
#include "macros.h"

struct Kernel32 {
    HMODULE h = nullptr;
    HMODULE hClean = nullptr;
    bool isTrap = false;
    
    D_API(LoadLibraryA);
    D_API(LoadLibraryW);
    D_API(GetProcAddress);
    D_API(ExitProcess);
    D_API(VirtualAlloc);
    D_API(VirtualFree);
    D_API(VirtualProtect);
    D_API(GetStdHandle);
    D_API(WriteConsoleA);
    D_API(CreateFileA);
    D_API(CreateFileW);
    D_API(ReadFile);
    D_API(WriteFile);
    D_API(CloseHandle);
    D_API(GetFileSize);
    D_API(SetFilePointer);
    
    bool Init(ModuleValidation* trapResult = nullptr, const wchar_t** trapPath = nullptr) {
        h = GetModuleHandleByHash(HASH_W(L"KERNEL32.DLL"), trapResult, trapPath);
        if (!h) return false;
        
        DEREF_API_H(h, LoadLibraryA);
        DEREF_API_H(h, LoadLibraryW);
        DEREF_API_H(h, GetProcAddress);
        DEREF_API_H(h, ExitProcess);
        DEREF_API_H(h, VirtualAlloc);
        DEREF_API_H(h, VirtualFree);
        DEREF_API_H(h, VirtualProtect);
        DEREF_API_H(h, GetStdHandle);
        DEREF_API_H(h, WriteConsoleA);
        DEREF_API_H(h, CreateFileA);
        DEREF_API_H(h, CreateFileW);
        DEREF_API_H(h, ReadFile);
        DEREF_API_H(h, WriteFile);
        DEREF_API_H(h, CloseHandle);
        DEREF_API_H(h, GetFileSize);
        DEREF_API_H(h, SetFilePointer);
        
        return LoadLibraryA != nullptr;
    }
};

struct Ntdll {
    HMODULE h = nullptr;
    HMODULE hClean = nullptr;
    bool isTrap = false;
    
    D_API(NtAllocateVirtualMemory);
    D_API(NtFreeVirtualMemory);
    D_API(NtProtectVirtualMemory);
    D_API(NtReadVirtualMemory);
    D_API(NtWriteVirtualMemory);
    D_API(NtQueryInformationProcess);
    D_API(NtQuerySystemInformation);
    D_API(NtCreateThreadEx);
    D_API(NtOpenProcess);
    D_API(NtClose);
    D_API(RtlInitUnicodeString);
    D_API(LdrLoadDll);
    
    bool Init(ModuleValidation* trapResult = nullptr, const wchar_t** trapPath = nullptr) {
        h = GetModuleHandleByHash(HASH_W(L"ntdll.dll"), trapResult, trapPath);
        if (!h) return false;
        
        DEREF_API_H(h, NtAllocateVirtualMemory);
        DEREF_API_H(h, NtFreeVirtualMemory);
        DEREF_API_H(h, NtProtectVirtualMemory);
        DEREF_API_H(h, NtReadVirtualMemory);
        DEREF_API_H(h, NtWriteVirtualMemory);
        DEREF_API_H(h, NtQueryInformationProcess);
        DEREF_API_H(h, NtQuerySystemInformation);
        DEREF_API_H(h, NtCreateThreadEx);
        DEREF_API_H(h, NtOpenProcess);
        DEREF_API_H(h, NtClose);
        DEREF_API_H(h, RtlInitUnicodeString);
        DEREF_API_H(h, LdrLoadDll);
        
        return NtAllocateVirtualMemory != nullptr;
    }
};

class Root {
public:
    Kernel32 k32;
    Ntdll    nt;
    bool     trapDetected = false;
    
    bool Init() {
        ModuleValidation k32Result = MOD_VALID;
        ModuleValidation ntResult = MOD_VALID;
        const wchar_t* k32Path = nullptr;
        const wchar_t* ntPath = nullptr;
        
        if (!k32.Init(&k32Result, &k32Path)) {
#ifdef DEBUG
            PrintTrapStatus("KERNEL32.DLL", k32Result, k32Path);
#endif
            k32.isTrap = true;
            trapDetected = true;
            return false;
        }
        
#ifdef DEBUG
        PrintTrapStatus("KERNEL32.DLL", k32Result, k32Path);
#endif
        
        if (!nt.Init(&ntResult, &ntPath)) {
#ifdef DEBUG
            PrintTrapStatus("ntdll.dll", ntResult, ntPath);
#endif
            nt.isTrap = true;
            trapDetected = true;
            
            nt.hClean = LoadCleanDll(L"ntdll.dll");
            if (nt.hClean) {
#ifdef DEBUG
                Print("[*] Loaded clean ntdll.dll from disk\r\n");
#endif
                nt.NtAllocateVirtualMemory = (decltype(nt.NtAllocateVirtualMemory))GetProcAddressByHash(nt.hClean, HASH_A("NtAllocateVirtualMemory"));
                nt.NtFreeVirtualMemory = (decltype(nt.NtFreeVirtualMemory))GetProcAddressByHash(nt.hClean, HASH_A("NtFreeVirtualMemory"));
                nt.NtProtectVirtualMemory = (decltype(nt.NtProtectVirtualMemory))GetProcAddressByHash(nt.hClean, HASH_A("NtProtectVirtualMemory"));
                nt.NtReadVirtualMemory = (decltype(nt.NtReadVirtualMemory))GetProcAddressByHash(nt.hClean, HASH_A("NtReadVirtualMemory"));
                nt.NtWriteVirtualMemory = (decltype(nt.NtWriteVirtualMemory))GetProcAddressByHash(nt.hClean, HASH_A("NtWriteVirtualMemory"));
                nt.NtQueryInformationProcess = (decltype(nt.NtQueryInformationProcess))GetProcAddressByHash(nt.hClean, HASH_A("NtQueryInformationProcess"));
                nt.NtQuerySystemInformation = (decltype(nt.NtQuerySystemInformation))GetProcAddressByHash(nt.hClean, HASH_A("NtQuerySystemInformation"));
                nt.NtCreateThreadEx = (decltype(nt.NtCreateThreadEx))GetProcAddressByHash(nt.hClean, HASH_A("NtCreateThreadEx"));
                nt.NtOpenProcess = (decltype(nt.NtOpenProcess))GetProcAddressByHash(nt.hClean, HASH_A("NtOpenProcess"));
                nt.NtClose = (decltype(nt.NtClose))GetProcAddressByHash(nt.hClean, HASH_A("NtClose"));
                nt.RtlInitUnicodeString = (decltype(nt.RtlInitUnicodeString))GetProcAddressByHash(nt.hClean, HASH_A("RtlInitUnicodeString"));
                nt.LdrLoadDll = (decltype(nt.LdrLoadDll))GetProcAddressByHash(nt.hClean, HASH_A("LdrLoadDll"));
            }
        } else {
#ifdef DEBUG
            PrintTrapStatus("ntdll.dll", ntResult, ntPath);
#endif
        }
        
        return true;
    }
    
    HMODULE LoadCleanDll(const wchar_t* dllName) {
        if (!k32.CreateFileW || !k32.ReadFile || !k32.GetFileSize ||
            !k32.CloseHandle || !k32.VirtualAlloc || !k32.VirtualFree || !k32.VirtualProtect)
            return nullptr;
        
        wchar_t path[260];
        const wchar_t* sysDir = L"C:\\Windows\\System32\\";
        
        int i = 0;
        while (sysDir[i]) { path[i] = sysDir[i]; i++; }
        int j = 0;
        while (dllName[j]) { path[i++] = dllName[j++]; }
        path[i] = 0;
        
        HANDLE hFile = k32.CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, nullptr,
                                       OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (hFile == INVALID_HANDLE_VALUE) return nullptr;
        
        DWORD fileSize = k32.GetFileSize(hFile, nullptr);
        if (fileSize == INVALID_FILE_SIZE || fileSize < sizeof(IMAGE_DOS_HEADER)) {
            k32.CloseHandle(hFile);
            return nullptr;
        }
        
        LPVOID fileBuffer = k32.VirtualAlloc(nullptr, fileSize, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!fileBuffer) {
            k32.CloseHandle(hFile);
            return nullptr;
        }
        
        DWORD bytesRead;
        if (!k32.ReadFile(hFile, fileBuffer, fileSize, &bytesRead, nullptr) || bytesRead != fileSize) {
            k32.VirtualFree(fileBuffer, 0, MEM_RELEASE);
            k32.CloseHandle(hFile);
            return nullptr;
        }
        k32.CloseHandle(hFile);
        
        auto dos = (PIMAGE_DOS_HEADER)fileBuffer;
        if (dos->e_magic != IMAGE_DOS_SIGNATURE) {
            k32.VirtualFree(fileBuffer, 0, MEM_RELEASE);
            return nullptr;
        }
        
        auto ntHdr = (PIMAGE_NT_HEADERS)((BYTE*)fileBuffer + dos->e_lfanew);
        if (ntHdr->Signature != IMAGE_NT_SIGNATURE) {
            k32.VirtualFree(fileBuffer, 0, MEM_RELEASE);
            return nullptr;
        }
        
        SIZE_T imageSize = ntHdr->OptionalHeader.SizeOfImage;
        LPVOID imageBase = k32.VirtualAlloc(nullptr, imageSize, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!imageBase) {
            k32.VirtualFree(fileBuffer, 0, MEM_RELEASE);
            return nullptr;
        }
        
        for (DWORD x = 0; x < ntHdr->OptionalHeader.SizeOfHeaders; x++) {
            ((BYTE*)imageBase)[x] = ((BYTE*)fileBuffer)[x];
        }
        
        auto section = IMAGE_FIRST_SECTION(ntHdr);
        for (WORD x = 0; x < ntHdr->FileHeader.NumberOfSections; x++) {
            if (section[x].SizeOfRawData > 0) {
                for (DWORD y = 0; y < section[x].SizeOfRawData; y++) {
                    ((BYTE*)imageBase + section[x].VirtualAddress)[y] =
                        ((BYTE*)fileBuffer + section[x].PointerToRawData)[y];
                }
            }
        }
        
        k32.VirtualFree(fileBuffer, 0, MEM_RELEASE);
        
        DWORD oldProtect;
        k32.VirtualProtect(imageBase, imageSize, PAGE_EXECUTE_READ, &oldProtect);
        
        return (HMODULE)imageBase;
    }
    
    HMODULE Load(const char* dll) { 
        return k32.LoadLibraryA ? k32.LoadLibraryA(dll) : nullptr; 
    }
    
    HMODULE LoadW(const wchar_t* dll) { 
        return k32.LoadLibraryW ? k32.LoadLibraryW(dll) : nullptr; 
    }
    
    void Exit(UINT c = 0) { 
        if (k32.ExitProcess) k32.ExitProcess(c); 
        while(1); 
    }

#ifdef DEBUG
    void Print(const char* s) {
        if (!k32.GetStdHandle || !k32.WriteConsoleA) return;
        DWORD w; int n = 0; while (s[n]) n++;
        k32.WriteConsoleA(k32.GetStdHandle((DWORD)-11), s, n, &w, nullptr);
    }
    
    void PrintPtr(void* p) {
        char b[19] = "0x0000000000000000";
        for (int i = 17; i >= 2; i--) {
            int x = ((unsigned long long)p >> ((17-i)*4)) & 0xF;
            b[i] = x < 10 ? '0'+x : 'A'+x-10;
        }
        Print(b);
    }
    
    void PrintTrapStatus(const char* module, ModuleValidation result, const wchar_t* path) {
        if (result == MOD_VALID) {
            Print("[+] ");
            Print(module);
            Print(" OK\r\n");
        } else {
            Print("[!] TRAP DETECTED for ");
            Print(module);
            Print(": ");
            switch (result) {
                case MOD_INVALID_ENTRY: Print("invalid entry"); break;
                case MOD_NOT_SYSTEM32:  Print("not in System32"); break;
                case MOD_INVALID_DOS:   Print("invalid DOS header"); break;
                case MOD_INVALID_NT:    Print("invalid NT header"); break;
                default:                Print("unknown"); break;
            }
            Print("\r\n");
        }
    }
    
#define DBG(m)       g_Root.Print(m); g_Root.Print("\r\n")
#define DBG_PTR(n,p) g_Root.Print("[+] " n " @ "); g_Root.PrintPtr((void*)p); g_Root.Print("\r\n")
#else
#define DBG(m)
#define DBG_PTR(n,p)
#endif
};

#endif