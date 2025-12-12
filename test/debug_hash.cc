#include <windows.h>
#include <stdio.h>
#include "../includes/macros.h"

// Test to print hash values and debug module resolution
int main() {
    printf("=== Hash Debug Tool ===\n\n");
    
    // Print compile-time hashes
    printf("Compile-time hashes:\n");
    printf("  HASH_W(L\"kernel32.dll\") = 0x%08X\n", HASH_W(L"kernel32.dll"));
    printf("  HASH_W(L\"KERNEL32.DLL\") = 0x%08X\n", HASH_W(L"KERNEL32.DLL"));
    printf("  HASH_W(L\"Kernel32.dll\") = 0x%08X\n", HASH_W(L"Kernel32.dll"));
    printf("  HASH_A(\"LoadLibraryA\") = 0x%08X\n", HASH_A("LoadLibraryA"));
    printf("  HASH_A(\"MessageBoxA\") = 0x%08X\n", HASH_A("MessageBoxA"));
    printf("  HASH_A(\"ExitProcess\") = 0x%08X\n", HASH_A("ExitProcess"));
    printf("\n");
    
    // Walk PEB and print module names with their hashes
    printf("Loaded modules (from PEB):\n");
    _PEB *pPeb = NtCurrentPeb();
    
    if (pPeb && pPeb->Ldr) {
        PPEB_LDR_DATA pLdr = pPeb->Ldr;
        LIST_ENTRY* pListHead = &pLdr->InMemoryOrderModuleList;
        LIST_ENTRY* pListEntry = pListHead->Flink;
        
        while (pListEntry != pListHead) {
            PLDR_DATA_TABLE_ENTRY pEntry = CONTAINING_RECORD(
                pListEntry, LDR_DATA_TABLE_ENTRY, InMemoryOrderLinks);
            
            if (pEntry->BaseDllName.Buffer) {
                DWORD hash = ::hash::RuntimeSdbmW(pEntry->BaseDllName.Buffer);
                wprintf(L"  [0x%08X] %s @ 0x%p\n", 
                    hash, 
                    pEntry->BaseDllName.Buffer,
                    pEntry->DllBase);
            }
            
            pListEntry = pListEntry->Flink;
        }
    }
    
    printf("\n=== Testing GetModuleHandleByHash ===\n");
    
    // Test with different hash values
    HMODULE hMod;
    
    hMod = GetModuleHandleByHash(HASH_W(L"kernel32.dll"));
    printf("  GetModuleHandleByHash(HASH_W(L\"kernel32.dll\")) = 0x%p\n", hMod);
    
    hMod = GetModuleHandleByHash(HASH_W(L"KERNEL32.DLL"));
    printf("  GetModuleHandleByHash(HASH_W(L\"KERNEL32.DLL\")) = 0x%p\n", hMod);
    
    // Compare with actual GetModuleHandle
    HMODULE hActual = GetModuleHandleA("kernel32.dll");
    printf("  GetModuleHandleA(\"kernel32.dll\") = 0x%p\n", hActual);
    
    printf("\n=== Testing GetProcAddressByHash ===\n");
    
    if (hActual) {
        FARPROC pFunc;
        
        pFunc = GetProcAddressByHash(hActual, HASH_A("LoadLibraryA"));
        printf("  GetProcAddressByHash(\"LoadLibraryA\") = 0x%p\n", pFunc);
        printf("  GetProcAddress(\"LoadLibraryA\") = 0x%p\n", GetProcAddress(hActual, "LoadLibraryA"));
        
        pFunc = GetProcAddressByHash(hActual, HASH_A("ExitProcess"));
        printf("  GetProcAddressByHash(\"ExitProcess\") = 0x%p\n", pFunc);
        printf("  GetProcAddress(\"ExitProcess\") = 0x%p\n", GetProcAddress(hActual, "ExitProcess"));
    }
    
    return 0;
}