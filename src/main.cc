#include "common.h"

Root g_Root;

static void Run() {
    if (!g_Root.Init()) 
        return;
    
    DBG_PTR("kernel32", g_Root.k32.h);
    DBG_PTR("ntdll", g_Root.nt.h);
    
    HMODULE hUser32 = g_Root.Load(OBF_STR("user32.dll"));
    DBG_PTR("user32", hUser32);
    
    if (hUser32) {
        D_API(MessageBoxA);
        DEREF_API_H(hUser32, MessageBoxA);
        
        if (MessageBoxA) {
            DBG("[*] MessageBoxA");
            MessageBoxA(NULL, OBF_STR("Loader initialized!"), OBF_STR("Success"), MB_OK);
        }
    }
}

extern "C" void _Start() {
    Run();
    g_Root.Exit(0);
}

extern "C" BOOL WINAPI DllMain(HINSTANCE hDll, DWORD dwReason, LPVOID lpReserved) {
    (void)hDll; 
    (void)lpReserved;
    
    if (dwReason == DLL_PROCESS_ATTACH) {
        Run();
    }
    
    return TRUE;
}

#ifdef BUILD_DLL
extern "C" __declspec(dllexport) void Main() {
    Run();
}
#endif
