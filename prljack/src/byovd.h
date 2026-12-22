#pragma once
#include <windows.h>
#include <string>

struct ByovdDrv {
    const wchar_t* file;
    const wchar_t* svc;
    const wchar_t* device;
    DWORD ioctlRead;
    DWORD ioctlWrite;
};

extern const ByovdDrv* g_byovd;

bool ByovdLoad(const std::wstring& dir);
void ByovdUnload();
bool KRead(ULONGLONG addr, void* buf, DWORD len);
bool KWrite(ULONGLONG addr, const void* buf, DWORD len);
bool KProtectPid(DWORD pid, const wchar_t* image);
bool KUnprotectPid(DWORD pid, const wchar_t* image);
ULONGLONG KBase();