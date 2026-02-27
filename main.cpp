#include <print>
#include "pch.h"

import raii;
import file;

int main()
{
    VirtualMemRaii versionDll = file::OpenAndReadFile(L"C:\\Windows\\System32\\version.dll");
    std::println("version size: {} bytes", versionDll.size());

    // DOS头
    auto* dosHeader = versionDll.as<IMAGE_DOS_HEADER>();
    if (dosHeader->e_magic != IMAGE_DOS_SIGNATURE)
    {
        std::println("Invalid DOS header");
        return -1;
    }

    // PE头
    auto* ntHeaders = versionDll.at<IMAGE_NT_HEADERS>(dosHeader->e_lfanew);

    return 0;
}
