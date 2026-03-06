#include <print>
#include <vector>
#include "pch.h"

import raii;
import file;
import read_pe;


int main()
{
    VirtualMemRaii dll = file::OpenAndReadFile(L"C:\\Windows\\System32\\version.dll");
    std::println("version size: {} bytes", dll.size());

    // DOS头
    auto* dosHeader = dll.as<IMAGE_DOS_HEADER>();
    if (dosHeader->e_magic != IMAGE_DOS_SIGNATURE)
    {
        std::println("Invalid DOS header");
        return -1;
    }

    // PE头
    size_t offset = dosHeader->e_lfanew;
    auto* ntHeaders = dll.at<IMAGE_NT_HEADERS>(dosHeader->e_lfanew);
    offset += sizeof(IMAGE_NT_HEADERS);
    if (ntHeaders->Signature != IMAGE_NT_SIGNATURE)
    {
        std::println("Invalid PE header");
    }

    readPE(offset, dll, ntHeaders);

    return 0;
}
