#include <print>
#include "pch.h"

import raii;
import file;

size_t RvaToFileOffset(IMAGE_NT_HEADERS* ntHeaders, DWORD rva)
{
    const IMAGE_SECTION_HEADER* sectionHeader = IMAGE_FIRST_SECTION(ntHeaders);
    for (size_t i = 0; i < ntHeaders->FileHeader.NumberOfSections; ++i, ++sectionHeader)
    {
        DWORD sectionVA = sectionHeader->VirtualAddress;
        DWORD sectionSize = sectionHeader->Misc.VirtualSize;
        if (rva >= sectionVA && rva < sectionVA + sectionSize)
        {
            return rva - sectionVA + sectionHeader->PointerToRawData;
        }
    }
    return 0;
}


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
    size_t offset = dosHeader->e_lfanew;
    auto* ntHeaders = versionDll.at<IMAGE_NT_HEADERS>(dosHeader->e_lfanew);
    offset += sizeof(IMAGE_NT_HEADERS);
    if (ntHeaders->Signature != IMAGE_NT_SIGNATURE)
    {
        std::println("Invalid PE header");
    }
    auto* fileHeader = &ntHeaders->FileHeader;
    auto* optionalHeader = &ntHeaders->OptionalHeader;

    ULONGLONG imageBase = optionalHeader->ImageBase;
    size_t imageSize = optionalHeader->SizeOfImage;

    // 打印基础信息
    std::println("ImageBase: 0x{:X}", imageBase);
    std::println("ImageSize: {}", imageSize);


    // 打印数据表
    for (size_t i = 0; i < optionalHeader->NumberOfRvaAndSizes; i++)
    {
        std::println("DataDirectory [{}] VirtualAddress:0x{:X}, size:{}", i,
                     optionalHeader->DataDirectory[i].VirtualAddress, optionalHeader->DataDirectory[i].Size);
    }

    // 节表
    size_t numSections = fileHeader->NumberOfSections;
    for (size_t i = 0; i < numSections; i++)
    {
        auto* sectionHeader = versionDll.at<IMAGE_SECTION_HEADER>(offset);
        offset += sizeof(IMAGE_SECTION_HEADER);
        char* name = reinterpret_cast<char*>(sectionHeader->Name);
        std::println("Section {}: Name={}, VirtualAddress=0x{:X}, VirtualSize=0x{:X}, SizeOfRawData=0x{:X}, "
                     "PointerToRawData=0x{:X}",
                     i, std::string_view(name, strnlen(name, 8)), sectionHeader->VirtualAddress,
                     sectionHeader->Misc.VirtualSize, sectionHeader->SizeOfRawData, sectionHeader->PointerToRawData);
    }

    // 导出表
    PIMAGE_DATA_DIRECTORY importDir = &optionalHeader->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    size_t importDirOffset = RvaToFileOffset(ntHeaders, importDir->VirtualAddress);

    auto *exportTable = versionDll.at<IMAGE_EXPORT_DIRECTORY>(importDirOffset);

    return 0;
}
