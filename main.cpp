#include <print>
#include <vector>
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
        auto* sectionHeader = dll.at<IMAGE_SECTION_HEADER>(offset);
        offset += sizeof(IMAGE_SECTION_HEADER);
        char* name = reinterpret_cast<char*>(sectionHeader->Name);
        std::println("Section {}: Name={}, VirtualAddress=0x{:X}, VirtualSize=0x{:X}, SizeOfRawData=0x{:X}, "
                     "PointerToRawData=0x{:X}",
                     i, std::string_view(name, strlen(name)), sectionHeader->VirtualAddress,
                     sectionHeader->Misc.VirtualSize, sectionHeader->SizeOfRawData, sectionHeader->PointerToRawData);
    }

    // 导出表
    PIMAGE_DATA_DIRECTORY exportDir = &optionalHeader->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (exportDir->VirtualAddress > 0)
    {
        size_t exportDirOffset = RvaToFileOffset(ntHeaders, exportDir->VirtualAddress);
        IMAGE_EXPORT_DIRECTORY* exportTable = dll.at<IMAGE_EXPORT_DIRECTORY>(exportDirOffset);
        DWORD* funcRVAs = dll.at<DWORD>(RvaToFileOffset(ntHeaders, exportTable->AddressOfFunctions));
        DWORD* nameRVAs = dll.at<DWORD>(RvaToFileOffset(ntHeaders, exportTable->AddressOfNames));
        WORD* nameOrds = dll.at<WORD>(RvaToFileOffset(ntHeaders, exportTable->AddressOfNameOrdinals));

        // 遍历命名函数
        for (size_t i = 0; i < exportTable->NumberOfNames; ++i)
        {
            WORD ordinal = nameOrds[i]; // 当前命名函数的序号
            DWORD funcRVA = funcRVAs[ordinal]; // 当前函数地址的RVA
            DWORD funcNameRVA = nameRVAs[i]; // 当前函数名的RVA
            DWORD funcNameFileOffset = RvaToFileOffset(ntHeaders, funcNameRVA);
            std::string funcName = dll.at<char>(funcNameFileOffset);
            std::println("序号: {}, 函数名: {}, RVA: 0x{:X}", ordinal + exportTable->Base, funcName, funcRVA);
        }
    }

    // 导入表
    PIMAGE_DATA_DIRECTORY importDir = &optionalHeader->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (importDir->VirtualAddress > 0)
    {
        size_t importDirOffset = RvaToFileOffset(ntHeaders, importDir->VirtualAddress);
        while (true)
        {
            IMAGE_IMPORT_DESCRIPTOR* importTable = dll.at<IMAGE_IMPORT_DESCRIPTOR>(importDirOffset);
            importDirOffset += sizeof(IMAGE_IMPORT_DESCRIPTOR);
            if (importTable->Characteristics == 0)
                break;
            char* name = dll.at<char>(RvaToFileOffset(ntHeaders, importTable->Name));
            std::println("名称: {}", std::string_view(name));

            IMAGE_THUNK_DATA64* thunk =
                dll.at<IMAGE_THUNK_DATA64>(RvaToFileOffset(ntHeaders, importTable->OriginalFirstThunk));
            while (thunk->u1.Function != 0)
            {
                if (IMAGE_SNAP_BY_ORDINAL(thunk->u1.Ordinal))
                {
                    DWORD ordinal = IMAGE_ORDINAL(thunk->u1.Ordinal);
                    std::println("  - Ordinal: {}", ordinal);
                }
                else
                {
                    IMAGE_IMPORT_BY_NAME* importName =
                        dll.at<IMAGE_IMPORT_BY_NAME>(RvaToFileOffset(ntHeaders, thunk->u1.AddressOfData));
                    std::println(" - Ordinal: {}, Name: {}", importName->Hint, std::string_view(importName->Name));
                }
                ++thunk;
            }
        }
    }

    // 重定位表解析
    PIMAGE_DATA_DIRECTORY relocationDir = &optionalHeader->DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
    if (relocationDir->VirtualAddress > 0)
    {
        size_t offset = RvaToFileOffset(ntHeaders, relocationDir->VirtualAddress);
        while (true)
        {
            PIMAGE_BASE_RELOCATION relocation = dll.at<IMAGE_BASE_RELOCATION>(offset);
            if (relocation->SizeOfBlock == 0)
                break;
            WORD* baseReloc = dll.at<WORD>(offset + sizeof(IMAGE_BASE_RELOCATION));
            uint32_t entryCount = (relocation->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(WORD);
            for (size_t i = 0; i < entryCount; ++i)
            {
                WORD typeOffset = baseReloc[i];
                BYTE relocType = (typeOffset >> 12) & 0x0F; // 高4位 类型
                WORD relocOffset = typeOffset & 0x0FFF; // 低12位 偏移
                std::println("reloc type: {}, offset: 0x{:X}", relocType, relocOffset);
            }

            offset += relocation->SizeOfBlock;
        }
    }
    return 0;
}
