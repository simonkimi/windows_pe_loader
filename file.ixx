module;
#include <stdexcept>
#include <string>
#include "pch.h"

export module file;

import raii;

export namespace file
{
    VirtualMemRaii OpenAndReadFile(const wchar_t* filePath)
    {
        const HandleRaii file =
            CreateFile(filePath, GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (!file.is_valid())
        {
            throw std::runtime_error("Failed to open file: " + std::to_string(GetLastError()));
        }

        DWORD fileSize = GetFileSize(file.get(), nullptr);
        if (fileSize == INVALID_FILE_SIZE)
        {
            throw std::runtime_error("Failed to get file size: " + std::to_string(GetLastError()));
        }

        VirtualMemRaii buffer(fileSize);
        DWORD bytesRead = 0;
        BOOL readResult = ReadFile(file.get(), buffer.get(), fileSize, &bytesRead, nullptr);
        if (!readResult || bytesRead != fileSize)
        {
            throw std::runtime_error("Failed to read file: " + std::to_string(GetLastError()));
        }

        return buffer;
    }
} // namespace file
