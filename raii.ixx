module;
#include "pch.h"
export module raii;


export class HandleRaii
{
public:
    HandleRaii() noexcept : handle_(INVALID_HANDLE_VALUE) {}

    HandleRaii(HANDLE handle) noexcept : handle_(handle) {}

    HandleRaii(const HandleRaii&) = delete;
    HandleRaii& operator=(const HandleRaii&) = delete;


    HandleRaii(HandleRaii&& other) noexcept : handle_(other.handle_) { other.handle_ = INVALID_HANDLE_VALUE; }

    HandleRaii& operator=(HandleRaii&& other) noexcept
    {
        if (this != &other)
        {
            close();
            handle_ = other.handle_;
            other.handle_ = INVALID_HANDLE_VALUE;
        }
        return *this;
    }

    ~HandleRaii() { close(); }

    [[nodiscard]] HANDLE get() const noexcept { return handle_; }

    [[nodiscard]] bool is_valid() const noexcept { return handle_ != INVALID_HANDLE_VALUE && handle_ != nullptr; }

    explicit operator bool() const noexcept { return is_valid(); }

    [[nodiscard]] HANDLE release() noexcept
    {
        HANDLE temp = handle_;
        handle_ = INVALID_HANDLE_VALUE;
        return temp;
    }

    void reset(HANDLE handle = INVALID_HANDLE_VALUE) noexcept
    {
        close();
        handle_ = handle;
    }

    void close() noexcept
    {
        if (is_valid())
        {
            CloseHandle(handle_);
            handle_ = INVALID_HANDLE_VALUE;
        }
    }

private:
    HANDLE handle_;
};

export class VirtualMemRaii
{
public:
    VirtualMemRaii() noexcept : ptr_(nullptr), size_(0) {}

    explicit VirtualMemRaii(SIZE_T size, DWORD allocType = MEM_COMMIT, DWORD protect = PAGE_READWRITE) noexcept :
        ptr_(VirtualAlloc(nullptr, size, allocType, protect)), size_(size)
    {
    }

    VirtualMemRaii(const VirtualMemRaii&) = delete;
    VirtualMemRaii& operator=(const VirtualMemRaii&) = delete;

    VirtualMemRaii(VirtualMemRaii&& other) noexcept : ptr_(other.ptr_), size_(other.size_)
    {
        other.ptr_ = nullptr;
        other.size_ = 0;
    }

    VirtualMemRaii& operator=(VirtualMemRaii&& other) noexcept
    {
        if (this != &other)
        {
            free();
            ptr_ = other.ptr_;
            size_ = other.size_;
            other.ptr_ = nullptr;
            other.size_ = 0;
        }
        return *this;
    }

    ~VirtualMemRaii() { free(); }

    [[nodiscard]] void* get() const noexcept { return ptr_; }

    template <typename T>
    [[nodiscard]] T* as() const noexcept
    {
        return static_cast<T*>(ptr_);
    }

    template <typename T>
    [[nodiscard]] T* at(const SIZE_T offset) const noexcept
    {
        return reinterpret_cast<T*>(static_cast<char*>(ptr_) + offset);
    }

    [[nodiscard]] bool is_valid() const noexcept { return ptr_ != nullptr; }

    explicit operator bool() const noexcept { return is_valid(); }

    [[nodiscard]] void* release() noexcept
    {
        void* temp = ptr_;
        ptr_ = nullptr;
        return temp;
    }

    void free() noexcept
    {
        if (ptr_)
        {
            VirtualFree(ptr_, 0, MEM_RELEASE);
            ptr_ = nullptr;
        }
    }

    [[nodiscard]] SIZE_T size() const noexcept { return size_; }

private:
    void* ptr_;
    SIZE_T size_;
};
