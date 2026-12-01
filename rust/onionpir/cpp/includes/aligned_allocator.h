#ifndef ALIGNED_ALLOCATOR_H
#define ALIGNED_ALLOCATOR_H

#include <cstdlib>
#include <new>
#include <cstddef>
#include <memory>
#ifdef _WIN32
#include <malloc.h>
#endif

// The Windows C runtime has no aligned_alloc: its heap cannot free an aligned
// block with free(). There the pair is _aligned_malloc / _aligned_free.

// A deleter that frees memory from make_unique_aligned
template <typename T>
struct AlignedDeleter {
    void operator()(T* p) const noexcept {
#ifdef _WIN32
        _aligned_free(static_cast<void*>(p));
#else
        std::free(static_cast<void*>(p));
#endif
    }
};

// Factory: create a unique_ptr to an aligned array (std::aligned_alloc + std::free off Windows)
// Usage: auto ptr = make_unique_aligned<uint64_t, 64>(count);
template <typename T, std::size_t Alignment>
inline std::unique_ptr<T[], AlignedDeleter<T>> make_unique_aligned(std::size_t count) {
    if (count == 0) {
        return std::unique_ptr<T[], AlignedDeleter<T>>(nullptr);
    }
    std::size_t total_size = count * sizeof(T);
    if (total_size % Alignment != 0) {
        total_size = ((total_size / Alignment) + 1) * Alignment;
    }
#ifdef _WIN32
    void* raw = _aligned_malloc(total_size, Alignment);
#else
    void* raw = std::aligned_alloc(Alignment, total_size);
#endif
    if (!raw) {
        throw std::bad_alloc();
    }
    return std::unique_ptr<T[], AlignedDeleter<T>>(static_cast<T*>(raw));
}

#endif // ALIGNED_ALLOCATOR_H
