// Driver calls for the paged pool (cuda-mle/src/runtime/paged_pool). Each returns 0 or the CUDA
// result code. `pp_create` and `pp_map_run` are all-or-nothing: on failure they undo whatever they
// did before returning, so the caller's tables never see a partial state.
#include <cuda.h>
#include <stddef.h>

// Every entry point is called from Rust, so none of them may be name-mangled.
#define PP_API extern "C"

// Evaluate a driver call; on failure, return its result code from the enclosing function.
#define PP_CHECK(call)                       \
    do {                                     \
        const CUresult pp_rc_ = (call);      \
        if (pp_rc_ != CUDA_SUCCESS) {        \
            return static_cast<int>(pp_rc_); \
        }                                    \
    } while (0)

static CUmemAllocationProp pp_prop(int device) {
    CUmemAllocationProp p = {};
    p.type = CU_MEM_ALLOCATION_TYPE_PINNED;
    p.location.type = CU_MEM_LOCATION_TYPE_DEVICE;
    p.location.id = device;
    return p;
}

// Whether `device` supports virtual memory management, and its minimum mapping granularity.
PP_API int pp_probe(int device, size_t* granularity) {
    CUdevice cu_device = 0;
    PP_CHECK(cuDeviceGet(&cu_device, device));
    int vmm = 0;
    PP_CHECK(cuDeviceGetAttribute(&vmm, CU_DEVICE_ATTRIBUTE_VIRTUAL_MEMORY_MANAGEMENT_SUPPORTED, cu_device));
    if (vmm == 0) return (int)CUDA_ERROR_NOT_SUPPORTED;
    CUmemAllocationProp p = pp_prop(device);
    return (int)cuMemGetAllocationGranularity(granularity, &p, CU_MEM_ALLOC_GRANULARITY_MINIMUM);
}

PP_API int pp_va_reserve(size_t bytes, size_t align, unsigned long long* va) {
    CUdeviceptr p = 0;
    CUresult r = cuMemAddressReserve(&p, bytes, align, 0, 0);
    *va = (unsigned long long)p;
    return (int)r;
}

PP_API int pp_va_release(unsigned long long va, size_t bytes) {
    return (int)cuMemAddressFree((CUdeviceptr)va, bytes);
}

PP_API int pp_create(int device, size_t n, size_t frame, unsigned long long* out) {
    CUmemAllocationProp p = pp_prop(device);
    for (size_t i = 0; i < n; i++) {
        CUmemGenericAllocationHandle h;
        CUresult r = cuMemCreate(&h, frame, &p, 0);
        if (r != CUDA_SUCCESS) {
            for (size_t j = 0; j < i; j++) cuMemRelease((CUmemGenericAllocationHandle)out[j]);
            return (int)r;
        }
        out[i] = (unsigned long long)h;
    }
    return 0;
}

PP_API int pp_destroy(const unsigned long long* handles, size_t n) {
    int first = 0;
    for (size_t i = 0; i < n; i++) {
        CUresult r = cuMemRelease((CUmemGenericAllocationHandle)handles[i]);
        if (r != CUDA_SUCCESS && first == 0) first = (int)r;
    }
    return first;
}

PP_API int pp_map_run(int device, unsigned long long va, size_t frame,
                      const unsigned long long* handles, size_t n) {
    for (size_t i = 0; i < n; i++) {
        CUresult r = cuMemMap((CUdeviceptr)(va + i * frame), frame, 0,
                              (CUmemGenericAllocationHandle)handles[i], 0);
        if (r != CUDA_SUCCESS) {
            if (i > 0) cuMemUnmap((CUdeviceptr)va, i * frame);
            return (int)r;
        }
    }
    CUmemAccessDesc a = {};
    a.location.type = CU_MEM_LOCATION_TYPE_DEVICE;
    a.location.id = device;
    a.flags = CU_MEM_ACCESS_FLAGS_PROT_READWRITE;
    CUresult r = cuMemSetAccess((CUdeviceptr)va, n * frame, &a, 1);
    if (r != CUDA_SUCCESS) {
        cuMemUnmap((CUdeviceptr)va, n * frame);
        return (int)r;
    }
    return 0;
}

PP_API int pp_unmap(unsigned long long va, size_t bytes) {
    return (int)cuMemUnmap((CUdeviceptr)va, bytes);
}
