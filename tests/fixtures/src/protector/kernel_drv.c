/* Synthetic Windows kernel driver (.sys) fixture for testing kernel-mode
 * emulation (`DriverEntry`, `DllInitialize`, IRP `MajorFunction` dispatch,
 * `ntoskrnl.exe` pool/mutex/MDL/routine-lookup stand-ins) and Warbird-style
 * `PAGEwx*` in-place code decryption (`tests/db.rs`: kernel_driver_warbird_decrypted).
 *
 * Built by `build_warbird_drv.py` with MSVC (`cl /O2 /GS- /Zl`, `/SUBSYSTEM:NATIVE`).
 */
typedef unsigned char uint8_t;
typedef unsigned short uint16_t;
typedef unsigned int uint32_t;
typedef unsigned long long uint64_t;
typedef int int32_t;
typedef long long int64_t;

typedef struct _UNICODE_STRING {
    uint16_t Length;
    uint16_t MaximumLength;
    uint16_t *Buffer;
} UNICODE_STRING;

typedef struct _MDL {
    struct _MDL *Next;
    uint16_t Size;
    uint16_t MdlFlags;
    void *Process;
    void *MappedSystemVa;
    void *StartVa;
    uint32_t ByteCount;
    uint32_t ByteOffset;
} MDL;

struct _DRIVER_OBJECT;
struct _DEVICE_OBJECT;
struct _IRP;

typedef int32_t (*PDRIVER_DISPATCH)(struct _DEVICE_OBJECT *DeviceObject, struct _IRP *Irp);

typedef struct _IO_STACK_LOCATION {
    uint8_t MajorFunction;
    uint8_t MinorFunction;
    uint8_t Flags;
    uint8_t Control;
    uint32_t _pad0;
    uint32_t OutputBufferLength;
    uint32_t _pad1;
    uint32_t InputBufferLength;
    uint32_t _pad2;
    uint32_t IoControlCode;
    uint32_t _pad3;
    void *Type3InputBuffer;
    struct _DEVICE_OBJECT *DeviceObject;
    void *FileObject;
} IO_STACK_LOCATION;

typedef struct _IRP {
    uint16_t Type;
    uint16_t Size;
    uint32_t _pad0;
    MDL *MdlAddress;
    uint64_t Flags;
    void *SystemBuffer;
    uint64_t ThreadList[2];
    int64_t IoStatus;
    uint64_t Information;
    uint8_t _mid[0x78];
    IO_STACK_LOCATION *CurrentStackLocation;
} IRP;

typedef struct _DEVICE_OBJECT {
    uint16_t Type;
    uint16_t Size;
    int32_t ReferenceCount;
    struct _DRIVER_OBJECT *DriverObject;
    uint8_t _rest[0x30];
    void *DeviceExtension;
} DEVICE_OBJECT;

typedef struct _DRIVER_OBJECT {
    uint16_t Type;
    uint16_t Size;
    uint32_t _pad0;
    DEVICE_OBJECT *DeviceObject;
    uint64_t Flags;
    void *DriverStart;
    uint32_t DriverSize;
    uint32_t _pad1;
    void *DriverSection;
    void *DriverExtension;
    UNICODE_STRING DriverName;
    void *HardwareDatabase;
    void *FastIoDispatch;
    void *DriverInit;
    void *DriverStartIo;
    void *DriverUnload;
    PDRIVER_DISPATCH MajorFunction[28];
} DRIVER_OBJECT;

__declspec(dllimport) void ExAcquireFastMutex(void *FastMutex);
__declspec(dllimport) void ExReleaseFastMutex(void *FastMutex);
__declspec(dllimport) MDL *IoAllocateMdl(void *VirtualAddress, uint32_t Length, uint8_t Secondary, uint8_t ChargeQuota, IRP *Irp);
__declspec(dllimport) void MmProbeAndLockPages(MDL *MemoryDescriptorList, uint8_t AccessMode, int32_t Operation);
__declspec(dllimport) void *MmMapLockedPagesSpecifyCache(MDL *MemoryDescriptorList, uint8_t AccessMode, int32_t CacheType, void *RequestedAddress, uint32_t BugCheckOnFailure, uint32_t Priority);
__declspec(dllimport) void MmUnmapLockedPages(void *BaseAddress, MDL *MemoryDescriptorList);
__declspec(dllimport) void MmUnlockPages(MDL *MemoryDescriptorList);
__declspec(dllimport) void IoFreeMdl(MDL *Mdl);
__declspec(dllimport) int32_t IoCreateDevice(DRIVER_OBJECT *DriverObject, uint32_t DeviceExtensionSize, UNICODE_STRING *DeviceName, uint32_t DeviceType, uint32_t DeviceCharacteristics, uint8_t Exclusive, DEVICE_OBJECT **DeviceObject);
__declspec(dllimport) void *MmGetSystemRoutineAddress(UNICODE_STRING *SystemRoutineName);
__declspec(dllimport) uint64_t KeQueryPerformanceCounter(uint64_t *PerformanceFrequency);
__declspec(dllimport) void RtlInitUnicodeString(UNICODE_STRING *DestinationString, const uint16_t *SourceString);

extern uint8_t __ImageBase[];

#pragma section("PAGEwx1", read, execute)
#pragma section("PAGEwx2", read, execute)

typedef struct _WB_DESC {
    uint32_t flags;
    uint32_t rva;
    uint32_t size;
    uint32_t seed;
} WB_DESC;

typedef struct _WB_STATE {
    int32_t refcount;
    uint32_t tag;
} WB_STATE;

static uint64_t g_wb_mutex[8] = { 1 };
static uint32_t g_drv_ready = 0;
static uint32_t g_dll_ready = 0;
static uint32_t g_ioctl_hits = 0;
static int32_t (*g_pfn_get_version)(void *) = 0;

/* Filled in by build_warbird_drv.py with exact PAGEwx1 / PAGEwx2 RVAs and sizes. */
const WB_DESC g_wb_desc1 = { 0x11111101u, 0, 0, 0x9e3779b9u };
const WB_DESC g_wb_desc2 = { 0x22222201u, 0, 0, 0x85ebca6bu };

WB_STATE g_wb_state1 = { 0, 0x57423031u };
WB_STATE g_wb_state2 = { 0, 0x57423032u };

__declspec(noinline) static uint32_t wb_keystream(uint32_t s) {
    s ^= s << 13;
    s ^= s >> 17;
    s ^= s << 5;
    return s;
}

__declspec(noinline) int32_t warbird_core(const WB_DESC *desc, WB_STATE *state, int32_t reencrypt) {
    uint8_t *target;
    MDL *mdl;
    uint8_t *mapped;
    uint32_t s;
    uint32_t i;

    if (g_drv_ready == 0 || state == 0) {
        return -1073741823;
    }
    target = __ImageBase + desc->rva;
    mdl = IoAllocateMdl(target, desc->size, 0, 0, 0);
    if (mdl == 0) {
        return -1073741670;
    }
    MmProbeAndLockPages(mdl, 0, 2);
    mapped = (uint8_t *)MmMapLockedPagesSpecifyCache(mdl, 0, 1, 0, 0, 16);
    if (mapped == 0) {
        MmUnlockPages(mdl);
        IoFreeMdl(mdl);
        return -1073741670;
    }
    s = desc->seed ^ (uint32_t)(reencrypt ? 0u : 0u);
    for (i = 0; i < desc->size; i++) {
        s = wb_keystream(s + i);
        mapped[i] ^= (uint8_t)(s & 0xffu);
    }
    MmUnmapLockedPages(mapped, mdl);
    MmUnlockPages(mdl);
    IoFreeMdl(mdl);
    return 0;
}

__declspec(noinline) int32_t warbird_acquire(const WB_DESC *desc, WB_STATE *state) {
    int32_t rc = 0;
    if ((desc->flags & 1u) == 0) {
        return 0;
    }
    ExAcquireFastMutex(g_wb_mutex);
    if (state->refcount == 0) {
        rc = warbird_core(desc, state, 0);
        if (rc >= 0) {
            state->refcount = 1;
        }
    } else if (state->refcount != -1) {
        state->refcount += 1;
    }
    ExReleaseFastMutex(g_wb_mutex);
    return rc;
}

__declspec(noinline) void warbird_release(const WB_DESC *desc, WB_STATE *state) {
    if ((desc->flags & 1u) == 0) {
        return;
    }
    ExAcquireFastMutex(g_wb_mutex);
    if (state->refcount == 1) {
        warbird_core(desc, state, 1);
        state->refcount = 0;
    } else if (state->refcount > 1) {
        state->refcount -= 1;
    }
    ExReleaseFastMutex(g_wb_mutex);
}

/* --- Functions inside Warbird-encrypted PAGEwx1 (>= 512 bytes) --- */
#pragma code_seg("PAGEwx1")

__declspec(dllexport) __declspec(noinline) int32_t wb_secret_math(int32_t a, int32_t b) {
    int32_t acc = (a ^ 0x5a) + b * 7;
    if (acc > 100) {
        acc += (int32_t)g_dll_ready * 3;
    }
    return acc;
}

__declspec(noinline) int32_t wb_page1_filler(int32_t x, int32_t n) {
    int32_t i;
    int32_t r = x + 17;
    for (i = 0; i < n; i++) {
        if ((i & 3) == 0) {
            r = (r * 33) ^ (i + 11);
        } else if ((i & 3) == 1) {
            r = (r + 97) ^ (x * 5);
        } else if ((i & 3) == 2) {
            r = (r - 13) + (i * 19);
        } else {
            r ^= (r >> 3) + 0x1234;
        }
    }
    for (i = 0; i < n; i++) {
        r = (r * 131) + (i ^ 0x55) - (x & 0xff);
        if (r < 0) {
            r = -r + 7;
        }
    }
    for (i = 0; i < n; i++) {
        r ^= (r << 4) + i * 29 + 0x7f;
    }
    return r;
}

/* --- Functions inside Warbird-encrypted PAGEwx2 (>= 512 bytes, decrypted via IRP) --- */
#pragma code_seg("PAGEwx2")

__declspec(dllexport) __declspec(noinline) int32_t wb_ioctl_decode(uint32_t code, int32_t val) {
    if (code == 0x00220000u) {
        return val * 11 + 42;
    }
    return val - 1;
}

__declspec(noinline) int32_t wb_page2_filler(int32_t x, int32_t n) {
    int32_t i;
    int32_t r = x ^ 0xbeef;
    for (i = 0; i < n; i++) {
        if ((i & 1) == 0) {
            r = (r * 17) + (i ^ 0x33) + 101;
        } else {
            r = (r ^ (i * 41)) - 23;
        }
        if ((r & 7) == 3) {
            r += x * 9 + 5;
        }
    }
    for (i = 0; i < n; i++) {
        r = (r * 257) ^ (i + x + 0x99);
        if (r > 0x100000) {
            r >>= 2;
        }
    }
    return r;
}

#pragma code_seg(".text")

__declspec(dllexport) int32_t driver_query(int32_t a, int32_t b) {
    int32_t res = -1;
    if (warbird_acquire(&g_wb_desc1, &g_wb_state1) >= 0) {
        res = wb_secret_math(a, b) + (wb_page1_filler(a, 0) & 0);
        warbird_release(&g_wb_desc1, &g_wb_state1);
    }
    return res;
}

static int32_t dispatch_ioctl(DEVICE_OBJECT *dev, IRP *irp) {
    IO_STACK_LOCATION *stk;
    uint32_t code = 0;
    (void)dev;
    if (irp != 0 && irp->CurrentStackLocation != 0) {
        stk = irp->CurrentStackLocation;
        code = stk->IoControlCode;
    }
    /* Decrypt PAGEwx2 during IRP_MJ_DEVICE_CONTROL and keep it resident! */
    if (warbird_acquire(&g_wb_desc2, &g_wb_state2) >= 0) {
        g_ioctl_hits = (uint32_t)(wb_ioctl_decode(code, 3) + (wb_page2_filler(1, 0) & 0));
    }
    return 0;
}

__declspec(dllexport) int32_t DllInitialize(UNICODE_STRING *RegistryPath) {
    if (RegistryPath != 0 && RegistryPath->Length > 0) {
        g_dll_ready = 1;
    }
    return 0;
}

int32_t DriverEntry(DRIVER_OBJECT *DriverObject, UNICODE_STRING *RegistryPath) {
    static const uint16_t k_routine[] = {
        'R','t','l','G','e','t','V','e','r','s','i','o','n', 0
    };
    UNICODE_STRING routine_name;
    DEVICE_OBJECT *dev = 0;
    uint64_t freq = 0;

    if (DriverObject == 0 || RegistryPath == 0 || RegistryPath->Length == 0) {
        return -1073741811;
    }
    (void)KeQueryPerformanceCounter(&freq);
    RtlInitUnicodeString(&routine_name, k_routine);
    g_pfn_get_version = (int32_t (*)(void *))MmGetSystemRoutineAddress(&routine_name);
    if (g_pfn_get_version != 0) {
        uint8_t ver[0x120];
        ver[0] = 0x1c;
        ver[1] = 1;
        ver[2] = 0;
        ver[3] = 0;
        (void)g_pfn_get_version(ver);
    }
    g_drv_ready = 1;
    (void)IoCreateDevice(DriverObject, 64, 0, 0x22, 0, 0, &dev);
    DriverObject->MajorFunction[14] = dispatch_ioctl;
    return 0;
}
