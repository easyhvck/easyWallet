//! 零外部 crate 依赖的 CUDA Driver API 动态加载器与双缓冲 GPU 扫描引擎。
//!
//! - Windows 动态加载 `nvcuda.dll`，Linux 动态加载 `libcuda.so.1`，其余平台安全降级到 CPU。
//! - 使用 `CU_CTX_SCHED_BLOCKING_SYNC` 消除主机等待 GPU 时的 CPU 自旋，实现 GPU 满载 + CPU 低占用。
//! - 启动时执行 12 词 + 24 词（>128 字节）GPU vs CPU 逐字节密码学自检，杜绝静默算错。

use crate::derive::{
    derive_btc_addresses, synth_benchmark_mnemonics, synth_benchmark_mnemonics_24,
};
use crate::utxo::{decode_address_to_h160, GpuFuse16Data, UtxoIndex};
use std::ffi::{c_char, c_int, c_uint, c_void, CString};
use std::path::PathBuf;
use std::ptr;
use std::time::Instant;

type CuResult = c_int;
type CuDevice = c_int;
type CuContext = *mut c_void;
type CuModule = *mut c_void;
type CuFunction = *mut c_void;
type CuStream = *mut c_void;
type CuDevicePtr = u64;

const CUDA_SUCCESS: CuResult = 0;
const CU_CTX_SCHED_BLOCKING_SYNC: c_uint = 0x04;
const CU_STREAM_NON_BLOCKING: c_uint = 0x01;
const BLOCK_THREADS: u32 = 256;
const MAX_HITS_PER_CHUNK: u32 = 16_384;
const DEFAULT_CHUNK_SIZE: usize = 32_768;

#[cfg(has_embedded_ptx)]
const EMBEDDED_PTX: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/scanner.ptx"));

#[cfg(any(windows, target_os = "linux"))]
mod dynlib {
    use std::ffi::{c_char, c_void, CString};

    pub struct Library {
        handle: *mut c_void,
    }

    #[cfg(windows)]
    extern "system" {
        fn LoadLibraryA(lp_lib_file_name: *const c_char) -> *mut c_void;
        fn GetProcAddress(h_module: *mut c_void, lp_proc_name: *const c_char) -> *mut c_void;
        fn FreeLibrary(h_lib_module: *mut c_void) -> i32;
    }

    #[cfg(target_os = "linux")]
    extern "C" {
        fn dlopen(filename: *const c_char, flags: i32) -> *mut c_void;
        fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
        fn dlclose(handle: *mut c_void) -> i32;
    }

    impl Library {
        pub fn open(name: &str) -> Result<Self, String> {
            let cname = CString::new(name).map_err(|_| "无效动态库名称".to_string())?;
            #[cfg(windows)]
            // SAFETY: `cname` is a valid NUL-terminated ASCII string for Win32 `LoadLibraryA`.
            let handle = unsafe { LoadLibraryA(cname.as_ptr()) };
            #[cfg(target_os = "linux")]
            // SAFETY: `cname` is a valid NUL-terminated string; RTLD_NOW | RTLD_LOCAL = 2.
            let handle = unsafe { dlopen(cname.as_ptr(), 2) };
            if handle.is_null() {
                return Err(format!("无法加载 CUDA 驱动库 {name}"));
            }
            Ok(Self { handle })
        }

        pub fn symbol(&self, name: &str) -> Result<*mut c_void, String> {
            let cname = CString::new(name).map_err(|_| format!("无效符号名 {name}"))?;
            #[cfg(windows)]
            // SAFETY: `self.handle` is a valid loaded HMODULE and `cname` is NUL-terminated.
            let ptr = unsafe { GetProcAddress(self.handle, cname.as_ptr()) };
            #[cfg(target_os = "linux")]
            // SAFETY: `self.handle` is a valid dlopen handle and `cname` is NUL-terminated.
            let ptr = unsafe { dlsym(self.handle, cname.as_ptr()) };
            if ptr.is_null() {
                return Err(format!("CUDA 驱动缺少导出符号 {name}"));
            }
            Ok(ptr)
        }
    }

    impl Drop for Library {
        fn drop(&mut self) {
            if !self.handle.is_null() {
                #[cfg(windows)]
                // SAFETY: `self.handle` was returned by `LoadLibraryA` and is freed once on Drop.
                unsafe {
                    let _ = FreeLibrary(self.handle);
                }
                #[cfg(target_os = "linux")]
                // SAFETY: `self.handle` was returned by `dlopen` and is closed once on Drop.
                unsafe {
                    let _ = dlclose(self.handle);
                }
            }
        }
    }
}

#[cfg(not(any(windows, target_os = "linux")))]
mod dynlib {
    use std::ffi::c_void;

    pub struct Library;

    impl Library {
        pub fn open(_name: &str) -> Result<Self, String> {
            Err("当前操作系统不支持 CUDA 驱动直连".to_string())
        }

        pub fn symbol(&self, _name: &str) -> Result<*mut c_void, String> {
            Err("当前操作系统不支持 CUDA 驱动直连".to_string())
        }
    }
}

type FnCuInit = unsafe extern "system" fn(c_uint) -> CuResult;
type FnCuDeviceGetCount = unsafe extern "system" fn(*mut c_int) -> CuResult;
type FnCuDeviceGet = unsafe extern "system" fn(*mut CuDevice, c_int) -> CuResult;
type FnCuDeviceGetName = unsafe extern "system" fn(*mut c_char, c_int, CuDevice) -> CuResult;
type FnCuDevicePrimaryCtxSetFlags = unsafe extern "system" fn(CuDevice, c_uint) -> CuResult;
type FnCuDevicePrimaryCtxRetain = unsafe extern "system" fn(*mut CuContext, CuDevice) -> CuResult;
type FnCuDevicePrimaryCtxRelease = unsafe extern "system" fn(CuDevice) -> CuResult;
type FnCuCtxSetCurrent = unsafe extern "system" fn(CuContext) -> CuResult;
type FnCuModuleLoadData = unsafe extern "system" fn(*mut CuModule, *const c_void) -> CuResult;
type FnCuModuleUnload = unsafe extern "system" fn(CuModule) -> CuResult;
type FnCuModuleGetFunction =
    unsafe extern "system" fn(*mut CuFunction, CuModule, *const c_char) -> CuResult;
type FnCuMemAlloc = unsafe extern "system" fn(*mut CuDevicePtr, usize) -> CuResult;
type FnCuMemFree = unsafe extern "system" fn(CuDevicePtr) -> CuResult;
type FnCuMemcpyHtoD = unsafe extern "system" fn(CuDevicePtr, *const c_void, usize) -> CuResult;
type FnCuMemcpyDtoH = unsafe extern "system" fn(*mut c_void, CuDevicePtr, usize) -> CuResult;
type FnCuMemcpyHtoDAsync =
    unsafe extern "system" fn(CuDevicePtr, *const c_void, usize, CuStream) -> CuResult;
type FnCuMemcpyDtoHAsync =
    unsafe extern "system" fn(*mut c_void, CuDevicePtr, usize, CuStream) -> CuResult;
type FnCuMemsetD32Async = unsafe extern "system" fn(CuDevicePtr, c_uint, usize, CuStream) -> CuResult;
type FnCuStreamCreate = unsafe extern "system" fn(*mut CuStream, c_uint) -> CuResult;
type FnCuStreamSynchronize = unsafe extern "system" fn(CuStream) -> CuResult;
type FnCuStreamDestroy = unsafe extern "system" fn(CuStream) -> CuResult;
type FnCuLaunchKernel = unsafe extern "system" fn(
    CuFunction,
    c_uint,
    c_uint,
    c_uint,
    c_uint,
    c_uint,
    c_uint,
    c_uint,
    CuStream,
    *mut *mut c_void,
    *mut *mut c_void,
) -> CuResult;

macro_rules! load_sym {
    ($lib:expr, $name:expr, $ty:ty) => {{
        let raw = $lib.symbol($name)?;
        // SAFETY: Symbol pointer comes from CUDA driver `nvcuda.dll`/`libcuda.so.1` matching the CUDA Driver API ABI.
        let func: $ty = unsafe { std::mem::transmute(raw) };
        func
    }};
}

struct CudaApi {
    _lib: dynlib::Library,
    cu_init: FnCuInit,
    cu_device_get_count: FnCuDeviceGetCount,
    cu_device_get: FnCuDeviceGet,
    cu_device_get_name: FnCuDeviceGetName,
    cu_device_primary_ctx_set_flags: FnCuDevicePrimaryCtxSetFlags,
    cu_device_primary_ctx_retain: FnCuDevicePrimaryCtxRetain,
    cu_device_primary_ctx_release: FnCuDevicePrimaryCtxRelease,
    cu_ctx_set_current: FnCuCtxSetCurrent,
    cu_module_load_data: FnCuModuleLoadData,
    cu_module_unload: FnCuModuleUnload,
    cu_module_get_function: FnCuModuleGetFunction,
    cu_mem_alloc: FnCuMemAlloc,
    cu_mem_free: FnCuMemFree,
    cu_memcpy_htod: FnCuMemcpyHtoD,
    cu_memcpy_dtoh: FnCuMemcpyDtoH,
    cu_memcpy_htod_async: FnCuMemcpyHtoDAsync,
    cu_memcpy_dtoh_async: FnCuMemcpyDtoHAsync,
    cu_memset_d32_async: FnCuMemsetD32Async,
    cu_stream_create: FnCuStreamCreate,
    cu_stream_synchronize: FnCuStreamSynchronize,
    cu_stream_destroy: FnCuStreamDestroy,
    cu_launch_kernel: FnCuLaunchKernel,
}

impl CudaApi {
    fn load() -> Result<Self, String> {
        let lib_name = if cfg!(windows) {
            "nvcuda.dll"
        } else {
            "libcuda.so.1"
        };
        let lib = dynlib::Library::open(lib_name)?;
        Ok(Self {
            cu_init: load_sym!(lib, "cuInit", FnCuInit),
            cu_device_get_count: load_sym!(lib, "cuDeviceGetCount", FnCuDeviceGetCount),
            cu_device_get: load_sym!(lib, "cuDeviceGet", FnCuDeviceGet),
            cu_device_get_name: load_sym!(lib, "cuDeviceGetName", FnCuDeviceGetName),
            cu_device_primary_ctx_set_flags: load_sym!(
                lib,
                "cuDevicePrimaryCtxSetFlags_v2",
                FnCuDevicePrimaryCtxSetFlags
            ),
            cu_device_primary_ctx_retain: load_sym!(
                lib,
                "cuDevicePrimaryCtxRetain",
                FnCuDevicePrimaryCtxRetain
            ),
            cu_device_primary_ctx_release: load_sym!(
                lib,
                "cuDevicePrimaryCtxRelease_v2",
                FnCuDevicePrimaryCtxRelease
            ),
            cu_ctx_set_current: load_sym!(lib, "cuCtxSetCurrent", FnCuCtxSetCurrent),
            cu_module_load_data: load_sym!(lib, "cuModuleLoadData", FnCuModuleLoadData),
            cu_module_unload: load_sym!(lib, "cuModuleUnload", FnCuModuleUnload),
            cu_module_get_function: load_sym!(lib, "cuModuleGetFunction", FnCuModuleGetFunction),
            cu_mem_alloc: load_sym!(lib, "cuMemAlloc_v2", FnCuMemAlloc),
            cu_mem_free: load_sym!(lib, "cuMemFree_v2", FnCuMemFree),
            cu_memcpy_htod: load_sym!(lib, "cuMemcpyHtoD_v2", FnCuMemcpyHtoD),
            cu_memcpy_dtoh: load_sym!(lib, "cuMemcpyDtoH_v2", FnCuMemcpyDtoH),
            cu_memcpy_htod_async: load_sym!(lib, "cuMemcpyHtoDAsync_v2", FnCuMemcpyHtoDAsync),
            cu_memcpy_dtoh_async: load_sym!(lib, "cuMemcpyDtoHAsync_v2", FnCuMemcpyDtoHAsync),
            cu_memset_d32_async: load_sym!(lib, "cuMemsetD32Async", FnCuMemsetD32Async),
            cu_stream_create: load_sym!(lib, "cuStreamCreate", FnCuStreamCreate),
            cu_stream_synchronize: load_sym!(lib, "cuStreamSynchronize", FnCuStreamSynchronize),
            cu_stream_destroy: load_sym!(lib, "cuStreamDestroy_v2", FnCuStreamDestroy),
            cu_launch_kernel: load_sym!(lib, "cuLaunchKernel", FnCuLaunchKernel),
            _lib: lib,
        })
    }
}

fn check_cu(code: CuResult, op: &str) -> Result<(), String> {
    if code == CUDA_SUCCESS {
        Ok(())
    } else {
        Err(format!("CUDA {op} 失败 (CUresult={code})"))
    }
}

struct GpuSlot {
    stream: CuStream,
    d_input: CuDevicePtr,
    input_cap: usize,
    d_aux: CuDevicePtr,
    aux_cap: usize,
    d_hit_indices: CuDevicePtr,
    d_hit_count: CuDevicePtr,
    h_input: Vec<u8>,
    h_aux: Vec<u8>,
    h_hit_indices: Vec<u32>,
}

impl GpuSlot {
    fn new(api: &CudaApi) -> Result<Self, String> {
        let mut stream: CuStream = ptr::null_mut();
        check_cu(
            // SAFETY: Valid CUDA context is current; `stream` receives handle.
            unsafe { (api.cu_stream_create)(&mut stream, CU_STREAM_NON_BLOCKING) },
            "cuStreamCreate",
        )?;

        let mut d_hit_indices: CuDevicePtr = 0;
        let hit_bytes = (MAX_HITS_PER_CHUNK as usize) * std::mem::size_of::<u32>();
        check_cu(
            // SAFETY: Valid CUDA context is current; allocating persistent device hit buffer.
            unsafe { (api.cu_mem_alloc)(&mut d_hit_indices, hit_bytes) },
            "cuMemAlloc(hit_indices)",
        )?;

        let mut d_hit_count: CuDevicePtr = 0;
        if let Err(e) = check_cu(
            // SAFETY: Valid CUDA context is current; allocating 4-byte atomic hit counter.
            unsafe { (api.cu_mem_alloc)(&mut d_hit_count, std::mem::size_of::<u32>()) },
            "cuMemAlloc(hit_count)",
        ) {
            // SAFETY: Freeing previously allocated `d_hit_indices` and `stream` on error.
            unsafe {
                let _ = (api.cu_mem_free)(d_hit_indices);
                let _ = (api.cu_stream_destroy)(stream);
            }
            return Err(e);
        }

        Ok(Self {
            stream,
            d_input: 0,
            input_cap: 0,
            d_aux: 0,
            aux_cap: 0,
            d_hit_indices,
            d_hit_count,
            h_input: Vec::new(),
            h_aux: Vec::new(),
            h_hit_indices: vec![0u32; MAX_HITS_PER_CHUNK as usize],
        })
    }

    fn ensure_input_cap(&mut self, api: &CudaApi, needed: usize) -> Result<(), String> {
        let target = needed.max(4096);
        if target <= self.input_cap {
            return Ok(());
        }
        if self.d_input != 0 {
            // SAFETY: Stream is synchronized before reallocating slot buffers.
            unsafe {
                let _ = (api.cu_mem_free)(self.d_input);
            }
            self.d_input = 0;
            self.input_cap = 0;
        }
        let alloc_bytes = target.next_power_of_two();
        check_cu(
            // SAFETY: Valid CUDA context is current.
            unsafe { (api.cu_mem_alloc)(&mut self.d_input, alloc_bytes) },
            "cuMemAlloc(input)",
        )?;
        self.input_cap = alloc_bytes;
        Ok(())
    }

    fn ensure_aux_cap(&mut self, api: &CudaApi, needed: usize) -> Result<(), String> {
        let target = needed.max(1024);
        if target <= self.aux_cap {
            return Ok(());
        }
        if self.d_aux != 0 {
            // SAFETY: Stream is synchronized before reallocating slot buffers.
            unsafe {
                let _ = (api.cu_mem_free)(self.d_aux);
            }
            self.d_aux = 0;
            self.aux_cap = 0;
        }
        let alloc_bytes = target.next_power_of_two();
        check_cu(
            // SAFETY: Valid CUDA context is current.
            unsafe { (api.cu_mem_alloc)(&mut self.d_aux, alloc_bytes) },
            "cuMemAlloc(aux)",
        )?;
        self.aux_cap = alloc_bytes;
        Ok(())
    }

    fn destroy(&mut self, api: &CudaApi) {
        // SAFETY: Destroying device allocations and stream owned by this slot while context is alive.
        unsafe {
            if self.d_input != 0 {
                let _ = (api.cu_mem_free)(self.d_input);
                self.d_input = 0;
            }
            if self.d_aux != 0 {
                let _ = (api.cu_mem_free)(self.d_aux);
                self.d_aux = 0;
            }
            if self.d_hit_indices != 0 {
                let _ = (api.cu_mem_free)(self.d_hit_indices);
                self.d_hit_indices = 0;
            }
            if self.d_hit_count != 0 {
                let _ = (api.cu_mem_free)(self.d_hit_count);
                self.d_hit_count = 0;
            }
            if !self.stream.is_null() {
                let _ = (api.cu_stream_destroy)(self.stream);
                self.stream = ptr::null_mut();
            }
        }
    }
}

struct DeviceFuse16 {
    d_fingerprints: CuDevicePtr,
    seed: u64,
    segment_length: u32,
    segment_length_mask: u32,
    segment_count_length: u32,
    bytes: usize,
}

pub struct GpuScanner {
    api: CudaApi,
    device: CuDevice,
    ctx: CuContext,
    module: CuModule,
    fn_scan_full: CuFunction,
    fn_scan_privkey: CuFunction,
    fn_verify: CuFunction,
    fuse: Option<DeviceFuse16>,
    slots: [GpuSlot; 2],
    pub device_name: String,
}

impl GpuScanner {
    /// 初始化 CUDA Driver 上下文、加载 PTX、上传 BinaryFuse16 过滤器并执行密码学自检。
    pub fn init(utxo: Option<&UtxoIndex>) -> Result<Self, String> {
        let api = CudaApi::load()?;
        // SAFETY: Standard CUDA Driver initialization call.
        check_cu(unsafe { (api.cu_init)(0) }, "cuInit")?;

        let mut dev_count: c_int = 0;
        check_cu(
            // SAFETY: `dev_count` is a valid stack pointer.
            unsafe { (api.cu_device_get_count)(&mut dev_count) },
            "cuDeviceGetCount",
        )?;
        if dev_count <= 0 {
            return Err("未检测到可用 CUDA GPU 设备".to_string());
        }

        let mut device: CuDevice = 0;
        check_cu(
            // SAFETY: Device ordinal 0 is valid since `dev_count > 0`.
            unsafe { (api.cu_device_get)(&mut device, 0) },
            "cuDeviceGet(0)",
        )?;

        let mut name_buf = [0u8; 256];
        check_cu(
            // SAFETY: `name_buf` is a valid 256-byte writable buffer.
            unsafe {
                (api.cu_device_get_name)(
                    name_buf.as_mut_ptr().cast::<c_char>(),
                    256,
                    device,
                )
            },
            "cuDeviceGetName",
        )?;
        let nul_pos = name_buf
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(name_buf.len());
        let device_name = String::from_utf8_lossy(&name_buf[..nul_pos])
            .trim()
            .to_string();

        // Set BLOCKING_SYNC before retaining primary context so stream wait uses ~0% CPU.
        // SAFETY: Best-effort primary context flag setup on valid device.
        unsafe {
            let _ = (api.cu_device_primary_ctx_set_flags)(device, CU_CTX_SCHED_BLOCKING_SYNC);
        }

        let mut ctx: CuContext = ptr::null_mut();
        check_cu(
            // SAFETY: Retains primary context for `device`.
            unsafe { (api.cu_device_primary_ctx_retain)(&mut ctx, device) },
            "cuDevicePrimaryCtxRetain",
        )?;
        check_cu(
            // SAFETY: Binds retained context to current thread.
            unsafe { (api.cu_ctx_set_current)(ctx) },
            "cuCtxSetCurrent",
        )?;

        let mut ptx_bytes = load_ptx_bytes()?;
        if !ptx_bytes.ends_with(&[0]) {
            ptx_bytes.push(0);
        }

        let mut module: CuModule = ptr::null_mut();
        check_cu(
            // SAFETY: `ptx_bytes` is NUL-terminated PTX source loaded into current CUDA context.
            unsafe { (api.cu_module_load_data)(&mut module, ptx_bytes.as_ptr().cast::<c_void>()) },
            "cuModuleLoadData",
        )?;

        let fn_scan_full = get_kernel(&api, module, "scan_full_pipeline")?;
        let fn_scan_privkey = get_kernel(&api, module, "scan_privkey_pipeline")?;
        let fn_verify = get_kernel(&api, module, "verify_derive_h160")?;

        let fuse = if let Some(idx) = utxo {
            if let Some(view) = idx.gpu_fuse16() {
                Some(upload_fuse16(&api, &view)?)
            } else {
                None
            }
        } else {
            None
        };

        let slot0 = GpuSlot::new(&api)?;
        let slot1 = GpuSlot::new(&api)?;

        let mut scanner = Self {
            api,
            device,
            ctx,
            module,
            fn_scan_full,
            fn_scan_privkey,
            fn_verify,
            fuse,
            slots: [slot0, slot1],
            device_name,
        };

        scanner.self_test(utxo)?;
        Ok(scanner)
    }

    pub fn fuse_vram_mb(&self) -> f64 {
        self.fuse
            .as_ref()
            .map(|f| f.bytes as f64 / (1024.0 * 1024.0))
            .unwrap_or(0.0)
    }

    fn bind_context(&self) -> Result<(), String> {
        check_cu(
            // SAFETY: `self.ctx` is a valid retained primary context.
            unsafe { (self.api.cu_ctx_set_current)(self.ctx) },
            "cuCtxSetCurrent",
        )
    }

    /// 启动密码学逐字节自检：验证 12 词 + 24 词（>128 字节）在 BIP44/49/84 下的全部 Hash160
    /// 及 BinaryFuse16 查表结果与 CPU 参考实现完全一致。
    fn self_test(&mut self, utxo: Option<&UtxoIndex>) -> Result<(), String> {
        self.bind_context()?;
        let mut samples = synth_benchmark_mnemonics(2);
        samples.extend(synth_benchmark_mnemonics_24(2));
        let depth: u32 = 3;
        let count = samples.len();
        let (packed, lens, stride) = pack_mnemonics(&samples);

        let mut d_mnemonics: CuDevicePtr = 0;
        let mut d_lens: CuDevicePtr = 0;
        let mut d_out_h160: CuDevicePtr = 0;
        let mut d_out_hits: CuDevicePtr = 0;

        let total_addrs = count * 3 * (depth as usize);
        let h160_bytes = total_addrs * 20;
        let hits_bytes = total_addrs * std::mem::size_of::<u32>();

        let res = (|| -> Result<(Vec<u8>, Vec<u32>), String> {
            // SAFETY: Valid CUDA context is current; allocating temporary self-test buffers.
            unsafe {
                check_cu(
                    (self.api.cu_mem_alloc)(&mut d_mnemonics, packed.len().max(64)),
                    "self_test alloc mnemonics",
                )?;
                check_cu(
                    (self.api.cu_mem_alloc)(&mut d_lens, lens.len() * std::mem::size_of::<u32>()),
                    "self_test alloc lens",
                )?;
                check_cu(
                    (self.api.cu_mem_alloc)(&mut d_out_h160, h160_bytes),
                    "self_test alloc h160",
                )?;
                check_cu(
                    (self.api.cu_mem_alloc)(&mut d_out_hits, hits_bytes),
                    "self_test alloc hits",
                )?;

                check_cu(
                    (self.api.cu_memcpy_htod)(
                        d_mnemonics,
                        packed.as_ptr().cast::<c_void>(),
                        packed.len(),
                    ),
                    "self_test HtoD mnemonics",
                )?;
                check_cu(
                    (self.api.cu_memcpy_htod)(
                        d_lens,
                        lens.as_ptr().cast::<c_void>(),
                        lens.len() * std::mem::size_of::<u32>(),
                    ),
                    "self_test HtoD lens",
                )?;

                let mut p_mnem = d_mnemonics;
                let mut p_lens = d_lens;
                let mut p_count = u32::try_from(count).unwrap_or(0);
                let mut p_stride = u32::try_from(stride).unwrap_or(0);
                let mut p_depth = depth;
                let (mut f_seg_len, mut f_seg_cnt, mut f_seg_mask, mut f_seed, mut f_ptr) =
                    self.fuse_params();
                let mut p_out_h160 = d_out_h160;
                let mut p_out_hits = d_out_hits;

                let mut params: [*mut c_void; 12] = [
                    ptr::addr_of_mut!(p_mnem).cast(),
                    ptr::addr_of_mut!(p_lens).cast(),
                    ptr::addr_of_mut!(p_count).cast(),
                    ptr::addr_of_mut!(p_stride).cast(),
                    ptr::addr_of_mut!(p_depth).cast(),
                    ptr::addr_of_mut!(f_seg_len).cast(),
                    ptr::addr_of_mut!(f_seg_cnt).cast(),
                    ptr::addr_of_mut!(f_seg_mask).cast(),
                    ptr::addr_of_mut!(f_seed).cast(),
                    ptr::addr_of_mut!(f_ptr).cast(),
                    ptr::addr_of_mut!(p_out_h160).cast(),
                    ptr::addr_of_mut!(p_out_hits).cast(),
                ];

                check_cu(
                    (self.api.cu_launch_kernel)(
                        self.fn_verify,
                        1,
                        1,
                        1,
                        32,
                        1,
                        1,
                        0,
                        self.slots[0].stream,
                        params.as_mut_ptr(),
                        ptr::null_mut(),
                    ),
                    "self_test launch verify_derive_h160",
                )?;
                check_cu(
                    (self.api.cu_stream_synchronize)(self.slots[0].stream),
                    "self_test sync",
                )?;

                let mut host_h160 = vec![0u8; h160_bytes];
                let mut host_hits = vec![0u32; total_addrs];
                check_cu(
                    (self.api.cu_memcpy_dtoh)(
                        host_h160.as_mut_ptr().cast::<c_void>(),
                        d_out_h160,
                        h160_bytes,
                    ),
                    "self_test DtoH h160",
                )?;
                check_cu(
                    (self.api.cu_memcpy_dtoh)(
                        host_hits.as_mut_ptr().cast::<c_void>(),
                        d_out_hits,
                        hits_bytes,
                    ),
                    "self_test DtoH hits",
                )?;
                Ok((host_h160, host_hits))
            }
        })();

        // SAFETY: Always free temporary self-test allocations regardless of outcome.
        unsafe {
            if d_mnemonics != 0 {
                let _ = (self.api.cu_mem_free)(d_mnemonics);
            }
            if d_lens != 0 {
                let _ = (self.api.cu_mem_free)(d_lens);
            }
            if d_out_h160 != 0 {
                let _ = (self.api.cu_mem_free)(d_out_h160);
            }
            if d_out_hits != 0 {
                let _ = (self.api.cu_mem_free)(d_out_hits);
            }
        }

        let (gpu_h160s, gpu_hits) = res?;
        let cpu_fuse = utxo.and_then(UtxoIndex::gpu_fuse16);

        for (m_idx, mnemonic) in samples.iter().enumerate() {
            let cpu_addrs = derive_btc_addresses(mnemonic, depth)?;
            if cpu_addrs.len() != 3 * (depth as usize) {
                return Err(format!(
                    "GPU 自检地址数量异常: sample={m_idx} got={}",
                    cpu_addrs.len()
                ));
            }
            for (a_idx, (path_label, addr)) in cpu_addrs.iter().enumerate() {
                let cpu_h160 = decode_address_to_h160(addr)
                    .ok_or_else(|| format!("GPU 自检解码 CPU 地址失败: {addr}"))?;
                let slot = m_idx * 3 * (depth as usize) + a_idx;
                let gpu_slice = &gpu_h160s[slot * 20..(slot + 1) * 20];
                if gpu_slice != cpu_h160 {
                    return Err(format!(
                        "GPU 密码学自检不一致! sample={m_idx} (len={}B) path={path_label} cpu={} gpu={}",
                        mnemonic.len(),
                        hex::encode(cpu_h160),
                        hex::encode(gpu_slice)
                    ));
                }
                if let Some(ref view) = cpu_fuse {
                    let key = crate::utxo::h160_to_u64_le(&cpu_h160);
                    let expected_hit = cpu_fuse16_contains(view, key);
                    let actual_hit = gpu_hits[slot] != 0;
                    if expected_hit != actual_hit {
                        return Err(format!(
                            "GPU BinaryFuse16 查表自检不一致! sample={m_idx} path={path_label} expected={expected_hit} gpu={actual_hit}"
                        ));
                    }
                }
            }
        }
        Ok(())
    }

    fn fuse_params(&self) -> (u32, u32, u32, u64, CuDevicePtr) {
        if let Some(ref f) = self.fuse {
            (
                f.segment_length,
                f.segment_count_length,
                f.segment_length_mask,
                f.seed,
                f.d_fingerprints,
            )
        } else {
            (0, 0, 0, 0, 0)
        }
    }

    /// 双缓冲扫描助记词批次，返回命中 GPU BinaryFuse16 过滤器的候选下标列表。
    pub fn scan_mnemonics(&mut self, batch: &[String], depth: u32) -> Result<Vec<usize>, String> {
        if batch.is_empty() {
            return Ok(Vec::new());
        }
        self.bind_context()?;
        let clamped_depth = depth.clamp(1, 20);
        let mut all_candidates = Vec::new();
        let chunks: Vec<(usize, &[String])> = batch
            .chunks(DEFAULT_CHUNK_SIZE)
            .enumerate()
            .map(|(i, c)| (i * DEFAULT_CHUNK_SIZE, c))
            .collect();

        if chunks.len() == 1 {
            let (base, slice) = chunks[0];
            self.launch_mnemonic_chunk(0, slice, clamped_depth)?;
            self.collect_slot_hits(0, base, slice.len(), &mut all_candidates)?;
            return Ok(all_candidates);
        }

        // Ping-pong double buffering across Stream 0 and Stream 1
        let mut prev_slot: Option<(usize, usize, usize)> = None;
        for (idx, (base, slice)) in chunks.into_iter().enumerate() {
            let slot_id = idx & 1;
            if let Some((ps, pbase, plen)) = prev_slot.take() {
                if ps == slot_id {
                    self.collect_slot_hits(ps, pbase, plen, &mut all_candidates)?;
                } else {
                    // Launch current chunk first so GPU keeps executing while previous finishes
                    self.launch_mnemonic_chunk(slot_id, slice, clamped_depth)?;
                    self.collect_slot_hits(ps, pbase, plen, &mut all_candidates)?;
                    prev_slot = Some((slot_id, base, slice.len()));
                    continue;
                }
            }
            self.launch_mnemonic_chunk(slot_id, slice, clamped_depth)?;
            prev_slot = Some((slot_id, base, slice.len()));
        }
        if let Some((ps, pbase, plen)) = prev_slot {
            self.collect_slot_hits(ps, pbase, plen, &mut all_candidates)?;
        }
        Ok(all_candidates)
    }

    fn launch_mnemonic_chunk(
        &mut self,
        slot_id: usize,
        slice: &[String],
        depth: u32,
    ) -> Result<(), String> {
        let count = slice.len();
        let max_len = slice
            .iter()
            .map(|s| s.trim().len())
            .max()
            .unwrap_or(1)
            .max(1);
        let stride = (max_len + 7) & !7;
        let packed_bytes = count * stride;
        let lens_bytes = count * std::mem::size_of::<u32>();

        let (mut f_seg_len, mut f_seg_cnt, mut f_seg_mask, mut f_seed, mut f_ptr) =
            self.fuse_params();

        let slot = &mut self.slots[slot_id];
        slot.ensure_input_cap(&self.api, packed_bytes)?;
        slot.ensure_aux_cap(&self.api, lens_bytes)?;

        slot.h_input.clear();
        slot.h_input.resize(packed_bytes, 0);
        slot.h_aux.clear();
        slot.h_aux.reserve(lens_bytes);
        for (i, s) in slice.iter().enumerate() {
            let bytes = s.trim().as_bytes();
            let dst = &mut slot.h_input[i * stride..i * stride + bytes.len()];
            dst.copy_from_slice(bytes);
            let len_u32 = u32::try_from(bytes.len()).unwrap_or(0);
            slot.h_aux.extend_from_slice(&len_u32.to_ne_bytes());
        }

        // SAFETY: Valid CUDA context is current; device buffers have capacity >= byte lengths.
        unsafe {
            check_cu(
                (self.api.cu_memset_d32_async)(slot.d_hit_count, 0, 1, slot.stream),
                "cuMemsetD32Async(hit_count)",
            )?;
            check_cu(
                (self.api.cu_memcpy_htod_async)(
                    slot.d_input,
                    slot.h_input.as_ptr().cast::<c_void>(),
                    packed_bytes,
                    slot.stream,
                ),
                "cuMemcpyHtoDAsync(mnemonics)",
            )?;
            check_cu(
                (self.api.cu_memcpy_htod_async)(
                    slot.d_aux,
                    slot.h_aux.as_ptr().cast::<c_void>(),
                    lens_bytes,
                    slot.stream,
                ),
                "cuMemcpyHtoDAsync(lens)",
            )?;

            let mut p_mnem = slot.d_input;
            let mut p_lens = slot.d_aux;
            let mut p_count = u32::try_from(count).unwrap_or(0);
            let mut p_stride = u32::try_from(stride).unwrap_or(0);
            let mut p_depth = depth;
            let mut p_hit_idx = slot.d_hit_indices;
            let mut p_hit_cnt = slot.d_hit_count;
            let mut p_max_hits = MAX_HITS_PER_CHUNK;

            let mut params: [*mut c_void; 13] = [
                ptr::addr_of_mut!(p_mnem).cast(),
                ptr::addr_of_mut!(p_lens).cast(),
                ptr::addr_of_mut!(p_count).cast(),
                ptr::addr_of_mut!(p_stride).cast(),
                ptr::addr_of_mut!(p_depth).cast(),
                ptr::addr_of_mut!(f_seg_len).cast(),
                ptr::addr_of_mut!(f_seg_cnt).cast(),
                ptr::addr_of_mut!(f_seg_mask).cast(),
                ptr::addr_of_mut!(f_seed).cast(),
                ptr::addr_of_mut!(f_ptr).cast(),
                ptr::addr_of_mut!(p_hit_idx).cast(),
                ptr::addr_of_mut!(p_hit_cnt).cast(),
                ptr::addr_of_mut!(p_max_hits).cast(),
            ];

            let grid_x = p_count.div_ceil(BLOCK_THREADS).max(1);
            check_cu(
                (self.api.cu_launch_kernel)(
                    self.fn_scan_full,
                    grid_x,
                    1,
                    1,
                    BLOCK_THREADS,
                    1,
                    1,
                    0,
                    slot.stream,
                    params.as_mut_ptr(),
                    ptr::null_mut(),
                ),
                "cuLaunchKernel(scan_full_pipeline)",
            )?;
        }
        Ok(())
    }

    /// 扫描已解码的 32 字节原始私钥批次，返回命中过滤器的原始批次下标。
    pub fn scan_privkeys(&mut self, keys: &[(usize, [u8; 32], bool)]) -> Result<Vec<usize>, String> {
        if keys.is_empty() {
            return Ok(Vec::new());
        }
        self.bind_context()?;
        let mut out_indices = Vec::new();
        for chunk in keys.chunks(DEFAULT_CHUNK_SIZE) {
            let count = chunk.len();
            let key_bytes = count * 32;
            let flag_bytes = count;
            let (mut f_seg_len, mut f_seg_cnt, mut f_seg_mask, mut f_seed, mut f_ptr) =
                self.fuse_params();

            let slot = &mut self.slots[0];
            slot.ensure_input_cap(&self.api, key_bytes)?;
            slot.ensure_aux_cap(&self.api, flag_bytes)?;

            slot.h_input.clear();
            slot.h_input.reserve(key_bytes);
            slot.h_aux.clear();
            slot.h_aux.reserve(flag_bytes);
            for &(_, k, comp) in chunk {
                slot.h_input.extend_from_slice(&k);
                slot.h_aux.push(u8::from(comp));
            }

            // SAFETY: Valid CUDA context is current; device buffers sized for `chunk`.
            unsafe {
                check_cu(
                    (self.api.cu_memset_d32_async)(slot.d_hit_count, 0, 1, slot.stream),
                    "cuMemsetD32Async(privkey hit_count)",
                )?;
                check_cu(
                    (self.api.cu_memcpy_htod_async)(
                        slot.d_input,
                        slot.h_input.as_ptr().cast::<c_void>(),
                        key_bytes,
                        slot.stream,
                    ),
                    "cuMemcpyHtoDAsync(privkeys)",
                )?;
                check_cu(
                    (self.api.cu_memcpy_htod_async)(
                        slot.d_aux,
                        slot.h_aux.as_ptr().cast::<c_void>(),
                        flag_bytes,
                        slot.stream,
                    ),
                    "cuMemcpyHtoDAsync(flags)",
                )?;

                let mut p_keys = slot.d_input;
                let mut p_flags = slot.d_aux;
                let mut p_count = u32::try_from(count).unwrap_or(0);
                let mut p_hit_idx = slot.d_hit_indices;
                let mut p_hit_cnt = slot.d_hit_count;
                let mut p_max_hits = MAX_HITS_PER_CHUNK;

                let mut params: [*mut c_void; 11] = [
                    ptr::addr_of_mut!(p_keys).cast(),
                    ptr::addr_of_mut!(p_flags).cast(),
                    ptr::addr_of_mut!(p_count).cast(),
                    ptr::addr_of_mut!(f_seg_len).cast(),
                    ptr::addr_of_mut!(f_seg_cnt).cast(),
                    ptr::addr_of_mut!(f_seg_mask).cast(),
                    ptr::addr_of_mut!(f_seed).cast(),
                    ptr::addr_of_mut!(f_ptr).cast(),
                    ptr::addr_of_mut!(p_hit_idx).cast(),
                    ptr::addr_of_mut!(p_hit_cnt).cast(),
                    ptr::addr_of_mut!(p_max_hits).cast(),
                ];

                let grid_x = p_count.div_ceil(BLOCK_THREADS).max(1);
                check_cu(
                    (self.api.cu_launch_kernel)(
                        self.fn_scan_privkey,
                        grid_x,
                        1,
                        1,
                        BLOCK_THREADS,
                        1,
                        1,
                        0,
                        slot.stream,
                        params.as_mut_ptr(),
                        ptr::null_mut(),
                    ),
                    "cuLaunchKernel(scan_privkey_pipeline)",
                )?;
            }

            let mut local_hits = Vec::new();
            self.collect_slot_hits(0, 0, count, &mut local_hits)?;
            for local_idx in local_hits {
                if let Some(&(orig_idx, _, _)) = chunk.get(local_idx) {
                    out_indices.push(orig_idx);
                }
            }
        }
        Ok(out_indices)
    }

    fn collect_slot_hits(
        &mut self,
        slot_id: usize,
        base_idx: usize,
        chunk_len: usize,
        out: &mut Vec<usize>,
    ) -> Result<(), String> {
        let slot = &mut self.slots[slot_id];
        let mut hit_count: u32 = 0;
        // SAFETY: Synchronizes `slot.stream` (blocking sync = ~0% CPU) and reads back 4-byte hit count.
        unsafe {
            check_cu(
                (self.api.cu_memcpy_dtoh_async)(
                    ptr::addr_of_mut!(hit_count).cast::<c_void>(),
                    slot.d_hit_count,
                    std::mem::size_of::<u32>(),
                    slot.stream,
                ),
                "cuMemcpyDtoHAsync(hit_count)",
            )?;
            check_cu(
                (self.api.cu_stream_synchronize)(slot.stream),
                "cuStreamSynchronize",
            )?;
        }
        if hit_count == 0 {
            return Ok(());
        }
        if hit_count > MAX_HITS_PER_CHUNK {
            // Overflow guard: fallback to exact CPU verification of entire chunk (zero false negatives).
            for i in 0..chunk_len {
                out.push(base_idx + i);
            }
            return Ok(());
        }
        let n = hit_count as usize;
        // SAFETY: `slot.h_hit_indices` has length `MAX_HITS_PER_CHUNK >= n` and stream is synchronized.
        unsafe {
            check_cu(
                (self.api.cu_memcpy_dtoh)(
                    slot.h_hit_indices.as_mut_ptr().cast::<c_void>(),
                    slot.d_hit_indices,
                    n * std::mem::size_of::<u32>(),
                ),
                "cuMemcpyDtoH(hit_indices)",
            )?;
        }
        for &idx in &slot.h_hit_indices[..n] {
            let local = idx as usize;
            if local < chunk_len {
                out.push(base_idx + local);
            }
        }
        Ok(())
    }

    /// 运行真实 GPU 吞吐基准测试（返回 keys/s）。
    pub fn benchmark_mnemonics(&mut self, samples: &[String], depth: u32) -> Result<f64, String> {
        if samples.is_empty() {
            return Ok(0.0);
        }
        // Warm up JIT/clocks with a small slice
        let warm_n = samples.len().min(512);
        let _ = self.scan_mnemonics(&samples[..warm_n], depth)?;
        let started = Instant::now();
        let _ = self.scan_mnemonics(samples, depth)?;
        let secs = started.elapsed().as_secs_f64().max(0.001);
        Ok(samples.len() as f64 / secs)
    }
}

impl Drop for GpuScanner {
    fn drop(&mut self) {
        // SAFETY: Releases GPU resources in reverse creation order while primary context is still retained.
        unsafe {
            let _ = (self.api.cu_ctx_set_current)(self.ctx);
            self.slots[0].destroy(&self.api);
            self.slots[1].destroy(&self.api);
            if let Some(ref f) = self.fuse {
                if f.d_fingerprints != 0 {
                    let _ = (self.api.cu_mem_free)(f.d_fingerprints);
                }
            }
            if !self.module.is_null() {
                let _ = (self.api.cu_module_unload)(self.module);
            }
            let _ = (self.api.cu_device_primary_ctx_release)(self.device);
        }
    }
}

fn get_kernel(api: &CudaApi, module: CuModule, name: &str) -> Result<CuFunction, String> {
    let cname = CString::new(name).map_err(|_| format!("无效内核函数名 {name}"))?;
    let mut func: CuFunction = ptr::null_mut();
    check_cu(
        // SAFETY: `module` is a loaded CUDA module and `cname` is NUL-terminated.
        unsafe { (api.cu_module_get_function)(&mut func, module, cname.as_ptr()) },
        &format!("cuModuleGetFunction({name})"),
    )?;
    Ok(func)
}

fn upload_fuse16(api: &CudaApi, view: &GpuFuse16Data<'_>) -> Result<DeviceFuse16, String> {
    let bytes = view.fingerprints_bytes.len();
    if bytes == 0 {
        return Err("BinaryFuse16 指纹数组为空".to_string());
    }
    let mut d_fp: CuDevicePtr = 0;
    // SAFETY: Valid CUDA context is current; uploading BinaryFuse16 fingerprints once to VRAM.
    unsafe {
        check_cu(
            (api.cu_mem_alloc)(&mut d_fp, bytes),
            "cuMemAlloc(fuse16_fingerprints)",
        )?;
        if let Err(e) = check_cu(
            (api.cu_memcpy_htod)(
                d_fp,
                view.fingerprints_bytes.as_ptr().cast::<c_void>(),
                bytes,
            ),
            "cuMemcpyHtoD(fuse16_fingerprints)",
        ) {
            let _ = (api.cu_mem_free)(d_fp);
            return Err(e);
        }
    }
    Ok(DeviceFuse16 {
        d_fingerprints: d_fp,
        seed: view.seed,
        segment_length: view.segment_length,
        segment_length_mask: view.segment_length_mask,
        segment_count_length: view.segment_count_length,
        bytes,
    })
}

fn load_ptx_bytes() -> Result<Vec<u8>, String> {
    if let Ok(explicit) = std::env::var("EASYWALLET_SCANNER_PTX") {
        if let Ok(bytes) = std::fs::read(&explicit) {
            if bytes.len() > 1024 {
                return Ok(bytes);
            }
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            for rel in ["scanner.ptx", "cuda/scanner.ptx", "../cuda/scanner.ptx"] {
                let cand: PathBuf = dir.join(rel);
                if let Ok(bytes) = std::fs::read(&cand) {
                    if bytes.len() > 1024 {
                        return Ok(bytes);
                    }
                }
            }
        }
    }
    #[cfg(has_embedded_ptx)]
    {
        return Ok(EMBEDDED_PTX.to_vec());
    }
    #[cfg(not(has_embedded_ptx))]
    {
        Err("未找到内嵌或外置 scanner.ptx（构建时未检测到 nvcc）".to_string())
    }
}

fn pack_mnemonics(samples: &[String]) -> (Vec<u8>, Vec<u32>, usize) {
    let max_len = samples
        .iter()
        .map(|s| s.trim().len())
        .max()
        .unwrap_or(1)
        .max(1);
    let stride = (max_len + 7) & !7;
    let mut packed = vec![0u8; samples.len() * stride];
    let mut lens = Vec::with_capacity(samples.len());
    for (i, s) in samples.iter().enumerate() {
        let bytes = s.trim().as_bytes();
        packed[i * stride..i * stride + bytes.len()].copy_from_slice(bytes);
        lens.push(u32::try_from(bytes.len()).unwrap_or(0));
    }
    (packed, lens, stride)
}

fn cpu_fuse16_contains(view: &GpuFuse16Data<'_>, key: u64) -> bool {
    let mut h = key.wrapping_add(view.seed);
    h ^= h >> 33;
    h = h.wrapping_mul(0xff51_afd7_ed55_8ccd);
    h ^= h >> 33;
    h = h.wrapping_mul(0xc4ce_b9fe_1a85_ec53);
    h ^= h >> 33;
    let mut f = u16::try_from((h ^ (h >> 32)) & 0xFFFF).unwrap_or(0);
    let h0 = u32::try_from((u128::from(h) * u128::from(view.segment_count_length)) >> 64)
        .unwrap_or(0);
    let mut h1 = h0.wrapping_add(view.segment_length);
    let mut h2 = h1.wrapping_add(view.segment_length);
    h1 ^= u32::try_from((h >> 18) & 0xFFFF_FFFF).unwrap_or(0) & view.segment_length_mask;
    h2 ^= u32::try_from(h & 0xFFFF_FFFF).unwrap_or(0) & view.segment_length_mask;
    let get_u16 = |idx: u32| -> u16 {
        let off = (idx as usize) * 2;
        if off + 1 < view.fingerprints_bytes.len() {
            u16::from_le_bytes([
                view.fingerprints_bytes[off],
                view.fingerprints_bytes[off + 1],
            ])
        } else {
            0
        }
    };
    f ^= get_u16(h0) ^ get_u16(h1) ^ get_u16(h2);
    f == 0
}
