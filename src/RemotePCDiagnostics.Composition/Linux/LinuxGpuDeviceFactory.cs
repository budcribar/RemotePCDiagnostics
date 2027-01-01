using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Text;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Simulation;
using RemotePCDiagnostics.Core.Stress;

namespace RemotePCDiagnostics.Composition.Linux;

/// <summary>
/// Linux hardware GPU compute factory backed by headless EGL (<c>libEGL.so.1</c>) and OpenGL ES 3.1 compute shaders
/// (<c>libGLESv2.so.2</c>). Runs the exact integer stress kernel (<see cref="GpuStressKernel"/>) on real hardware GPUs
/// (Intel <c>i915</c>/<c>xe</c>, AMD <c>amdgpu</c>, NVIDIA) and refuses software renderers (<c>llvmpipe</c>/<c>softpipe</c>/<c>swrast</c>).
/// </summary>
[HardwareAccess]
public sealed unsafe class LinuxGpuDeviceFactory(LinuxSystemFiles? files = null, SystemCommandRunner? commands = null) : IGpuDeviceFactory
{
    private readonly LinuxSystemFiles _files = files ?? LinuxSystemFiles.Live;
    private readonly SystemCommandRunner? _commands = commands;

    public const int DefaultThreads = 1 << 18; // 262,144 threads = 1,024 workgroups of 256 (matches Windows D3D11GpuDeviceFactory)
    public const int EglContextMajorVersion = 0x3098;
    public const int EglContextMinorVersion = 0x30FB;

    private const string ComputeShaderSource = """
        #version 310 es
        layout(local_size_x = 256) in;
        layout(std430, binding = 0) buffer OutBuf { uint g_out[]; };
        uniform uint g_seed;
        uniform uint g_iterations;
        void main()
        {
            uint idx = gl_GlobalInvocationID.x;
            uint x = (g_seed ^ (idx * 0x9E3779B9u)) | 1u;
            uint acc = 0x811C9DC5u;
            for (uint i = 0u; i < g_iterations; i++)
            {
                x ^= x << 13u; x ^= x >> 17u; x ^= x << 5u;
                acc = (acc ^ x) * 0x01000193u;
                acc = (acc << 7u) | (acc >> 25u);
                acc += x >> 3u;
            }
            g_out[idx] = acc ^ x;
        }
        """;

    public IReadOnlyList<GpuAdapterInfo> ListAdapters() => DiscoverAdapters(_files);

    public static IReadOnlyList<GpuAdapterInfo> DiscoverAdapters(LinuxSystemFiles files) =>
        DiscoverAdapterEntries(files).Select(e => e.Info).ToList();

    private sealed record AdapterEntry(GpuAdapterInfo Info, string CardName, string DriverName);

    private static IReadOnlyList<AdapterEntry> DiscoverAdapterEntries(LinuxSystemFiles files)
    {
        var raw = new List<(GpuAdapterInfo Info, string PciId, string CardName, string DriverName)>();
        foreach (var entry in files.Names("/sys/class/drm"))
        {
            if (!entry.StartsWith("card", StringComparison.Ordinal) || entry.Contains('-')) continue;
            var devDir = $"/sys/class/drm/{entry}/device";
            var vendor = ParseHex(files.Text(devDir + "/vendor"));
            var device = ParseHex(files.Text(devDir + "/device"));
            if (vendor == 0 && device == 0) continue;

            var subVendor = ParseHex(files.Text(devDir + "/subsystem_vendor"));
            var subDevice = ParseHex(files.Text(devDir + "/subsystem_device"));
            var rev = ParseHex(files.Text(devDir + "/revision"));
            var driver = files.LinkName(devDir + "/driver") ?? entry;
            var vram = files.Long(devDir + "/mem_info_vram_total") ?? 0;

            var vendorName = vendor switch
            {
                0x8086 => "Intel",
                0x1002 => "AMD",
                0x10DE => "NVIDIA",
                0x1AF4 => "VirtIO",
                0x15AD => "VMware",
                0x1234 => "QEMU",
                _ => $"GPU 0x{vendor:X4}",
            };
            var name = $"{vendorName} Graphics ({driver})";
            var pciId = GpuAdapterInfo.PciId(vendor, device, (subDevice << 16) | (subVendor & 0xFFFF), rev);
            raw.Add((new GpuAdapterInfo(name, GpuAdapterKind.Hardware, vram, vendor), pciId, entry, driver));
        }

        var withIds = GpuAdapterInfo.WithIds(raw.Select(r => (r.Info, r.PciId)));
        var entries = new List<AdapterEntry>(withIds.Count);
        for (var i = 0; i < withIds.Count; i++)
            entries.Add(new AdapterEntry(withIds[i], raw[i].CardName, raw[i].DriverName));
        return entries;
    }

    public GpuOpenResult Open() => Open(null!);

    public GpuOpenResult Open(string? adapterId)
    {
        if (!OperatingSystem.IsLinux())
            return new GpuOpenResult(GpuOpenStatus.NoGpu, Detail: global::RemotePCDiagnostics.Core.Localization.CoreText.L("Linux.Gpu.EglOnlyLinux"));

        var entries = DiscoverAdapterEntries(_files);
        AdapterEntry? selectedEntry = !string.IsNullOrWhiteSpace(adapterId)
            ? entries.FirstOrDefault(a => string.Equals(a.Info.Id, adapterId, StringComparison.OrdinalIgnoreCase))
            : entries.FirstOrDefault();
        var selected = selectedEntry?.Info;

        if (!NativeLibrary.TryLoad("libEGL.so.1", out var eglLib) || !NativeLibrary.TryLoad("libGLESv2.so.2", out var glesLib))
        {
            if (eglLib != 0) NativeLibrary.Free(eglLib);
            return new GpuOpenResult(GpuOpenStatus.NoGpu, Detail: global::RemotePCDiagnostics.Core.Localization.CoreText.L("Linux.Gpu.EglNotInstalled"));
        }

        try
        {
            var egl = new EglApi(eglLib);
            var gl = new GlesApi(glesLib, egl);
            if (gl.MissingSymbol is { } missing)
                return Cleanup(eglLib, glesLib, new GpuOpenResult(GpuOpenStatus.Failed, Detail: global::RemotePCDiagnostics.Core.Localization.CoreText.L("Linux.Gpu.GlesSymbolMissing", missing)));

            // Enumerate candidate EGL displays in priority order:
            // 1) EGL_PLATFORM_DEVICE_EXT hardware devices (works headless on Mesa & NVIDIA, lets us skip software devices)
            // 2) EGL_PLATFORM_SURFACELESS_MESA (headless Mesa without X11/Wayland)
            // 3) EGL_DEFAULT_DISPLAY (active X11/Wayland session)
            var candidates = CollectCandidateDisplays(egl);
            if (candidates.Count == 0)
                return Cleanup(eglLib, glesLib, new GpuOpenResult(GpuOpenStatus.NoGpu, Detail: "No EGL display available."));

            bool anyInitialized = false;
            string? softwareRenderer = null;
            string? lastError = null;

            foreach (var (dpy, label) in candidates)
            {
                var attempt = TryOpenOnDisplay(egl, gl, eglLib, glesLib, dpy, label, selected, selectedEntry?.CardName, selectedEntry?.DriverName);
                if (attempt.Device is not null)
                    return GpuOpenResult.Ok(attempt.Device);

                if (attempt.Initialized) anyInitialized = true;
                if (attempt.SoftwareRenderer is not null) softwareRenderer ??= attempt.SoftwareRenderer;
                if (attempt.Error is not null) lastError = attempt.Error;
            }

            if (softwareRenderer is not null)
                return Cleanup(eglLib, glesLib, new GpuOpenResult(GpuOpenStatus.SoftwareOnly, Detail: $"Only software renderer available ({softwareRenderer})."));
            if (!anyInitialized)
                return Cleanup(eglLib, glesLib, new GpuOpenResult(GpuOpenStatus.NoGpu, Detail: lastError ?? "eglInitialize failed on all EGL displays."));

            return Cleanup(eglLib, glesLib, new GpuOpenResult(GpuOpenStatus.Failed, Detail: lastError ?? global::RemotePCDiagnostics.Core.Localization.CoreText.L("Linux.Gpu.EglInitFailed")));
        }
        catch (Exception ex)
        {
            return Cleanup(eglLib, glesLib, new GpuOpenResult(GpuOpenStatus.Failed, Detail: ex.Message));
        }
    }

    private static List<(nint Display, string Label)> CollectCandidateDisplays(EglApi egl)
    {
        const uint EGL_PLATFORM_DEVICE_EXT = 0x313F;
        const uint EGL_PLATFORM_SURFACELESS_MESA = 0x31DD;

        var list = new List<(nint Display, string Label)>();
        var seen = new HashSet<nint>();
        void Add(nint dpy, string label)
        {
            if (dpy != 0 && seen.Add(dpy)) list.Add((dpy, label));
        }

        if (egl.QueryDevicesEXT != null)
        {
            var devices = stackalloc nint[16];
            int count = 0;
            if (egl.QueryDevicesEXT(16, devices, &count) != 0 && count > 0)
            {
                for (int i = 0; i < Math.Min(count, 16); i++)
                {
                    var dpy = GetPlatformDisplay(egl, EGL_PLATFORM_DEVICE_EXT, devices[i]);
                    Add(dpy, $"device[{i}]");
                }
            }
        }

        Add(GetPlatformDisplay(egl, EGL_PLATFORM_SURFACELESS_MESA, 0), "surfaceless");
        Add(egl.GetDisplay(0), "default");
        return list;
    }

    private static nint GetPlatformDisplay(EglApi egl, uint platform, nint nativeDisplay)
    {
        if (egl.GetPlatformDisplay != null)
        {
            var d = egl.GetPlatformDisplay(platform, nativeDisplay, null);
            if (d != 0) return d;
        }
        if (egl.GetPlatformDisplayEXT != null)
        {
            var d = egl.GetPlatformDisplayEXT(platform, nativeDisplay, null);
            if (d != 0) return d;
        }
        return 0;
    }

    private readonly record struct DisplayAttempt(IGpuComputeDevice? Device, bool Initialized, string? SoftwareRenderer, string? Error);

    private DisplayAttempt TryOpenOnDisplay(
        EglApi egl, GlesApi gl, nint eglLib, nint glesLib, nint dpy, string label, GpuAdapterInfo? selected, string? cardName, string? driverName)
    {
        const uint EGL_OPENGL_ES_API = 0x30A0;
        const int EGL_SURFACE_TYPE = 0x3033;
        const int EGL_PBUFFER_BIT = 0x0001;
        const int EGL_RENDERABLE_TYPE = 0x3040;
        const int EGL_OPENGL_ES2_BIT = 0x0004;
        const int EGL_OPENGL_ES3_BIT = 0x0040;
        const int EGL_WIDTH = 0x3057;
        const int EGL_HEIGHT = 0x3056;
        const int EGL_NONE = 0x3038;
        const int EGL_CONTEXT_MAJOR_VERSION = EglContextMajorVersion;
        const int EGL_CONTEXT_MINOR_VERSION = EglContextMinorVersion;

        int major = 0, minor = 0;
        if (egl.Initialize(dpy, &major, &minor) == 0)
            return new DisplayAttempt(null, false, null, $"eglInitialize({label}) failed (EGL 0x{egl.Error():X4}).");

        nint surface = 0;
        nint ctx = 0;
        try
        {
            if (egl.BindAPI(EGL_OPENGL_ES_API) == 0)
                return new DisplayAttempt(null, true, null, $"eglBindAPI({label}) failed (EGL 0x{egl.Error():X4}).");

            // Prefer a Pbuffer-capable ES3 config so we can fall back to a 1x1 pbuffer if surfaceless MakeCurrent fails.
            int* pbufCfgAttribs = stackalloc int[] { EGL_SURFACE_TYPE, EGL_PBUFFER_BIT, EGL_RENDERABLE_TYPE, EGL_OPENGL_ES3_BIT, EGL_NONE };
            int* anyCfgAttribs = stackalloc int[] { EGL_RENDERABLE_TYPE, EGL_OPENGL_ES3_BIT, EGL_NONE };
            int* es2CfgAttribs = stackalloc int[] { EGL_RENDERABLE_TYPE, EGL_OPENGL_ES2_BIT, EGL_NONE };
            nint cfg = 0;
            int numCfg = 0;
            bool hasPbufCfg = egl.ChooseConfig(dpy, pbufCfgAttribs, &cfg, 1, &numCfg) != 0 && numCfg > 0;
            if (!hasPbufCfg)
                egl.ChooseConfig(dpy, anyCfgAttribs, &cfg, 1, &numCfg);
            if (numCfg == 0)
                egl.ChooseConfig(dpy, es2CfgAttribs, &cfg, 1, &numCfg);

            int* ctxAttribs31 = stackalloc int[] { EGL_CONTEXT_MAJOR_VERSION, 3, EGL_CONTEXT_MINOR_VERSION, 1, EGL_NONE };
            int* ctxAttribs3 = stackalloc int[] { EGL_CONTEXT_MAJOR_VERSION, 3, EGL_NONE };
            var activeCfg = numCfg > 0 ? cfg : 0;
            ctx = egl.CreateContext(dpy, activeCfg, 0, ctxAttribs31);
            if (ctx == 0)
                ctx = egl.CreateContext(dpy, activeCfg, 0, ctxAttribs3);
            if (ctx == 0 && activeCfg != 0)
            {
                ctx = egl.CreateContext(dpy, 0, 0, ctxAttribs31); // try EGL_KHR_no_config_context
                if (ctx == 0)
                    ctx = egl.CreateContext(dpy, 0, 0, ctxAttribs3);
            }
            if (ctx == 0)
                return new DisplayAttempt(null, true, null, global::RemotePCDiagnostics.Core.Localization.CoreText.L("Linux.Gpu.EglContextFailed", label, egl.Error().ToString("X4", CultureInfo.InvariantCulture)));

            // Try surfaceless first; if the platform requires a surface, create a 1x1 pbuffer.
            if (egl.MakeCurrent(dpy, 0, 0, ctx) == 0)
            {
                if (hasPbufCfg && egl.CreatePbufferSurface != null)
                {
                    int* pbufAttribs = stackalloc int[] { EGL_WIDTH, 1, EGL_HEIGHT, 1, EGL_NONE };
                    surface = egl.CreatePbufferSurface(dpy, cfg, pbufAttribs);
                }
                if (surface == 0 || egl.MakeCurrent(dpy, surface, surface, ctx) == 0)
                    return new DisplayAttempt(null, true, null, $"eglMakeCurrent({label}) failed (EGL 0x{egl.Error():X4}).");
            }

            const uint GL_RENDERER = 0x1F01;
            var rendererPtr = gl.GetString(GL_RENDERER);
            var renderer = rendererPtr != null ? Marshal.PtrToStringUTF8((nint)rendererPtr) ?? "" : "";
            if (IsSoftwareRenderer(renderer))
                return new DisplayAttempt(null, true, renderer, null);

            var (program, ssbo, seedLoc, iterLoc, err) = CreateComputeProgram(gl, DefaultThreads);
            if (err is not null)
                return new DisplayAttempt(null, true, null, $"{label}: {err}");

            // Release context from the opening thread so any worker thread can bind it in RunBatch.
            egl.MakeCurrent(dpy, 0, 0, 0);

            var adapterInfo = selected is not null
                ? selected with { Name = string.IsNullOrWhiteSpace(renderer) ? selected.Name : renderer }
                : new GpuAdapterInfo(string.IsNullOrWhiteSpace(renderer) ? "Linux GPU" : renderer, GpuAdapterKind.Hardware);

            var device = new EglGpuComputeDevice(adapterInfo, eglLib, glesLib, egl, gl, dpy, surface, ctx, program, ssbo, seedLoc, iterLoc, DefaultThreads,
                _files, _commands, cardName, driverName);
            ctx = 0; surface = 0; dpy = 0; // ownership transferred to device
            return new DisplayAttempt(device, true, null, null);
        }
        finally
        {
            if (dpy != 0)
            {
                egl.MakeCurrent(dpy, 0, 0, 0);
                if (surface != 0 && egl.DestroySurface != null) egl.DestroySurface(dpy, surface);
                if (ctx != 0) egl.DestroyContext(dpy, ctx);
                egl.Terminate(dpy);
            }
        }
    }

    public static bool IsSoftwareRenderer(string? renderer)
    {
        if (string.IsNullOrWhiteSpace(renderer)) return false;
        return renderer.Contains("llvmpipe", StringComparison.OrdinalIgnoreCase)
            || renderer.Contains("softpipe", StringComparison.OrdinalIgnoreCase)
            || renderer.Contains("swrast", StringComparison.OrdinalIgnoreCase)
            || renderer.Contains("lavapipe", StringComparison.OrdinalIgnoreCase);
    }

    private static (uint Program, uint Ssbo, int SeedLoc, int IterLoc, string? Error) CreateComputeProgram(GlesApi gl, int threads)
    {
        const uint GL_COMPUTE_SHADER = 0x91B9;
        const uint GL_COMPILE_STATUS = 0x8B81;
        const uint GL_LINK_STATUS = 0x8B82;
        const uint GL_SHADER_STORAGE_BUFFER = 0x90D2;
        const uint GL_DYNAMIC_READ = 0x88E9;

        var shader = gl.CreateShader(GL_COMPUTE_SHADER);
        if (shader == 0) return (0, 0, -1, -1, "glCreateShader(GL_COMPUTE_SHADER) returned 0.");

        var srcBytes = Encoding.UTF8.GetBytes(ComputeShaderSource + "\0");
        fixed (byte* pSrc = srcBytes)
        {
            var ptr = pSrc;
            gl.ShaderSource(shader, 1, &ptr, null);
        }
        gl.CompileShader(shader);
        int compiled = 0;
        gl.GetShaderiv(shader, GL_COMPILE_STATUS, &compiled);
        if (compiled == 0)
        {
            var log = GetShaderLog(gl, shader);
            gl.DeleteShader(shader);
            return (0, 0, -1, -1, "Compute shader compile failed: " + log);
        }

        var program = gl.CreateProgram();
        gl.AttachShader(program, shader);
        gl.LinkProgram(program);
        gl.DeleteShader(shader);

        int linked = 0;
        gl.GetProgramiv(program, GL_LINK_STATUS, &linked);
        if (linked == 0)
        {
            var log = GetProgramLog(gl, program);
            gl.DeleteProgram(program);
            return (0, 0, -1, -1, "Compute shader link failed: " + log);
        }

        var seedLoc = GetUniformLocation(gl, program, "g_seed");
        var iterLoc = GetUniformLocation(gl, program, "g_iterations");

        uint ssbo = 0;
        gl.GenBuffers(1, &ssbo);
        gl.BindBuffer(GL_SHADER_STORAGE_BUFFER, ssbo);
        gl.BufferData(GL_SHADER_STORAGE_BUFFER, (nint)(threads * sizeof(uint)), null, GL_DYNAMIC_READ);
        gl.BindBufferBase(GL_SHADER_STORAGE_BUFFER, 0, ssbo);

        return (program, ssbo, seedLoc, iterLoc, null);
    }

    private static int GetUniformLocation(GlesApi gl, uint program, string name)
    {
        var bytes = Encoding.UTF8.GetBytes(name + "\0");
        fixed (byte* p = bytes)
            return gl.GetUniformLocation(program, p);
    }

    private static string GetShaderLog(GlesApi gl, uint shader)
    {
        var buf = stackalloc byte[512];
        int len = 0;
        gl.GetShaderInfoLog(shader, 512, &len, buf);
        return len > 0 ? Marshal.PtrToStringUTF8((nint)buf, len) : "unknown error";
    }

    private static string GetProgramLog(GlesApi gl, uint program)
    {
        if (gl.GetProgramInfoLog == null) return "unknown error";
        var buf = stackalloc byte[512];
        int len = 0;
        gl.GetProgramInfoLog(program, 512, &len, buf);
        return len > 0 ? Marshal.PtrToStringUTF8((nint)buf, len) : "unknown error";
    }

    private static GpuOpenResult Cleanup(nint eglLib, nint glesLib, GpuOpenResult result)
    {
        if (glesLib != 0) NativeLibrary.Free(glesLib);
        if (eglLib != 0) NativeLibrary.Free(eglLib);
        return result;
    }

    private static uint ParseHex(string? text)
    {
        if (string.IsNullOrWhiteSpace(text)) return 0;
        var s = text.Trim();
        if (s.StartsWith("0x", StringComparison.OrdinalIgnoreCase)) s = s[2..];
        return uint.TryParse(s, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var v) ? v : 0;
    }

    private sealed class EglApi
    {
        public readonly delegate* unmanaged<nint, nint> GetDisplay;
        public readonly delegate* unmanaged<uint, nint, nint*, nint> GetPlatformDisplay;
        public readonly delegate* unmanaged<uint, nint, int*, nint> GetPlatformDisplayEXT;
        public readonly delegate* unmanaged<int, nint*, int*, uint> QueryDevicesEXT;
        public readonly delegate* unmanaged<byte*, nint> GetProcAddress;
        public readonly delegate* unmanaged<int> GetError;
        public readonly delegate* unmanaged<nint, int*, int*, uint> Initialize;
        public readonly delegate* unmanaged<uint, uint> BindAPI;
        public readonly delegate* unmanaged<nint, int*, nint*, int, int*, uint> ChooseConfig;
        public readonly delegate* unmanaged<nint, nint, int*, nint> CreatePbufferSurface;
        public readonly delegate* unmanaged<nint, nint, uint> DestroySurface;
        public readonly delegate* unmanaged<nint, nint, nint, int*, nint> CreateContext;
        public readonly delegate* unmanaged<nint, nint, nint, nint, uint> MakeCurrent;
        public readonly delegate* unmanaged<nint, nint, uint> DestroyContext;
        public readonly delegate* unmanaged<nint, uint> Terminate;

        public EglApi(nint lib)
        {
            GetDisplay = (delegate* unmanaged<nint, nint>)NativeLibrary.GetExport(lib, "eglGetDisplay");
            GetProcAddress = NativeLibrary.TryGetExport(lib, "eglGetProcAddress", out var gpa)
                ? (delegate* unmanaged<byte*, nint>)gpa
                : null;
            GetPlatformDisplay = NativeLibrary.TryGetExport(lib, "eglGetPlatformDisplay", out var p)
                ? (delegate* unmanaged<uint, nint, nint*, nint>)p
                : (delegate* unmanaged<uint, nint, nint*, nint>)Resolve("eglGetPlatformDisplay");
            GetPlatformDisplayEXT = (delegate* unmanaged<uint, nint, int*, nint>)Resolve("eglGetPlatformDisplayEXT");
            QueryDevicesEXT = (delegate* unmanaged<int, nint*, int*, uint>)Resolve("eglQueryDevicesEXT");
            GetError = NativeLibrary.TryGetExport(lib, "eglGetError", out var ge)
                ? (delegate* unmanaged<int>)ge
                : null;
            Initialize = (delegate* unmanaged<nint, int*, int*, uint>)NativeLibrary.GetExport(lib, "eglInitialize");
            BindAPI = (delegate* unmanaged<uint, uint>)NativeLibrary.GetExport(lib, "eglBindAPI");
            ChooseConfig = (delegate* unmanaged<nint, int*, nint*, int, int*, uint>)NativeLibrary.GetExport(lib, "eglChooseConfig");
            CreatePbufferSurface = NativeLibrary.TryGetExport(lib, "eglCreatePbufferSurface", out var cps)
                ? (delegate* unmanaged<nint, nint, int*, nint>)cps
                : null;
            DestroySurface = NativeLibrary.TryGetExport(lib, "eglDestroySurface", out var ds)
                ? (delegate* unmanaged<nint, nint, uint>)ds
                : null;
            CreateContext = (delegate* unmanaged<nint, nint, nint, int*, nint>)NativeLibrary.GetExport(lib, "eglCreateContext");
            MakeCurrent = (delegate* unmanaged<nint, nint, nint, nint, uint>)NativeLibrary.GetExport(lib, "eglMakeCurrent");
            DestroyContext = (delegate* unmanaged<nint, nint, uint>)NativeLibrary.GetExport(lib, "eglDestroyContext");
            Terminate = (delegate* unmanaged<nint, uint>)NativeLibrary.GetExport(lib, "eglTerminate");
        }

        public int Error() => GetError != null ? GetError() : 0;

        public nint Resolve(string name)
        {
            if (GetProcAddress == null) return 0;
            var bytes = Encoding.ASCII.GetBytes(name + "\0");
            fixed (byte* p = bytes)
                return GetProcAddress(p);
        }
    }

    private sealed class GlesApi
    {
        public string? MissingSymbol { get; private set; }

        public readonly delegate* unmanaged<uint, byte*> GetString;
        public readonly delegate* unmanaged<uint> GetError;
        public readonly delegate* unmanaged<uint, uint> CreateShader;
        public readonly delegate* unmanaged<uint, int, byte**, int*, void> ShaderSource;
        public readonly delegate* unmanaged<uint, void> CompileShader;
        public readonly delegate* unmanaged<uint, uint, int*, void> GetShaderiv;
        public readonly delegate* unmanaged<uint, int, int*, byte*, void> GetShaderInfoLog;
        public readonly delegate* unmanaged<uint, void> DeleteShader;
        public readonly delegate* unmanaged<uint> CreateProgram;
        public readonly delegate* unmanaged<uint, uint, void> AttachShader;
        public readonly delegate* unmanaged<uint, void> LinkProgram;
        public readonly delegate* unmanaged<uint, uint, int*, void> GetProgramiv;
        public readonly delegate* unmanaged<uint, int, int*, byte*, void> GetProgramInfoLog;
        public readonly delegate* unmanaged<uint, void> UseProgram;
        public readonly delegate* unmanaged<uint, void> DeleteProgram;
        public readonly delegate* unmanaged<uint, byte*, int> GetUniformLocation;
        public readonly delegate* unmanaged<int, uint, void> Uniform1ui;
        public readonly delegate* unmanaged<int, uint*, void> GenBuffers;
        public readonly delegate* unmanaged<int, uint*, void> DeleteBuffers;
        public readonly delegate* unmanaged<uint, uint, void> BindBuffer;
        public readonly delegate* unmanaged<uint, uint, uint, void> BindBufferBase;
        public readonly delegate* unmanaged<uint, nint, void*, uint, void> BufferData;
        public readonly delegate* unmanaged<uint, uint, uint, void> DispatchCompute;
        public readonly delegate* unmanaged<uint, void> MemoryBarrier;
        public readonly delegate* unmanaged<void> Finish;
        public readonly delegate* unmanaged<uint, nint, nint, uint, void*> MapBufferRange;
        public readonly delegate* unmanaged<uint, byte> UnmapBuffer;

        public GlesApi(nint lib, EglApi egl)
        {
            nint Load(string name, bool required = true)
            {
                if (NativeLibrary.TryGetExport(lib, name, out var p) && p != 0) return p;
                var ep = egl.Resolve(name);
                if (ep != 0) return ep;
                if (required && MissingSymbol is null) MissingSymbol = name;
                return 0;
            }

            GetString = (delegate* unmanaged<uint, byte*>)Load("glGetString");
            GetError = (delegate* unmanaged<uint>)Load("glGetError");
            CreateShader = (delegate* unmanaged<uint, uint>)Load("glCreateShader");
            ShaderSource = (delegate* unmanaged<uint, int, byte**, int*, void>)Load("glShaderSource");
            CompileShader = (delegate* unmanaged<uint, void>)Load("glCompileShader");
            GetShaderiv = (delegate* unmanaged<uint, uint, int*, void>)Load("glGetShaderiv");
            GetShaderInfoLog = (delegate* unmanaged<uint, int, int*, byte*, void>)Load("glGetShaderInfoLog");
            DeleteShader = (delegate* unmanaged<uint, void>)Load("glDeleteShader");
            CreateProgram = (delegate* unmanaged<uint>)Load("glCreateProgram");
            AttachShader = (delegate* unmanaged<uint, uint, void>)Load("glAttachShader");
            LinkProgram = (delegate* unmanaged<uint, void>)Load("glLinkProgram");
            GetProgramiv = (delegate* unmanaged<uint, uint, int*, void>)Load("glGetProgramiv");
            GetProgramInfoLog = (delegate* unmanaged<uint, int, int*, byte*, void>)Load("glGetProgramInfoLog", required: false);
            UseProgram = (delegate* unmanaged<uint, void>)Load("glUseProgram");
            DeleteProgram = (delegate* unmanaged<uint, void>)Load("glDeleteProgram");
            GetUniformLocation = (delegate* unmanaged<uint, byte*, int>)Load("glGetUniformLocation");
            Uniform1ui = (delegate* unmanaged<int, uint, void>)Load("glUniform1ui");
            GenBuffers = (delegate* unmanaged<int, uint*, void>)Load("glGenBuffers");
            DeleteBuffers = (delegate* unmanaged<int, uint*, void>)Load("glDeleteBuffers");
            BindBuffer = (delegate* unmanaged<uint, uint, void>)Load("glBindBuffer");
            BindBufferBase = (delegate* unmanaged<uint, uint, uint, void>)Load("glBindBufferBase");
            BufferData = (delegate* unmanaged<uint, nint, void*, uint, void>)Load("glBufferData");
            DispatchCompute = (delegate* unmanaged<uint, uint, uint, void>)Load("glDispatchCompute");
            MemoryBarrier = (delegate* unmanaged<uint, void>)Load("glMemoryBarrier");
            Finish = (delegate* unmanaged<void>)Load("glFinish");
            MapBufferRange = (delegate* unmanaged<uint, nint, nint, uint, void*>)Load("glMapBufferRange");
            UnmapBuffer = (delegate* unmanaged<uint, byte>)Load("glUnmapBuffer");
        }
    }

    private sealed class EglGpuComputeDevice : IGpuComputeDevice
    {
        private const uint GL_SHADER_STORAGE_BUFFER = 0x90D2;
        private const uint GL_BUFFER_UPDATE_BARRIER_BIT = 0x00000200;
        private const uint GL_MAP_READ_BIT = 0x0001;
        private const uint GL_CONTEXT_LOST = 0x0507;

        private readonly nint _eglLib;
        private readonly nint _glesLib;
        private readonly EglApi _egl;
        private readonly GlesApi _gl;
        private readonly nint _dpy;
        private readonly nint _surface;
        private readonly nint _ctx;
        private readonly uint _program;
        private readonly uint _ssbo;
        private readonly int _seedLoc;
        private readonly int _iterLoc;
        private readonly LinuxSystemFiles _files;
        private readonly SystemCommandRunner? _commands;
        private readonly string? _cardName;
        private readonly string? _driverName;

        private readonly object _callGate = new();
        private readonly AutoResetEvent _workReady = new(false);
        private readonly AutoResetEvent _workDone = new(false);
        private readonly Thread _worker;

        private uint _pendingSeed;
        private uint _pendingIterations;
        private GpuBatchResult? _batchResult;
        private Exception? _batchError;
        private volatile bool _stopRequested;
        private bool _disposed;

        public GpuAdapterInfo Adapter { get; }
        public int ThreadCount { get; }

        public EglGpuComputeDevice(
            GpuAdapterInfo adapter,
            nint eglLib,
            nint glesLib,
            EglApi egl,
            GlesApi gl,
            nint dpy,
            nint surface,
            nint ctx,
            uint program,
            uint ssbo,
            int seedLoc,
            int iterLoc,
            int threadCount,
            LinuxSystemFiles files,
            SystemCommandRunner? commands,
            string? cardName,
            string? driverName)
        {
            Adapter = adapter;
            ThreadCount = threadCount;
            _eglLib = eglLib;
            _glesLib = glesLib;
            _egl = egl;
            _gl = gl;
            _dpy = dpy;
            _surface = surface;
            _ctx = ctx;
            _program = program;
            _ssbo = ssbo;
            _seedLoc = seedLoc;
            _iterLoc = iterLoc;
            _files = files;
            _commands = commands;
            _cardName = cardName;
            _driverName = driverName;

            // Keep the EGL context persistently bound on one dedicated thread so RunBatch never pays
            // per-dispatch eglMakeCurrent(ctx) / eglMakeCurrent(0) flushes and Dispose always tears down safely.
            _worker = new Thread(WorkerLoop)
            {
                Name = "RPCD-LinuxGpuStress",
                IsBackground = true,
            };
            try { _worker.Priority = ThreadPriority.BelowNormal; } catch { }
            _worker.Start();
        }

        public IGpuLoadSampler? StartLoadSampler() =>
            new LinuxGpuLoadSampler(_files, _commands, _cardName, _driverName, Adapter.VendorId);

        public GpuBatchResult RunBatch(uint seed, uint iterations)
        {
            lock (_callGate)
            {
                ObjectDisposedException.ThrowIf(_disposed, this);
                _pendingSeed = seed;
                _pendingIterations = iterations;
                _batchResult = null;
                _batchError = null;
                _workReady.Set();
                _workDone.WaitOne();
                if (_batchError is not null)
                    throw _batchError;
                return _batchResult!;
            }
        }

        private void WorkerLoop()
        {
            bool bound = false;
            try
            {
                if (_egl.MakeCurrent(_dpy, _surface, _surface, _ctx) != 0)
                {
                    bound = true;
                    _gl.UseProgram(_program);
                    _gl.BindBufferBase(GL_SHADER_STORAGE_BUFFER, 0, _ssbo);
                    _gl.BindBuffer(GL_SHADER_STORAGE_BUFFER, _ssbo);
                }

                while (true)
                {
                    _workReady.WaitOne();
                    if (_stopRequested)
                        break;

                    try
                    {
                        if (!bound)
                            throw new GpuDeviceLostException("Lost EGL context on GPU.");

                        var sw = Stopwatch.StartNew();
                        _gl.Uniform1ui(_seedLoc, _pendingSeed);
                        _gl.Uniform1ui(_iterLoc, _pendingIterations);
                        _gl.DispatchCompute((uint)(ThreadCount / GpuStressKernel.GroupSize), 1, 1);
                        _gl.MemoryBarrier(GL_BUFFER_UPDATE_BARRIER_BIT);

                        var output = new uint[ThreadCount];
                        var mapped = _gl.MapBufferRange(GL_SHADER_STORAGE_BUFFER, 0, (nint)(ThreadCount * sizeof(uint)), GL_MAP_READ_BIT);
                        if (mapped == null)
                        {
                            var err = _gl.GetError();
                            throw new GpuDeviceLostException(err == GL_CONTEXT_LOST
                                ? "The Linux graphics driver reset the GPU context (GL_CONTEXT_LOST)."
                                : global::RemotePCDiagnostics.Core.Localization.CoreText.L("Linux.Gpu.MapBufferFailed", err.ToString("X4", CultureInfo.InvariantCulture)));
                        }

                        try
                        {
                            new ReadOnlySpan<uint>(mapped, ThreadCount).CopyTo(output);
                        }
                        finally
                        {
                            _gl.UnmapBuffer(GL_SHADER_STORAGE_BUFFER);
                        }

                        sw.Stop();
                        if (_gl.GetError() == GL_CONTEXT_LOST)
                            throw new GpuDeviceLostException("The Linux graphics driver reset the GPU context (GL_CONTEXT_LOST).");

                        _batchResult = new GpuBatchResult(output, sw.Elapsed);
                    }
                    catch (Exception ex)
                    {
                        _batchError = ex;
                    }
                    finally
                    {
                        _workDone.Set();
                    }
                }
            }
            finally
            {
                if (bound)
                {
                    var buf = _ssbo;
                    _gl.DeleteBuffers(1, &buf);
                    _gl.DeleteProgram(_program);
                    _egl.MakeCurrent(_dpy, 0, 0, 0);
                }
                if (_surface != 0 && _egl.DestroySurface != null) _egl.DestroySurface(_dpy, _surface);
                _egl.DestroyContext(_dpy, _ctx);
                _egl.Terminate(_dpy);
                if (_glesLib != 0) NativeLibrary.Free(_glesLib);
                if (_eglLib != 0) NativeLibrary.Free(_eglLib);
            }
        }

        public void Dispose()
        {
            lock (_callGate)
            {
                if (_disposed) return;
                _disposed = true;
                _stopRequested = true;
                _workReady.Set();
            }
            try { _worker.Join(TimeSpan.FromSeconds(5)); } catch { }
            _workReady.Dispose();
            _workDone.Dispose();
        }
    }
}
