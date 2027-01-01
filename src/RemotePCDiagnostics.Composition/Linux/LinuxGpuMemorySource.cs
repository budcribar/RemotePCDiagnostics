using System.Globalization;
using System.Runtime.InteropServices;
using System.Text;
using RemotePCDiagnostics.Core.GpuMemory;
using RemotePCDiagnostics.Core.Simulation;
using RemotePCDiagnostics.Core.Stress;

namespace RemotePCDiagnostics.Composition.Linux;

/// <summary>
/// Graphics memory test on Linux. The same integer patterns as Windows (<see cref="GpuMemoryKernel"/>) run in an OpenGL ES 3.1
/// compute shader on a real GPU through headless EGL (<c>libEGL.so.1</c>, <c>libGLESv2.so.2</c>), which the .deb already gets from
/// WebKitGTK. Intel i915, AMD amdgpu and NVIDIA are accepted; llvmpipe and the other software renderers are refused. An integrated
/// GPU has no dedicated memory: the test uses free system RAM (<c>MemAvailable</c>), the same cap the Windows test uses.
/// </summary>
[HardwareAccess]
public sealed unsafe class LinuxGpuMemorySource(LinuxSystemFiles? files = null) : IGpuMemorySource
{
    /// <summary>Below this much dedicated memory the chip is integrated and its "video memory" is the PC's own.</summary>
    public const long IntegratedBelow = 1024L * 1024 * 1024;

    /// <summary>Used when <c>/proc/meminfo</c> can't be read, still enough for one real pass.</summary>
    public const long FallbackSharedBytes = 512L * 1024 * 1024;

    private readonly LinuxSystemFiles _files = files ?? LinuxSystemFiles.Live;

    /// <summary>The GLES 3.1 form of <see cref="GpuMemoryKernel.Hlsl"/>. Pattern numbers match <see cref="GpuMemoryPattern"/>.</summary>
    public const string ComputeShaderSource = """
        #version 310 es
        layout(local_size_x = 256) in;
        layout(std430, binding = 0) buffer Mem { uint g_mem[]; };
        layout(std430, binding = 1) buffer Err { coherent uint g_err[]; };
        uniform uint g_pattern;
        uniform uint g_seed;
        uniform uint g_flags;
        uniform uint g_base;
        uniform uint g_words;
        uniform uint g_stride;
        uint Hash(uint x) { x ^= x >> 16u; x *= 0x7FEB352Du; x ^= x >> 15u; x *= 0x846CA68Bu; x ^= x >> 16u; return x; }
        uint Expected(uint pattern, uint word, uint seed)
        {
            if (pattern == 0u) return 1u << ((word + seed) & 31u);
            if (pattern == 1u) return ~(1u << ((word + seed) & 31u));
            if (pattern == 2u) return (word << 2u) ^ seed;
            if (pattern == 3u) return Hash(word ^ (seed * 0x9E3779B9u));
            return seed;
        }
        void main()
        {
            for (uint i = gl_GlobalInvocationID.x; i < g_words; i += g_stride)
            {
                uint e = Expected(g_pattern, g_base + i, g_seed);
                if ((g_flags & 2u) != 0u) e = ~e;
                if ((g_flags & 1u) != 0u)
                {
                    uint a = g_mem[i];
                    if (a != e)
                    {
                        uint n = atomicAdd(g_err[0], 1u);
                        if (n < 16u) { g_err[1u + n * 3u] = i; g_err[2u + n * 3u] = e; g_err[3u + n * 3u] = a; }
                    }
                    if ((g_flags & 4u) != 0u) g_mem[i] = ~e;
                }
                else g_mem[i] = e;
            }
        }
        """;

    public IReadOnlyList<GpuMemoryAdapter> ListAdapters() => Discover(_files);

    /// <summary>DRM cards as the memory test sees them. Opens nothing, so tests can feed it a sample <c>/sys</c>.</summary>
    public static IReadOnlyList<GpuMemoryAdapter> Discover(LinuxSystemFiles files)
    {
        var avail = MemAvailableBytes(files);
        return LinuxGpuDeviceFactory.DiscoverAdapters(files).Select(a => ToAdapter(a, avail)).ToList();
    }

    /// <summary><c>MemAvailable</c> in bytes, or null when <c>/proc/meminfo</c> doesn't say.</summary>
    public static long? MemAvailableBytes(LinuxSystemFiles files)
    {
        foreach (var line in files.Lines("/proc/meminfo"))
        {
            if (!line.StartsWith("MemAvailable:", StringComparison.Ordinal)) continue;
            var rest = line["MemAvailable:".Length..].Trim();
            var num = rest.Split([' ', '\t'], StringSplitOptions.RemoveEmptyEntries).FirstOrDefault();
            if (long.TryParse(num, NumberStyles.Integer, CultureInfo.InvariantCulture, out var kb) && kb > 0) return kb * 1024;
        }
        return null;
    }

    public static GpuMemoryAdapter ToAdapter(GpuAdapterInfo info, long? memAvailable)
    {
        var dedicated = Math.Max(0, info.DedicatedMemoryBytes);
        var integrated = dedicated < IntegratedBelow;
        long shared = 0;
        long? budget;
        if (integrated)
        {
            shared = memAvailable is > 0 ? memAvailable.Value : FallbackSharedBytes;
            budget = shared;
        }
        else budget = dedicated;
        return new GpuMemoryAdapter(info.Id ?? info.Name, info.Name, info.VendorId, dedicated, shared, integrated, budget, 0);
    }

    public IGpuMemoryDevice Open(string adapterId)
    {
        if (!OperatingSystem.IsLinux())
            throw new PlatformNotSupportedException("Graphics memory test needs Linux EGL.");
        var selected = ListAdapters().FirstOrDefault(a => string.Equals(a.Id, adapterId, StringComparison.OrdinalIgnoreCase));
        if (selected is null) throw new InvalidOperationException($"The graphics adapter {adapterId} is gone.");

        if (!NativeLibrary.TryLoad("libEGL.so.1", out var eglLib) || !NativeLibrary.TryGetExport(eglLib, "eglGetDisplay", out _))
        {
            if (eglLib != 0) NativeLibrary.Free(eglLib);
            throw new InvalidOperationException("EGL/GLES3 libraries (libEGL.so.1, libGLESv2.so.2) are not installed, so graphics memory can't be tested.");
        }
        if (!NativeLibrary.TryLoad("libGLESv2.so.2", out var glesLib))
        {
            NativeLibrary.Free(eglLib);
            throw new InvalidOperationException("EGL/GLES3 libraries (libEGL.so.1, libGLESv2.so.2) are not installed, so graphics memory can't be tested.");
        }

        try
        {
            var egl = new EglApi(eglLib);
            var gl = new GlesApi(glesLib, egl);
            if (gl.MissingSymbol is { } missing)
                throw Cleanup(eglLib, glesLib, global::RemotePCDiagnostics.Core.Localization.CoreText.L("Linux.GpuMemory.GlesSymbolMissing", missing));

            var candidates = CollectDisplays(egl);
            if (candidates.Count == 0)
                throw Cleanup(eglLib, glesLib, global::RemotePCDiagnostics.Core.Localization.CoreText.L("Linux.GpuMemory.NoEglDisplay"));

            string? software = null;
            string? last = null;
            foreach (var (dpy, label) in candidates)
            {
                var opened = TryOpen(egl, gl, eglLib, glesLib, dpy, label, selected);
                if (opened.Device is not null) return opened.Device;
                software ??= opened.Software;
                if (opened.Error is not null) last = opened.Error;
            }
            if (software is not null)
                throw Cleanup(eglLib, glesLib, global::RemotePCDiagnostics.Core.Localization.CoreText.L("Linux.GpuMemory.SoftwareOnly", software));
            throw Cleanup(eglLib, glesLib, last ?? global::RemotePCDiagnostics.Core.Localization.CoreText.L("Linux.GpuMemory.EglOpenFailed"));
        }
        catch (InvalidOperationException) { throw; }
        catch (Exception ex)
        {
            NativeLibrary.Free(glesLib);
            NativeLibrary.Free(eglLib);
            throw new InvalidOperationException("Graphics memory couldn't be opened: " + ex.Message, ex);
        }
    }

    private readonly record struct OpenAttempt(IGpuMemoryDevice? Device, string? Software, string? Error);

    private static OpenAttempt TryOpen(EglApi egl, GlesApi gl, nint eglLib, nint glesLib, nint dpy, string label, GpuMemoryAdapter selected)
    {
        const uint EGL_OPENGL_ES_API = 0x30A0;
        const int EGL_SURFACE_TYPE = 0x3033, EGL_PBUFFER_BIT = 0x0001, EGL_RENDERABLE_TYPE = 0x3040, EGL_OPENGL_ES3_BIT = 0x0040;
        const int EGL_WIDTH = 0x3057, EGL_HEIGHT = 0x3056, EGL_NONE = 0x3038;
        const int EGL_CONTEXT_MAJOR_VERSION = LinuxGpuDeviceFactory.EglContextMajorVersion;
        const int EGL_CONTEXT_MINOR_VERSION = LinuxGpuDeviceFactory.EglContextMinorVersion;

        int major = 0, minor = 0;
        if (egl.Initialize(dpy, &major, &minor) == 0)
            return new(null, null, $"eglInitialize({label}) failed.");
        nint surface = 0, ctx = 0;
        try
        {
            if (egl.BindAPI(EGL_OPENGL_ES_API) == 0) return new(null, null, $"eglBindAPI({label}) failed.");
            int* pbufCfg = stackalloc int[] { EGL_SURFACE_TYPE, EGL_PBUFFER_BIT, EGL_RENDERABLE_TYPE, EGL_OPENGL_ES3_BIT, EGL_NONE };
            int* anyCfg = stackalloc int[] { EGL_RENDERABLE_TYPE, EGL_OPENGL_ES3_BIT, EGL_NONE };
            nint cfg = 0;
            int numCfg = 0;
            bool hasPbuf = egl.ChooseConfig(dpy, pbufCfg, &cfg, 1, &numCfg) != 0 && numCfg > 0;
            if (!hasPbuf) egl.ChooseConfig(dpy, anyCfg, &cfg, 1, &numCfg);
            int* ctxAttribs = stackalloc int[] { EGL_CONTEXT_MAJOR_VERSION, 3, EGL_CONTEXT_MINOR_VERSION, 1, EGL_NONE };
            ctx = egl.CreateContext(dpy, numCfg > 0 ? cfg : 0, 0, ctxAttribs);
            if (ctx == 0 && numCfg > 0) ctx = egl.CreateContext(dpy, 0, 0, ctxAttribs);
            if (ctx == 0) return new(null, null, global::RemotePCDiagnostics.Core.Localization.CoreText.L("Linux.GpuMemory.EglContextFailed", label));

            if (egl.MakeCurrent(dpy, 0, 0, ctx) == 0)
            {
                if (hasPbuf && egl.CreatePbufferSurface != null)
                {
                    int* pbuf = stackalloc int[] { EGL_WIDTH, 1, EGL_HEIGHT, 1, EGL_NONE };
                    surface = egl.CreatePbufferSurface(dpy, cfg, pbuf);
                }
                if (surface == 0 || egl.MakeCurrent(dpy, surface, surface, ctx) == 0)
                    return new(null, null, $"eglMakeCurrent({label}) failed.");
            }

            const uint GL_RENDERER = 0x1F01;
            var rendererPtr = gl.GetString(GL_RENDERER);
            var renderer = rendererPtr != null ? Marshal.PtrToStringUTF8((nint)rendererPtr) ?? "" : "";
            if (LinuxGpuDeviceFactory.IsSoftwareRenderer(renderer)) return new(null, renderer, null);

            var (program, errors, locations, err) = CreateProgram(gl);
            if (err is not null) return new(null, null, $"{label}: {err}");
            egl.MakeCurrent(dpy, 0, 0, 0);
            var device = new EglGpuMemoryDevice(selected, eglLib, glesLib, egl, gl, dpy, surface, ctx, program, errors, locations);
            ctx = 0; surface = 0; dpy = 0;
            return new(device, null, null);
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

    private static (uint Program, uint Errors, int[] Locs, string? Error) CreateProgram(GlesApi gl)
    {
        const uint GL_COMPUTE_SHADER = 0x91B9, GL_COMPILE_STATUS = 0x8B81, GL_LINK_STATUS = 0x8B82;
        const uint GL_SHADER_STORAGE_BUFFER = 0x90D2, GL_DYNAMIC_READ = 0x88E9;
        var shader = gl.CreateShader(GL_COMPUTE_SHADER);
        if (shader == 0) return (0, 0, [], "glCreateShader(GL_COMPUTE_SHADER) returned 0.");
        var src = Encoding.UTF8.GetBytes(ComputeShaderSource + "\0");
        fixed (byte* pSrc = src)
        {
            var ptr = pSrc;
            gl.ShaderSource(shader, 1, &ptr, null);
        }
        gl.CompileShader(shader);
        int compiled = 0;
        gl.GetShaderiv(shader, GL_COMPILE_STATUS, &compiled);
        if (compiled == 0)
        {
            var log = InfoLog(gl, shader, shader: true);
            gl.DeleteShader(shader);
            return (0, 0, [], "Compute shader compile failed: " + log);
        }
        var program = gl.CreateProgram();
        gl.AttachShader(program, shader);
        gl.LinkProgram(program);
        gl.DeleteShader(shader);
        int linked = 0;
        gl.GetProgramiv(program, GL_LINK_STATUS, &linked);
        if (linked == 0)
        {
            var log = InfoLog(gl, program, shader: false);
            gl.DeleteProgram(program);
            return (0, 0, [], "Compute shader link failed: " + log);
        }
        string[] names = ["g_pattern", "g_seed", "g_flags", "g_base", "g_words", "g_stride"];
        var locs = new int[names.Length];
        for (var i = 0; i < names.Length; i++) locs[i] = Uniform(gl, program, names[i]);
        uint errors = 0;
        gl.GenBuffers(1, &errors);
        gl.BindBuffer(GL_SHADER_STORAGE_BUFFER, errors);
        var zeros = stackalloc uint[GpuMemoryKernel.ErrorBufferLength];
        gl.BufferData(GL_SHADER_STORAGE_BUFFER, GpuMemoryKernel.ErrorBufferLength * sizeof(uint), zeros, GL_DYNAMIC_READ);
        return (program, errors, locs, null);
    }

    private static int Uniform(GlesApi gl, uint program, string name)
    {
        var bytes = Encoding.UTF8.GetBytes(name + "\0");
        fixed (byte* p = bytes) return gl.GetUniformLocation(program, p);
    }

    private static string InfoLog(GlesApi gl, uint obj, bool shader)
    {
        var buf = stackalloc byte[512];
        int len = 0;
        if (shader) gl.GetShaderInfoLog(obj, 512, &len, buf);
        else if (gl.GetProgramInfoLog != null) gl.GetProgramInfoLog(obj, 512, &len, buf);
        return len > 0 ? Marshal.PtrToStringUTF8((nint)buf, len) : "unknown error";
    }

    private static InvalidOperationException Cleanup(nint eglLib, nint glesLib, string message)
    {
        if (glesLib != 0) NativeLibrary.Free(glesLib);
        if (eglLib != 0) NativeLibrary.Free(eglLib);
        return new InvalidOperationException(message);
    }

    private static List<(nint Display, string Label)> CollectDisplays(EglApi egl)
    {
        const uint EGL_PLATFORM_DEVICE_EXT = 0x313F, EGL_PLATFORM_SURFACELESS_MESA = 0x31DD;
        var list = new List<(nint, string)>();
        var seen = new HashSet<nint>();
        void Add(nint dpy, string label) { if (dpy != 0 && seen.Add(dpy)) list.Add((dpy, label)); }
        if (egl.QueryDevicesEXT != null)
        {
            var devices = stackalloc nint[16];
            int count = 0;
            if (egl.QueryDevicesEXT(16, devices, &count) != 0 && count > 0)
                for (int i = 0; i < Math.Min(count, 16); i++)
                    Add(PlatformDisplay(egl, EGL_PLATFORM_DEVICE_EXT, devices[i]), $"device[{i}]");
        }
        Add(PlatformDisplay(egl, EGL_PLATFORM_SURFACELESS_MESA, 0), "surfaceless");
        Add(egl.GetDisplay(0), "default");
        return list;
    }

    private static nint PlatformDisplay(EglApi egl, uint platform, nint native)
    {
        if (egl.GetPlatformDisplay != null)
        {
            var d = egl.GetPlatformDisplay(platform, native, null);
            if (d != 0) return d;
        }
        if (egl.GetPlatformDisplayEXT != null)
        {
            var d = egl.GetPlatformDisplayEXT(platform, native, null);
            if (d != 0) return d;
        }
        return 0;
    }

    private sealed unsafe class EglGpuMemoryDevice(
        GpuMemoryAdapter adapter, nint eglLib, nint glesLib, EglApi egl, GlesApi gl, nint dpy, nint surface, nint ctx,
        uint program, uint errors, int[] locs) : IGpuMemoryDevice
    {
        private readonly object _gate = new();
        private readonly List<uint> _blocks = [];
        private readonly List<long> _sizes = [];
        private readonly uint[] _zeros = new uint[GpuMemoryKernel.ErrorBufferLength];
        private readonly uint[] _readback = new uint[GpuMemoryKernel.ErrorBufferLength];
        private bool _disposed;

        public GpuMemoryAdapter Adapter { get; } = adapter;
        public IReadOnlyList<long> Blocks => _sizes;

        public bool TryAllocateBlock(long bytes)
        {
            const uint GL_SHADER_STORAGE_BUFFER = 0x90D2, GL_DYNAMIC_COPY = 0x88EA, GL_CONTEXT_LOST = 0x0507;
            if (bytes < sizeof(uint) || bytes % sizeof(uint) != 0) return false;
            lock (_gate)
            {
                ObjectDisposedException.ThrowIf(_disposed, this);
                if (!Current()) throw new GpuDeviceLostException("Lost the EGL context while allocating graphics memory.");
                uint buf = 0;
                try
                {
                    DrainErrors();
                    gl.GenBuffers(1, &buf);
                    if (buf == 0) return false;
                    gl.BindBuffer(GL_SHADER_STORAGE_BUFFER, buf);
                    gl.BufferData(GL_SHADER_STORAGE_BUFFER, (nint)bytes, null, GL_DYNAMIC_COPY);
                    var err = gl.GetError();
                    if (err == GL_CONTEXT_LOST) { Delete(buf); throw new GpuDeviceLostException("The Linux graphics driver reset the GPU context (GL_CONTEXT_LOST)."); }
                    if (err != 0) { Delete(buf); return false; }
                    _blocks.Add(buf);
                    _sizes.Add(bytes);
                    return true;
                }
                catch (GpuDeviceLostException) { throw; }
                catch (Exception)
                {
                    if (buf != 0) Delete(buf);
                    return false;
                }
                finally { egl.MakeCurrent(dpy, 0, 0, 0); }
            }
        }

        public GpuBlockResult Run(int block, GpuMemoryOp op, GpuMemoryPattern pattern, uint seed, bool inverted, uint baseWord)
        {
            const uint GL_SHADER_STORAGE_BUFFER = 0x90D2, GL_DYNAMIC_READ = 0x88E9;
            const uint GL_BUFFER_UPDATE_BARRIER_BIT = 0x00000200, GL_SHADER_STORAGE_BARRIER_BIT = 0x00002000, GL_MAP_READ_BIT = 0x0001;
            const uint GL_CONTEXT_LOST = 0x0507;
            lock (_gate)
            {
                ObjectDisposedException.ThrowIf(_disposed, this);
                if (!Current()) throw new GpuDeviceLostException("Lost the EGL context on the graphics chip.");
                try
                {
                    DrainErrors();
                    gl.UseProgram(program);
                    gl.Uniform1ui(locs[0], (uint)pattern);
                    gl.Uniform1ui(locs[1], seed);
                    gl.Uniform1ui(locs[2], GpuMemoryKernel.Flags(op, inverted));
                    gl.Uniform1ui(locs[3], baseWord);
                    var words = (uint)(_sizes[block] / sizeof(uint));
                    var (groups, stride) = GpuMemoryKernel.Dispatch(words);
                    gl.Uniform1ui(locs[4], words);
                    gl.Uniform1ui(locs[5], stride);

                    gl.BindBuffer(GL_SHADER_STORAGE_BUFFER, errors);
                    fixed (uint* z = _zeros)
                        gl.BufferData(GL_SHADER_STORAGE_BUFFER, _zeros.Length * sizeof(uint), z, GL_DYNAMIC_READ);
                    gl.BindBufferBase(GL_SHADER_STORAGE_BUFFER, 1, errors);
                    gl.BindBufferBase(GL_SHADER_STORAGE_BUFFER, 0, _blocks[block]);
                    gl.DispatchCompute(groups, 1, 1);
                    gl.MemoryBarrier(GL_BUFFER_UPDATE_BARRIER_BIT | GL_SHADER_STORAGE_BARRIER_BIT);
                    gl.Finish();
                    if (gl.GetError() == GL_CONTEXT_LOST)
                        throw new GpuDeviceLostException("The Linux graphics driver reset the GPU context (GL_CONTEXT_LOST).");

                    gl.BindBuffer(GL_SHADER_STORAGE_BUFFER, errors);
                    var mapped = gl.MapBufferRange(GL_SHADER_STORAGE_BUFFER, 0, _readback.Length * sizeof(uint), GL_MAP_READ_BIT);
                    if (mapped == null) throw new GpuDeviceLostException("Failed to read the graphics memory result.");
                    try { new ReadOnlySpan<uint>(mapped, _readback.Length).CopyTo(_readback); }
                    finally { gl.UnmapBuffer(GL_SHADER_STORAGE_BUFFER); }
                    return GpuMemoryKernel.Decode(_readback);
                }
                finally { egl.MakeCurrent(dpy, 0, 0, 0); }
            }
        }

        public void Dispose()
        {
            lock (_gate)
            {
                if (_disposed) return;
                _disposed = true;
                if (Current())
                {
                    foreach (var buf in _blocks) { var b = buf; gl.DeleteBuffers(1, &b); }
                    var err = errors;
                    gl.DeleteBuffers(1, &err);
                    gl.DeleteProgram(program);
                    egl.MakeCurrent(dpy, 0, 0, 0);
                }
                if (surface != 0 && egl.DestroySurface != null) egl.DestroySurface(dpy, surface);
                egl.DestroyContext(dpy, ctx);
                egl.Terminate(dpy);
                if (glesLib != 0) NativeLibrary.Free(glesLib);
                if (eglLib != 0) NativeLibrary.Free(eglLib);
            }
        }

        private bool Current() => egl.MakeCurrent(dpy, surface, surface, ctx) != 0;

        private void Delete(uint buf) { gl.DeleteBuffers(1, &buf); }

        private void DrainErrors() { for (var i = 0; i < 8 && gl.GetError() != 0; i++) { } }
    }

    private sealed unsafe class EglApi
    {
        public readonly delegate* unmanaged<nint, nint> GetDisplay;
        public readonly delegate* unmanaged<uint, nint, nint*, nint> GetPlatformDisplay;
        public readonly delegate* unmanaged<uint, nint, int*, nint> GetPlatformDisplayEXT;
        public readonly delegate* unmanaged<int, nint*, int*, uint> QueryDevicesEXT;
        public readonly delegate* unmanaged<byte*, nint> GetProcAddress;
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
            GetProcAddress = NativeLibrary.TryGetExport(lib, "eglGetProcAddress", out var gpa) ? (delegate* unmanaged<byte*, nint>)gpa : null;
            GetPlatformDisplay = NativeLibrary.TryGetExport(lib, "eglGetPlatformDisplay", out var p)
                ? (delegate* unmanaged<uint, nint, nint*, nint>)p
                : (delegate* unmanaged<uint, nint, nint*, nint>)Resolve("eglGetPlatformDisplay");
            GetPlatformDisplayEXT = (delegate* unmanaged<uint, nint, int*, nint>)Resolve("eglGetPlatformDisplayEXT");
            QueryDevicesEXT = (delegate* unmanaged<int, nint*, int*, uint>)Resolve("eglQueryDevicesEXT");
            Initialize = (delegate* unmanaged<nint, int*, int*, uint>)NativeLibrary.GetExport(lib, "eglInitialize");
            BindAPI = (delegate* unmanaged<uint, uint>)NativeLibrary.GetExport(lib, "eglBindAPI");
            ChooseConfig = (delegate* unmanaged<nint, int*, nint*, int, int*, uint>)NativeLibrary.GetExport(lib, "eglChooseConfig");
            CreatePbufferSurface = NativeLibrary.TryGetExport(lib, "eglCreatePbufferSurface", out var cps) ? (delegate* unmanaged<nint, nint, int*, nint>)cps : null;
            DestroySurface = NativeLibrary.TryGetExport(lib, "eglDestroySurface", out var ds) ? (delegate* unmanaged<nint, nint, uint>)ds : null;
            CreateContext = (delegate* unmanaged<nint, nint, nint, int*, nint>)NativeLibrary.GetExport(lib, "eglCreateContext");
            MakeCurrent = (delegate* unmanaged<nint, nint, nint, nint, uint>)NativeLibrary.GetExport(lib, "eglMakeCurrent");
            DestroyContext = (delegate* unmanaged<nint, nint, uint>)NativeLibrary.GetExport(lib, "eglDestroyContext");
            Terminate = (delegate* unmanaged<nint, uint>)NativeLibrary.GetExport(lib, "eglTerminate");
        }

        public nint Resolve(string name)
        {
            if (GetProcAddress == null) return 0;
            var bytes = Encoding.ASCII.GetBytes(name + "\0");
            fixed (byte* p = bytes) return GetProcAddress(p);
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
}
