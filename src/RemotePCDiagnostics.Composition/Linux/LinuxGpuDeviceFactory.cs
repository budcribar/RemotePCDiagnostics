using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Text;
using RemotePCDiagnostics.Core.Simulation;
using RemotePCDiagnostics.Core.Stress;

namespace RemotePCDiagnostics.Composition.Linux;

/// <summary>
/// Linux hardware GPU compute factory backed by headless EGL (<c>libEGL.so.1</c>) and OpenGL ES 3.1 compute shaders
/// (<c>libGLESv2.so.2</c>). Runs the exact integer stress kernel (<see cref="GpuStressKernel"/>) on real hardware GPUs
/// (Intel <c>i915</c>/<c>xe</c>, AMD <c>amdgpu</c>, NVIDIA) and refuses software renderers (<c>llvmpipe</c>/<c>softpipe</c>/<c>swrast</c>).
/// </summary>
[HardwareAccess]
public sealed unsafe class LinuxGpuDeviceFactory(LinuxSystemFiles? files = null) : IGpuDeviceFactory
{
    private readonly LinuxSystemFiles _files = files ?? LinuxSystemFiles.Live;

    public const int DefaultThreads = 256 * 256; // 65,536 threads = 256 workgroups of 256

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

    public static IReadOnlyList<GpuAdapterInfo> DiscoverAdapters(LinuxSystemFiles files)
    {
        var raw = new List<(GpuAdapterInfo Info, string PciId)>();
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
            raw.Add((new GpuAdapterInfo(name, GpuAdapterKind.Hardware, vram, vendor), pciId));
        }

        return GpuAdapterInfo.WithIds(raw);
    }

    public GpuOpenResult Open() => Open(null!);

    public GpuOpenResult Open(string? adapterId)
    {
        if (!OperatingSystem.IsLinux())
            return new GpuOpenResult(GpuOpenStatus.NoGpu, Detail: "EGL compute is only available on Linux.");

        var adapters = ListAdapters();
        var selected = !string.IsNullOrWhiteSpace(adapterId)
            ? adapters.FirstOrDefault(a => string.Equals(a.Id, adapterId, StringComparison.OrdinalIgnoreCase))
            : adapters.FirstOrDefault();

        if (!NativeLibrary.TryLoad("libEGL.so.1", out var eglLib) || !NativeLibrary.TryLoad("libGLESv2.so.2", out var glesLib))
        {
            if (eglLib != 0) NativeLibrary.Free(eglLib);
            return new GpuOpenResult(GpuOpenStatus.NoGpu, Detail: "EGL/GLES3 libraries (libEGL.so.1, libGLESv2.so.2) are not installed.");
        }

        try
        {
            var egl = new EglApi(eglLib);
            var gl = new GlesApi(glesLib);

            // Prefer headless surfaceless Mesa platform (works without X11/Wayland DISPLAY), else default display.
            const uint EGL_PLATFORM_SURFACELESS_MESA = 0x31DD;
            const uint EGL_OPENGL_ES_API = 0x30A0;
            const int EGL_SURFACE_TYPE = 0x3033;
            const int EGL_RENDERABLE_TYPE = 0x3040;
            const int EGL_OPENGL_ES3_BIT = 0x0040;
            const int EGL_NONE = 0x3038;
            const int EGL_CONTEXT_MAJOR_VERSION = 0x3098;
            const int EGL_CONTEXT_MINOR_VERSION = 0x3099;

            var dpy = egl.GetPlatformDisplay != null
                ? egl.GetPlatformDisplay(EGL_PLATFORM_SURFACELESS_MESA, 0, null)
                : 0;
            if (dpy == 0) dpy = egl.GetDisplay(0);
            if (dpy == 0)
                return Cleanup(eglLib, glesLib, new GpuOpenResult(GpuOpenStatus.NoGpu, Detail: "No EGL display available."));

            int major = 0, minor = 0;
            if (egl.Initialize(dpy, &major, &minor) == 0)
                return Cleanup(eglLib, glesLib, new GpuOpenResult(GpuOpenStatus.NoGpu, Detail: "eglInitialize failed."));

            if (egl.BindAPI(EGL_OPENGL_ES_API) == 0)
            {
                egl.Terminate(dpy);
                return Cleanup(eglLib, glesLib, new GpuOpenResult(GpuOpenStatus.Failed, Detail: "eglBindAPI(OPENGL_ES) failed."));
            }

            int* cfgAttribs = stackalloc int[] { EGL_SURFACE_TYPE, 0, EGL_RENDERABLE_TYPE, EGL_OPENGL_ES3_BIT, EGL_NONE };
            nint cfg = 0;
            int numCfg = 0;
            egl.ChooseConfig(dpy, cfgAttribs, &cfg, 1, &numCfg);

            int* ctxAttribs = stackalloc int[] { EGL_CONTEXT_MAJOR_VERSION, 3, EGL_CONTEXT_MINOR_VERSION, 1, EGL_NONE };
            var ctx = egl.CreateContext(dpy, numCfg > 0 ? cfg : 0, 0, ctxAttribs);
            if (ctx == 0)
            {
                egl.Terminate(dpy);
                return Cleanup(eglLib, glesLib, new GpuOpenResult(GpuOpenStatus.Failed, Detail: "Could not create an OpenGL ES 3.1 compute context."));
            }

            if (egl.MakeCurrent(dpy, 0, 0, ctx) == 0)
            {
                egl.DestroyContext(dpy, ctx);
                egl.Terminate(dpy);
                return Cleanup(eglLib, glesLib, new GpuOpenResult(GpuOpenStatus.Failed, Detail: "eglMakeCurrent failed for surfaceless compute context."));
            }

            const uint GL_RENDERER = 0x1F01;
            var rendererPtr = gl.GetString(GL_RENDERER);
            var renderer = rendererPtr != null ? Marshal.PtrToStringUTF8((nint)rendererPtr) ?? "" : "";
            if (IsSoftwareRenderer(renderer))
            {
                egl.MakeCurrent(dpy, 0, 0, 0);
                egl.DestroyContext(dpy, ctx);
                egl.Terminate(dpy);
                return Cleanup(eglLib, glesLib, new GpuOpenResult(GpuOpenStatus.SoftwareOnly, Detail: $"Only software renderer available ({renderer})."));
            }

            var (program, ssbo, seedLoc, iterLoc, err) = CreateComputeProgram(gl, DefaultThreads);
            if (err is not null)
            {
                egl.MakeCurrent(dpy, 0, 0, 0);
                egl.DestroyContext(dpy, ctx);
                egl.Terminate(dpy);
                return Cleanup(eglLib, glesLib, new GpuOpenResult(GpuOpenStatus.Failed, Detail: err));
            }

            // Release context from the opening thread so any worker thread can bind it in RunBatch.
            egl.MakeCurrent(dpy, 0, 0, 0);

            var adapterInfo = selected is not null
                ? selected with { Name = string.IsNullOrWhiteSpace(renderer) ? selected.Name : renderer }
                : new GpuAdapterInfo(string.IsNullOrWhiteSpace(renderer) ? "Linux GPU" : renderer, GpuAdapterKind.Hardware);

            return GpuOpenResult.Ok(new EglGpuComputeDevice(adapterInfo, eglLib, glesLib, egl, gl, dpy, ctx, program, ssbo, seedLoc, iterLoc, DefaultThreads));
        }
        catch (Exception ex)
        {
            return Cleanup(eglLib, glesLib, new GpuOpenResult(GpuOpenStatus.Failed, Detail: ex.Message));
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
            gl.DeleteProgram(program);
            return (0, 0, -1, -1, "Compute shader link failed.");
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
        public readonly delegate* unmanaged<nint, int*, int*, uint> Initialize;
        public readonly delegate* unmanaged<uint, uint> BindAPI;
        public readonly delegate* unmanaged<nint, int*, nint*, int, int*, uint> ChooseConfig;
        public readonly delegate* unmanaged<nint, nint, nint, int*, nint> CreateContext;
        public readonly delegate* unmanaged<nint, nint, nint, nint, uint> MakeCurrent;
        public readonly delegate* unmanaged<nint, nint, uint> DestroyContext;
        public readonly delegate* unmanaged<nint, uint> Terminate;

        public EglApi(nint lib)
        {
            GetDisplay = (delegate* unmanaged<nint, nint>)NativeLibrary.GetExport(lib, "eglGetDisplay");
            GetPlatformDisplay = NativeLibrary.TryGetExport(lib, "eglGetPlatformDisplay", out var p)
                ? (delegate* unmanaged<uint, nint, nint*, nint>)p
                : null;
            Initialize = (delegate* unmanaged<nint, int*, int*, uint>)NativeLibrary.GetExport(lib, "eglInitialize");
            BindAPI = (delegate* unmanaged<uint, uint>)NativeLibrary.GetExport(lib, "eglBindAPI");
            ChooseConfig = (delegate* unmanaged<nint, int*, nint*, int, int*, uint>)NativeLibrary.GetExport(lib, "eglChooseConfig");
            CreateContext = (delegate* unmanaged<nint, nint, nint, int*, nint>)NativeLibrary.GetExport(lib, "eglCreateContext");
            MakeCurrent = (delegate* unmanaged<nint, nint, nint, nint, uint>)NativeLibrary.GetExport(lib, "eglMakeCurrent");
            DestroyContext = (delegate* unmanaged<nint, nint, uint>)NativeLibrary.GetExport(lib, "eglDestroyContext");
            Terminate = (delegate* unmanaged<nint, uint>)NativeLibrary.GetExport(lib, "eglTerminate");
        }
    }

    private sealed class GlesApi
    {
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

        public GlesApi(nint lib)
        {
            GetString = (delegate* unmanaged<uint, byte*>)NativeLibrary.GetExport(lib, "glGetString");
            GetError = (delegate* unmanaged<uint>)NativeLibrary.GetExport(lib, "glGetError");
            CreateShader = (delegate* unmanaged<uint, uint>)NativeLibrary.GetExport(lib, "glCreateShader");
            ShaderSource = (delegate* unmanaged<uint, int, byte**, int*, void>)NativeLibrary.GetExport(lib, "glShaderSource");
            CompileShader = (delegate* unmanaged<uint, void>)NativeLibrary.GetExport(lib, "glCompileShader");
            GetShaderiv = (delegate* unmanaged<uint, uint, int*, void>)NativeLibrary.GetExport(lib, "glGetShaderiv");
            GetShaderInfoLog = (delegate* unmanaged<uint, int, int*, byte*, void>)NativeLibrary.GetExport(lib, "glGetShaderInfoLog");
            DeleteShader = (delegate* unmanaged<uint, void>)NativeLibrary.GetExport(lib, "glDeleteShader");
            CreateProgram = (delegate* unmanaged<uint>)NativeLibrary.GetExport(lib, "glCreateProgram");
            AttachShader = (delegate* unmanaged<uint, uint, void>)NativeLibrary.GetExport(lib, "glAttachShader");
            LinkProgram = (delegate* unmanaged<uint, void>)NativeLibrary.GetExport(lib, "glLinkProgram");
            GetProgramiv = (delegate* unmanaged<uint, uint, int*, void>)NativeLibrary.GetExport(lib, "glGetProgramiv");
            UseProgram = (delegate* unmanaged<uint, void>)NativeLibrary.GetExport(lib, "glUseProgram");
            DeleteProgram = (delegate* unmanaged<uint, void>)NativeLibrary.GetExport(lib, "glDeleteProgram");
            GetUniformLocation = (delegate* unmanaged<uint, byte*, int>)NativeLibrary.GetExport(lib, "glGetUniformLocation");
            Uniform1ui = (delegate* unmanaged<int, uint, void>)NativeLibrary.GetExport(lib, "glUniform1ui");
            GenBuffers = (delegate* unmanaged<int, uint*, void>)NativeLibrary.GetExport(lib, "glGenBuffers");
            DeleteBuffers = (delegate* unmanaged<int, uint*, void>)NativeLibrary.GetExport(lib, "glDeleteBuffers");
            BindBuffer = (delegate* unmanaged<uint, uint, void>)NativeLibrary.GetExport(lib, "glBindBuffer");
            BindBufferBase = (delegate* unmanaged<uint, uint, uint, void>)NativeLibrary.GetExport(lib, "glBindBufferBase");
            BufferData = (delegate* unmanaged<uint, nint, void*, uint, void>)NativeLibrary.GetExport(lib, "glBufferData");
            DispatchCompute = (delegate* unmanaged<uint, uint, uint, void>)NativeLibrary.GetExport(lib, "glDispatchCompute");
            MemoryBarrier = (delegate* unmanaged<uint, void>)NativeLibrary.GetExport(lib, "glMemoryBarrier");
            Finish = (delegate* unmanaged<void>)NativeLibrary.GetExport(lib, "glFinish");
            MapBufferRange = (delegate* unmanaged<uint, nint, nint, uint, void*>)NativeLibrary.GetExport(lib, "glMapBufferRange");
            UnmapBuffer = (delegate* unmanaged<uint, byte>)NativeLibrary.GetExport(lib, "glUnmapBuffer");
        }
    }

    private sealed class EglGpuComputeDevice(
        GpuAdapterInfo adapter,
        nint eglLib,
        nint glesLib,
        EglApi egl,
        GlesApi gl,
        nint dpy,
        nint ctx,
        uint program,
        uint ssbo,
        int seedLoc,
        int iterLoc,
        int threadCount) : IGpuComputeDevice
    {
        private readonly object _gate = new();
        private bool _disposed;

        public GpuAdapterInfo Adapter { get; } = adapter;
        public int ThreadCount { get; } = threadCount;

        public GpuBatchResult RunBatch(uint seed, uint iterations)
        {
            const uint GL_SHADER_STORAGE_BUFFER = 0x90D2;
            const uint GL_BUFFER_UPDATE_BARRIER_BIT = 0x00000200;
            const uint GL_MAP_READ_BIT = 0x0001;
            const uint GL_CONTEXT_LOST = 0x0507;

            lock (_gate)
            {
                ObjectDisposedException.ThrowIf(_disposed, this);
                if (egl.MakeCurrent(dpy, 0, 0, ctx) == 0)
                    throw new GpuDeviceLostException("Lost EGL context on GPU.");

                try
                {
                    var sw = Stopwatch.StartNew();
                    gl.UseProgram(program);
                    gl.Uniform1ui(seedLoc, seed);
                    gl.Uniform1ui(iterLoc, iterations);
                    gl.BindBufferBase(GL_SHADER_STORAGE_BUFFER, 0, ssbo);
                    gl.DispatchCompute((uint)(ThreadCount / GpuStressKernel.GroupSize), 1, 1);
                    gl.MemoryBarrier(GL_BUFFER_UPDATE_BARRIER_BIT);
                    gl.Finish();

                    var err = gl.GetError();
                    if (err == GL_CONTEXT_LOST)
                        throw new GpuDeviceLostException("The Linux graphics driver reset the GPU context (GL_CONTEXT_LOST).");

                    var output = new uint[ThreadCount];
                    gl.BindBuffer(GL_SHADER_STORAGE_BUFFER, ssbo);
                    var mapped = gl.MapBufferRange(GL_SHADER_STORAGE_BUFFER, 0, (nint)(ThreadCount * sizeof(uint)), GL_MAP_READ_BIT);
                    if (mapped == null)
                        throw new GpuDeviceLostException("Failed to map GPU output buffer.");

                    try
                    {
                        new ReadOnlySpan<uint>(mapped, ThreadCount).CopyTo(output);
                    }
                    finally
                    {
                        gl.UnmapBuffer(GL_SHADER_STORAGE_BUFFER);
                    }

                    sw.Stop();
                    return new GpuBatchResult(output, sw.Elapsed);
                }
                finally
                {
                    egl.MakeCurrent(dpy, 0, 0, 0);
                }
            }
        }

        public void Dispose()
        {
            lock (_gate)
            {
                if (_disposed) return;
                _disposed = true;
                if (egl.MakeCurrent(dpy, 0, 0, ctx) != 0)
                {
                    var buf = ssbo;
                    gl.DeleteBuffers(1, &buf);
                    gl.DeleteProgram(program);
                    egl.MakeCurrent(dpy, 0, 0, 0);
                }
                egl.DestroyContext(dpy, ctx);
                egl.Terminate(dpy);
                if (glesLib != 0) NativeLibrary.Free(glesLib);
                if (eglLib != 0) NativeLibrary.Free(eglLib);
            }
        }
    }
}
