namespace RemotePCDiagnostics.Composition.Unix;

/// <summary>
/// One copy of the app per name (on Windows a mutex does this): an exclusive lock on a file in the runtime folder. .NET takes it with
/// flock on Linux and macOS, so the system drops it when the process ends, even after a crash; a stale file never blocks a new copy.
/// </summary>
public sealed class SingleInstanceLock : IDisposable
{
    private readonly FileStream _file;

    private SingleInstanceLock(FileStream file, string path)
    {
        _file = file;
        Path = path;
    }

    /// <summary>The lock file.</summary>
    public string Path { get; }

    /// <summary>Takes the lock named <paramref name="name"/> in <paramref name="folder"/>; null when another copy holds it.</summary>
    public static SingleInstanceLock? TryAcquire(string folder, string name)
    {
        Directory.CreateDirectory(folder);
        var path = System.IO.Path.Combine(folder, UnixFolders.SafeName(name) + ".lock");
        try
        {
            var file = new FileStream(path, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
            file.SetLength(0);
            var pid = System.Text.Encoding.ASCII.GetBytes(Environment.ProcessId.ToString(System.Globalization.CultureInfo.InvariantCulture));
            file.Write(pid);
            file.Flush();
            return new SingleInstanceLock(file, path);
        }
        catch (IOException)
        {
            return null; // held by another copy
        }
    }

    /// <summary>Retries <see cref="TryAcquire"/> up to <paramref name="wait"/> while a previous copy is exiting on restart.</summary>
    public static SingleInstanceLock? TryAcquireOrWait(string folder, string name, TimeSpan wait)
    {
        var deadline = DateTime.UtcNow + wait;
        while (true)
        {
            if (TryAcquire(folder, name) is { } acquired)
                return acquired;
            if (DateTime.UtcNow >= deadline)
                return null;
            Thread.Sleep(100);
        }
    }

    public void Dispose() => _file.Dispose();
}
