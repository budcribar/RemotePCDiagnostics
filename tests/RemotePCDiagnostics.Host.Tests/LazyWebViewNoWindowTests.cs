using System.Windows;
using System.Windows.Threading;
using Grpc.Net.Client;
using Microsoft.Extensions.DependencyInjection;
using PeakSWC.RemoteBlazorWebView;
using PeakSWC.RemoteBlazorWebView.Wpf;
using PeakSWC.RemoteWebView;

namespace RemotePCDiagnostics.Host.Tests;

/// <summary>
/// Verifies lazy local WebView2 initialization (<see cref="BlazorWebView.DeferLocalWebView"/>) and headless WPF Window
/// close semantics used by <c>--no-window</c> remote sessions.
/// </summary>
public sealed class LazyWebViewNoWindowTests
{
    private static readonly object WpfLock = new();
    private static Dispatcher? _wpfDispatcher;

    private static Dispatcher EnsureWpfDispatcher()
    {
        lock (WpfLock)
        {
            if (_wpfDispatcher is not null)
                return _wpfDispatcher;

            var ready = new ManualResetEventSlim();
            var thread = new Thread(() =>
            {
                if (Application.Current is null)
                {
                    _ = new Application { ShutdownMode = ShutdownMode.OnExplicitShutdown };
                }
                _wpfDispatcher = Dispatcher.CurrentDispatcher;
                ready.Set();
                Dispatcher.Run();
            })
            {
                IsBackground = true,
                Name = "LazyWebViewNoWindowTests-WPF-STA",
            };
            thread.SetApartmentState(ApartmentState.STA);
            thread.Start();
            ready.Wait(TimeSpan.FromSeconds(10));
            return _wpfDispatcher ?? throw new InvalidOperationException("Failed to initialize WPF STA dispatcher.");
        }
    }

    private static Task OnStaAsync(Action action) =>
        EnsureWpfDispatcher().InvokeAsync(action).Task;

    private static Task<T> OnStaAsync<T>(Func<T> action) =>
        EnsureWpfDispatcher().InvokeAsync(action).Task;

    private static Task OnStaAsync(Func<Task> action) =>
        EnsureWpfDispatcher().InvokeAsync(action).Task.Unwrap();

    [Fact]
    public async Task RemoteBlazorWebView_defaults_DeferLocalWebView_to_false()
    {
        var deferred = await OnStaAsync(() => new BlazorWebView().DeferLocalWebView);
        Assert.False(deferred);
    }

    [Fact]
    public async Task Never_shown_wpf_window_closes_cleanly_and_raises_Closed()
    {
        var closedRaised = await OnStaAsync(() =>
        {
            var closed = false;
            var window = new Window { ShowInTaskbar = false, ShowActivated = false };
            window.Closed += (_, _) => closed = true;
            // Never call Show() — matches MainWindow.ShowHidden() when DeferLocalWebView is active.
            window.Close();
            return closed;
        });

        Assert.True(closedRaised);
    }

    /// <summary>What MainWindow does for a --no-window session: the page starts off-screen when a remote browser is waiting for it.</summary>
    [Fact]
    public async Task A_waiting_remote_browser_raises_LocalPageNeeded_and_starts_WebView2()
    {
        await using var server = await RemoteWebViewServer.StartAsync(new RemoteWebViewServerOptions());
        TrustedServerCertificates.Add(server.CertificateHash);
        var ready = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var initializing = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var services = new ServiceCollection();
        services.AddRemoteWpfBlazorWebView();
        using var provider = services.BuildServiceProvider();
        var sessionId = Guid.NewGuid();
        BlazorWebView? view = null;
        Window? window = null;
        try
        {
            view = await OnStaAsync(() =>
            {
                var bwv = new BlazorWebView
                {
                    Services = provider,
                    ServerUri = server.BaseUri,
                    Id = sessionId,
                    EnableMirrors = true,
                    DeferLocalWebView = true,
                };
                window = new Window
                {
                    Width = 100,
                    Height = 100,
                    Left = -32000,
                    Top = -32000,
                    ShowInTaskbar = false,
                    ShowActivated = false,
                    WindowStartupLocation = WindowStartupLocation.Manual,
                    Content = bwv,
                };
                bwv.BlazorWebViewInitializing += (_, _) => initializing.TrySetResult();
                bwv.ReadyToConnect += (_, _) => ready.TrySetResult();
                bwv.LocalPageNeeded += (_, _) => window.Show();
                bwv.HostPage = @"wwwroot\index.html";
                return bwv;
            });
            await ready.Task.WaitAsync(TimeSpan.FromSeconds(20));
            Assert.False(initializing.Task.IsCompleted);

            using var http = new System.Net.Http.HttpClient(server.CreateHttpHandler()) { BaseAddress = server.BaseUri };
            var mirror = http.GetAsync($"mirror/{sessionId}");

            await initializing.Task.WaitAsync(TimeSpan.FromSeconds(20));
            Assert.False(await OnStaAsync(() => view.IsLocalWebViewDeferred));
            using var _ = await mirror;
        }
        finally
        {
            if (window is not null)
                await OnStaAsync(() => { window.Content = null; window.Close(); });
            if (view is not null)
                await OnStaAsync(async () => await view.DisposeAsync());
            TrustedServerCertificates.Remove(server.CertificateHash);
        }
    }

    [Fact]
    public async Task Deferred_remote_BlazorWebView_connects_and_answers_AppMessages_without_initializing_WebView2()
    {
        await using var server = await RemoteWebViewServer.StartAsync(new RemoteWebViewServerOptions());
        TrustedServerCertificates.Add(server.CertificateHash);
        try
        {
            var readyTcs = new TaskCompletionSource<ReadyToConnectEventArgs>(TaskCreationOptions.RunContinuationsAsynchronously);
            var initializingCalls = 0;
            var sessionId = Guid.NewGuid();

            var services = new ServiceCollection();
            services.AddRemoteWpfBlazorWebView();
            using var provider = services.BuildServiceProvider();

            BlazorWebView? view = null;
            try
            {
                view = await OnStaAsync(() =>
                {
                    var bwv = new BlazorWebView
                    {
                        Services = provider,
                        ServerUri = server.BaseUri,
                        Id = sessionId,
                        EnableMirrors = true,
                        DeferLocalWebView = true,
                    };
                    bwv.BlazorWebViewInitializing += (_, _) => Interlocked.Increment(ref initializingCalls);
                    bwv.ReadyToConnect += (_, e) =>
                    {
                        // Mimic [RemoteBlazor(ShareControl = true)] queueing the owner URL while deferred.
                        bwv.NavigateToUrl(new Uri($"{e.Url}app/{e.Id}?role=owner&control=remote"));
                        readyTcs.TrySetResult(e);
                    };
                    bwv.AppMessages.Handle("ping@1", (_, _) => Task.FromResult("\"pong\""));
                    // Note: never added to a Window, never calls OnApplyTemplate -> WebView stays null.
                    bwv.HostPage = @"wwwroot\index.html";
                    return bwv;
                });

                var ready = await readyTcs.Task.WaitAsync(TimeSpan.FromSeconds(20));
                Assert.Equal(sessionId, ready.Id);

                var state = await OnStaAsync(() => (
                    HasWebView: view.WebView is not null,
                    IsDeferred: view.IsLocalWebViewDeferred,
                    IsInitialized: view.IsLocalWebViewInitialized));

                Assert.False(state.HasWebView);
                Assert.True(state.IsDeferred);
                Assert.False(state.IsInitialized);
                Assert.Equal(0, Volatile.Read(ref initializingCalls));

                // Verify typed AppMessages work end-to-end over gRPC with zero local WebView2 initialized.
                // (AppMessageIPC is generated in both PeakSWC.RemoteWebView and PeakSWC.RemoteWebViewService.Lib,
                // so resolve the client type explicitly from PeakSWC.RemoteWebView.)
                using var channel = GrpcChannel.ForAddress(server.BaseUri, new GrpcChannelOptions { HttpHandler = server.CreateHttpHandler() });
                var asm = typeof(RemoteWebView).Assembly;
                var clientType = asm.GetType("PeakSWC.RemoteWebView.AppMessageIPC+AppMessageIPCClient", throwOnError: true)!;
                var reqType = asm.GetType("PeakSWC.RemoteWebView.AppMessageRequest", throwOnError: true)!;
                dynamic client = Activator.CreateInstance(clientType, channel)!;
                dynamic req = Activator.CreateInstance(reqType)!;
                req.Id = sessionId.ToString();
                req.Name = "ping@1";
                req.Payload = "";
                req.TimeoutMs = 10_000u;
                dynamic reply = await client.SendAsync(req);
                Assert.True((bool)reply.Ok, (string)reply.Message);
                Assert.Equal("\"pong\"", (string)reply.Payload);

                // Now show the control in a hidden-positioned WPF Window WITHOUT calling EnsureLocalWebViewAsync():
                // becoming visible must automatically trigger local WebView2 initialization.
                var initializingTcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                Window? hostWindow = null;
                try
                {
                    await OnStaAsync(() =>
                    {
                        view.BlazorWebViewInitializing += (_, _) => initializingTcs.TrySetResult();
                        hostWindow = new Window
                        {
                            Width = 100,
                            Height = 100,
                            Left = -32000,
                            Top = -32000,
                            ShowInTaskbar = false,
                            ShowActivated = false,
                            WindowStartupLocation = WindowStartupLocation.Manual,
                            Content = view,
                        };
                        hostWindow.Show();
                    });

                    await initializingTcs.Task.WaitAsync(TimeSpan.FromSeconds(10));
                    var afterShow = await OnStaAsync(() => (
                        HasWebView: view.WebView is not null,
                        IsDeferred: view.IsLocalWebViewDeferred));
                    Assert.True(afterShow.HasWebView);
                    Assert.False(afterShow.IsDeferred);
                }
                finally
                {
                    if (hostWindow is not null)
                    {
                        await OnStaAsync(() => { hostWindow.Content = null; hostWindow.Close(); });
                    }
                }
            }
            finally
            {
                if (view is not null)
                {
                    await OnStaAsync(async () => await view.DisposeAsync());
                }
            }
        }
        finally
        {
            TrustedServerCertificates.Remove(server.CertificateHash);
        }
    }
}
