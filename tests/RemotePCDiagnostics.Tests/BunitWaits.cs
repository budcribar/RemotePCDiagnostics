using Bunit;
using Microsoft.AspNetCore.Components;

namespace RemotePCDiagnostics.Tests;

/// <summary>bUnit waits with room for a busy CI runner: the default 1 s timed out now and then on page tests whose checks start on
/// background threads, while the same tests pass in a few milliseconds on a quiet machine.</summary>
internal static class BunitWaits
{
    public static readonly TimeSpan Long = TimeSpan.FromSeconds(10);

    public static void WaitLong<TComponent>(this IRenderedComponent<TComponent> cut, Action assertion, TimeSpan? timeout = null)
        where TComponent : IComponent => cut.WaitForAssertion(assertion, timeout ?? Long);
}
