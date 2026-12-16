using Bunit;
using Microsoft.AspNetCore.Components;

namespace RemotePCDiagnostics.Tests;

/// <summary>
/// Clicks on a page that may be redrawing because of work in the background. <c>cut.Find(x).Click()</c> fails when the element isn't drawn
/// yet, or when a redraw between the two replaces the button's handler.
/// </summary>
internal static class PageClicks
{
    /// <summary>Waits for the element, then finds and clicks it in one go.</summary>
    public static void Press<T>(this IRenderedComponent<T> cut, string selector) where T : IComponent
    {
        cut.WaitForElement(selector, TimeSpan.FromSeconds(5));
        cut.InvokeAsync(() => cut.Find(selector).Click()).GetAwaiter().GetResult();
    }
}
