using Bunit;
using Microsoft.AspNetCore.Components;

namespace RemotePCDiagnostics.Tests;

/// <summary>
/// Clicks on a page that may be redrawing because of work in the background. <c>cut.Find(x).Click()</c> fails when the element isn't drawn
/// yet, or when a redraw between the two replaces the button's handler.
/// </summary>
internal static class PageClicks
{
    private static readonly TimeSpan Wait = TimeSpan.FromSeconds(5);

    /// <summary>Waits for the element, then finds and clicks it in one go.</summary>
    public static void Press<T>(this IRenderedComponent<T> cut, string selector) where T : IComponent
    {
        cut.WaitForElement(selector, Wait);
        cut.InvokeAsync(() => cut.Find(selector).Click()).GetAwaiter().GetResult();
    }

    /// <summary>As <see cref="Press"/>; the task finishes when the page's own click code has.</summary>
    public static Task PressAsync<T>(this IRenderedComponent<T> cut, string selector) where T : IComponent
    {
        cut.WaitForElement(selector, Wait);
        return cut.InvokeAsync(() => cut.Find(selector).ClickAsync(new()));
    }

    /// <summary>Waits for a box or list, then finds it and gives it a value in one go.</summary>
    public static void Set<T, TValue>(this IRenderedComponent<T> cut, string selector, TValue value) where T : IComponent
    {
        cut.WaitForElement(selector, Wait);
        cut.InvokeAsync(() => cut.Find(selector).Change(value)).GetAwaiter().GetResult();
    }

    /// <summary>Waits for a text box, then finds it and types into it in one go.</summary>
    public static void TypeInto<T, TValue>(this IRenderedComponent<T> cut, string selector, TValue value) where T : IComponent
    {
        cut.WaitForElement(selector, Wait);
        cut.InvokeAsync(() => cut.Find(selector).Input(value)).GetAwaiter().GetResult();
    }
}
