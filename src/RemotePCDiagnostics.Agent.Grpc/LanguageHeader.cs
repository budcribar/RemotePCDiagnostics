namespace RemotePCDiagnostics.Agent.Grpc;

/// <summary>
/// gRPC metadata header carrying the caller app's active language code (for example <c>en-US</c>, <c>de</c>, <c>pt-BR</c>, <c>zh-Hans</c>).
/// </summary>
public static class LanguageHeader
{
    public const string Name = "x-rpcd-lang";
}
