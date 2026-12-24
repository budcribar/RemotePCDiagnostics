using RemotePCDiagnostics.Agent.Grpc.Client;
using RemotePCDiagnostics.Core.Session;

namespace RemotePCDiagnostics.Agent.Grpc.Client.Tests;

public sealed class ServiceEndpointCheckTests
{
    private const string System = ServiceEndpointCheck.LocalSystemSidValue, Admins = ServiceEndpointCheck.BuiltinAdministratorsSidValue;
    private const string User = "S-1-5-21-1000-2000-3000-1001";

    [Theory]
    [InlineData(System, 4200u, 4200u, null, true)]
    [InlineData(Admins, 4200u, 4200u, null, true)]
    [InlineData(System, 4200u, null, System, true)]
    [InlineData(User, 4200u, 4200u, System, false)]
    [InlineData(null, 4200u, 4200u, System, false)]
    [InlineData(System, null, 4200u, null, false)]
    [InlineData(System, 0u, 4200u, null, false)]
    [InlineData(Admins, 9999u, 4200u, User, false)]
    [InlineData(System, 9999u, 4200u, null, false)]
    public void The_service_endpoint_is_used_only_when_the_service_serves_it(string? owner, uint? server, uint? service, string? serverUser, bool allowed) =>
        Assert.Equal(allowed, ServiceEndpointCheck.VerifyPipeServerIdentity(ElevationService.ServiceAdminPipeName, owner, server, service, serverUser) is null);
}
