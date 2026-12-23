using System.Security.Cryptography;
using System.Text;
using Google.Protobuf;

namespace RemotePCDiagnostics.Agent.Grpc.Operations;

/// <summary>
/// Produces deterministic SHA-256 request hashes used to enforce <c>operation_id</c> idempotency.
/// Same ID + same hash joins or returns the stored outcome; same ID + different hash is rejected as <c>ALREADY_EXISTS</c>.
/// </summary>
public static class OperationRequestHash
{
    public static string Compute(IMessage request)
    {
        ArgumentNullException.ThrowIfNull(request);
        var bytes = request.ToByteArray();
        return Compute(request.Descriptor.FullName, bytes);
    }

    public static string Compute(string rpcName, ReadOnlySpan<byte> payload)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(rpcName);
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        var nameBytes = Encoding.UTF8.GetBytes(rpcName);
        hash.AppendData(nameBytes);
        hash.AppendData(payload);
        return Convert.ToHexStringLower(hash.GetHashAndReset());
    }
}
