namespace NetGuard.Core.Monitoring;

public sealed class ProcessNetworkStats
{
    private long _bytesSentTotal;
    private long _bytesReceivedTotal;
    private long _bytesSentDelta;
    private long _bytesReceivedDelta;

    public int ProcessId { get; init; }
    public long BytesSentTotal { get => _bytesSentTotal; set => _bytesSentTotal = value; }
    public long BytesReceivedTotal { get => _bytesReceivedTotal; set => _bytesReceivedTotal = value; }
    public long BytesSentDelta { get => _bytesSentDelta; set => _bytesSentDelta = value; }
    public long BytesReceivedDelta { get => _bytesReceivedDelta; set => _bytesReceivedDelta = value; }

    public void AddSent(long size)
    {
        Interlocked.Add(ref _bytesSentTotal, size);
        Interlocked.Add(ref _bytesSentDelta, size);
    }

    public void AddRecv(long size)
    {
        Interlocked.Add(ref _bytesReceivedTotal, size);
        Interlocked.Add(ref _bytesReceivedDelta, size);
    }

    public long ExchangeSentDelta() => Interlocked.Exchange(ref _bytesSentDelta, 0);
    public long ExchangeReceivedDelta() => Interlocked.Exchange(ref _bytesReceivedDelta, 0);
}
