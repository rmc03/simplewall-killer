using System.ComponentModel;
using System.Runtime.CompilerServices;

namespace NetGuard.Core.Discovery;

public sealed class AppInfo : INotifyPropertyChanged
{
    private string? _executablePath;
    private string? _displayName;
    private bool _isBlocked;
    private long _bytesSentTotal;
    private long _bytesReceivedTotal;
    private long _bytesSentPerSec;
    private long _bytesReceivedPerSec;
    private AppState _state = AppState.Allowed;
    private DateTime _firstSeenUtc = DateTime.UtcNow;

    /// <summary>
    /// All PIDs currently associated with this executable path.
    /// Multiple processes of the same app share one AppInfo.
    /// </summary>
    public HashSet<int> ProcessIds { get; } = new();

    /// <summary>
    /// Convenience accessor — returns the first PID (or 0 if none active).
    /// </summary>
    public int ProcessId => ProcessIds.Count > 0 ? ProcessIds.First() : 0;

    public string? ExecutablePath
    {
        get => _executablePath;
        set => SetField(ref _executablePath, value);
    }

    public string? DisplayName
    {
        get => _displayName;
        set => SetField(ref _displayName, value);
    }

    public bool IsBlocked
    {
        get => _isBlocked;
        set => SetField(ref _isBlocked, value);
    }

    public AppState State
    {
        get => _state;
        set => SetField(ref _state, value);
    }

    public DateTime FirstSeenUtc
    {
        get => _firstSeenUtc;
        set => SetField(ref _firstSeenUtc, value);
    }

    public long BytesSentTotal
    {
        get => _bytesSentTotal;
        set => SetField(ref _bytesSentTotal, value);
    }

    public long BytesReceivedTotal
    {
        get => _bytesReceivedTotal;
        set => SetField(ref _bytesReceivedTotal, value);
    }

    public long BytesSentPerSec
    {
        get => _bytesSentPerSec;
        set => SetField(ref _bytesSentPerSec, value);
    }

    public long BytesReceivedPerSec
    {
        get => _bytesReceivedPerSec;
        set => SetField(ref _bytesReceivedPerSec, value);
    }

    public event PropertyChangedEventHandler? PropertyChanged;

    private void OnPropertyChanged([CallerMemberName] string? propertyName = null)
    {
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(propertyName));
    }

    private bool SetField<T>(ref T field, T value, [CallerMemberName] string? propertyName = null)
    {
        if (EqualityComparer<T>.Default.Equals(field, value))
        {
            return false;
        }

        field = value;
        OnPropertyChanged(propertyName);
        return true;
    }
}
