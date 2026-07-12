namespace NetGuard.Core;

public sealed class NetGuardException : Exception
{
    public NetGuardException()
    {
    }

    public NetGuardException(string message) : base(message)
    {
    }

    public NetGuardException(string message, Exception innerException) : base(message, innerException)
    {
    }
}
