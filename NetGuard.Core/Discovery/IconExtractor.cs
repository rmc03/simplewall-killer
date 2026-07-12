using System.Drawing;

namespace NetGuard.Core.Discovery;

public static class IconExtractor
{
    public static Icon? GetIcon(string executablePath)
    {
        try
        {
            return Icon.ExtractAssociatedIcon(executablePath);
        }
        catch (System.ComponentModel.Win32Exception)
        {
            return null;
        }
        catch (ArgumentException)
        {
            return null;
        }
    }
}
