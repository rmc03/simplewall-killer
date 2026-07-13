using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace NetGuard.Core.Blocking;

[SupportedOSPlatform("windows")]
public sealed class FirewallRuleManager : IFirewallManager
{
    private const string RulePrefix = "NetGuard_Block_";

    private static readonly Guid FwPolicy2Clsid = new("E2B3C97F-6AE1-41AC-817A-F6F92166D7DD");
    private static readonly Guid FwRuleClsid = new("2C5BC43E-3369-4C33-AB0C-BE9469677AF4");

    private dynamic GetPolicy()
    {
        try
        {
            return Activator.CreateInstance(Type.GetTypeFromCLSID(FwPolicy2Clsid)!)!;
        }
        catch (COMException ex)
        {
            throw new NetGuardException("No se pudo obtener la politica del Firewall de Windows", ex);
        }
    }

    private dynamic CreateRule()
    {
        try
        {
            return Activator.CreateInstance(Type.GetTypeFromCLSID(FwRuleClsid)!)!;
        }
        catch (COMException ex)
        {
            throw new NetGuardException("No se pudo crear la regla de Firewall", ex);
        }
    }

    public void BlockApplication(string executablePath)
    {
        if (!File.Exists(executablePath))
        {
            throw new ArgumentException($"El archivo no existe: {executablePath}", nameof(executablePath));
        }

        var ruleName = RulePrefix + Path.GetFileNameWithoutExtension(executablePath);

        try
        {
            dynamic policy = GetPolicy();

            foreach (dynamic existing in policy.Rules)
            {
                if (string.Equals((string)existing.Name, ruleName, StringComparison.OrdinalIgnoreCase))
                {
                    existing.Enabled = true;
                    return;
                }
            }

            dynamic rule = CreateRule();
            rule.Name = ruleName;
            rule.ApplicationName = executablePath;
            rule.Direction = 2;            // NET_FW_RULE_DIR_OUT
            rule.Action = 0;               // NET_FW_ACTION_BLOCK
            rule.Enabled = true;
            rule.Profiles = 2147483647;    // NET_FW_PROFILE2_ALL

            policy.Rules.Add(rule);
        }
        catch (COMException ex)
        {
            throw new NetGuardException($"Error al bloquear '{executablePath}' en el Firewall", ex);
        }
    }

    public void UnblockApplication(string executablePath)
    {
        if (!File.Exists(executablePath))
        {
            throw new ArgumentException($"El archivo no existe: {executablePath}", nameof(executablePath));
        }

        var ruleName = RulePrefix + Path.GetFileNameWithoutExtension(executablePath);

        try
        {
            dynamic policy = GetPolicy();

            foreach (dynamic existing in policy.Rules)
            {
                if (string.Equals((string)existing.Name, ruleName, StringComparison.OrdinalIgnoreCase))
                {
                    policy.Rules.Remove(ruleName);
                    return;
                }
            }
        }
        catch (COMException ex)
        {
            throw new NetGuardException($"Error al desbloquear '{executablePath}' en el Firewall", ex);
        }
    }

    public bool IsBlocked(string executablePath)
    {
        if (!File.Exists(executablePath))
        {
            return false;
        }

        var ruleName = RulePrefix + Path.GetFileNameWithoutExtension(executablePath);

        try
        {
            dynamic policy = GetPolicy();

            foreach (dynamic existing in policy.Rules)
            {
                if (string.Equals((string)existing.Name, ruleName, StringComparison.OrdinalIgnoreCase))
                {
                    return (bool)existing.Enabled;
                }
            }
        }
        catch (COMException ex)
        {
            throw new NetGuardException($"Error al consultar el estado de '{executablePath}'", ex);
        }

        return false;
    }

    public IReadOnlySet<string> GetAllBlockedExecutables()
    {
        var result = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        try
        {
            dynamic policy = GetPolicy();

            foreach (dynamic existing in policy.Rules)
            {
                var name = (string)existing.Name;
                if (name != null && name.StartsWith(RulePrefix, StringComparison.OrdinalIgnoreCase))
                {
                    var app = (string)existing.ApplicationName;
                    if (!string.IsNullOrEmpty(app))
                    {
                        result.Add(app);
                    }
                }
            }
        }
        catch (COMException ex)
        {
            throw new NetGuardException("Error al enumerar las reglas bloqueadas", ex);
        }

        return result;
    }
}
