namespace NetGuard.Core.Blocking;

/// <summary>
/// Contrato de bloqueo por aplicación (por ruta de ejecutable).
/// Lo consume <see cref="NetGuard.Core.AppMonitorCoordinator"/>.
/// Implementaciones: <see cref="FirewallRuleManager"/> (COM, legacy) y
/// <see cref="WfpFirewallManager"/> (WFP, actual).
/// </summary>
public interface IFirewallManager
{
    /// <summary>Bloquea el tráfico saliente de la aplicación indicada.</summary>
    void BlockApplication(string executablePath);

    /// <summary>Quita el bloqueo de la aplicación indicada.</summary>
    void UnblockApplication(string executablePath);

    /// <summary>Indica si la aplicación está actualmente bloqueada.</summary>
    bool IsBlocked(string executablePath);

    /// <summary>Devuelve todas las rutas de ejecutable bloqueadas.</summary>
    IReadOnlySet<string> GetAllBlockedExecutables();
}
