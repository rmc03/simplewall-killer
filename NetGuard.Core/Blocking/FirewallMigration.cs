using System.Runtime.Versioning;

namespace NetGuard.Core.Blocking;

/// <summary>
/// Migración única (Fase C.2): traslada las reglas de bloqueo creadas con la
/// API COM del Firewall de Windows ("NetGuard_Block_...") a filtros WFP y
/// elimina las reglas COM originales, para no dejar dos mecanismos en paralelo.
/// </summary>
[SupportedOSPlatform("windows")]
public static class FirewallMigration
{
    /// <summary>
    /// Migra las reglas COM a WFP. Devuelve la cantidad de apps migradas.
    /// Es tolerante a fallos por app (una app que falle no aborta el resto).
    /// </summary>
    public static int MigrateComRulesToWfp(WfpFirewallManager wfp)
    {
        var com = new FirewallRuleManager();

        IReadOnlySet<string> blocked;
        try
        {
            blocked = com.GetAllBlockedExecutables();
        }
        catch
        {
            return 0; // Sin acceso a la política COM: nada que migrar.
        }

        int migrated = 0;
        foreach (var exe in blocked)
        {
            try
            {
                wfp.BlockApplication(exe);
                com.UnblockApplication(exe);
                migrated++;
            }
            catch
            {
                // App inexistente o fallo puntual: continuar con las demás.
            }
        }

        return migrated;
    }
}
