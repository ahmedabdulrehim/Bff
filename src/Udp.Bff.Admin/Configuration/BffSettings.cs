
namespace Udp.Bff.Admin.Configuration;

// Bound and validated once, before the host is built (BffSettingsLoader).
public sealed class BffSettings
{
    public required EntraIdSettings EntraId { get; init; }
    public required AuthenticationSettings Authentication { get; init; }
    public required SessionSettings Session { get; init; }
    public required RedisSettings Redis { get; init; }
}

// The BFF's own app registration in the workforce tenant (SDD-UDP-IAMAUTH 2.2).
public sealed class EntraIdSettings
{
    public const string SectionName = "EntraId";

    public string Instance { get; set; } = "https://login.microsoftonline.com/";
    public string TenantId { get; set; } = "";
    public string ClientId { get; set; } = "";
    public ClientCredentialSettings ClientCredential { get; set; } = new();
    public string CallbackPath { get; set; } = "/signin-oidc";
    public string SignedOutCallbackPath { get; set; } = "/signout-callback-oidc";
    public string FrontChannelLogoutPath { get; set; } = "/signout-oidc";
    public string Scope { get; set; } = "";

    public string InstanceBase => Instance.TrimEnd('/');
    public string ExpectedIssuer => $"{InstanceBase}/{TenantId}/v2.0";
}

public enum ClientCredentialSource
{
    WorkloadIdentity,
    CertificateFromStore,
    CertificateFromPath,
}

// Client secrets are deliberately not representable (SS-IAM-FR-021, NFR-07).
public sealed class ClientCredentialSettings
{
    public string Source { get; set; } = "";
    public string? FederatedTokenFilePath { get; set; }
    public string? CertificateThumbprint { get; set; }
    public string CertificateStorePath { get; set; } = "CurrentUser/My";
    public string? CertificatePath { get; set; }
    public string? CertificatePassword { get; set; }

    internal ClientCredentialSource? ParsedSource =>
        Enum.TryParse<ClientCredentialSource>(Source, ignoreCase: true, out var source)
        && Enum.IsDefined(source)
            ? source
            : null;
}

public sealed class AuthenticationSettings
{
    public const string SectionName = "Authentication";

    // May be false only in Development.
    public bool RequireHttpsMetadata { get; set; } = true;
}

public sealed class SessionSettings
{
    public const string SectionName = "Session";

    public string CookieName { get; set; } = "__Host-udp-admin";
    public int IdleTimeoutMinutes { get; set; } = 30;
    public int AbsoluteTimeoutMinutes { get; set; } = 480;
    public int RevalidationIntervalMinutes { get; set; } = 15;

    public TimeSpan IdleTimeout => TimeSpan.FromMinutes(IdleTimeoutMinutes);
    public TimeSpan AbsoluteTimeout => TimeSpan.FromMinutes(AbsoluteTimeoutMinutes);
    public TimeSpan RevalidationInterval => TimeSpan.FromMinutes(RevalidationIntervalMinutes);
}

public sealed class RedisSettings
{
    public const string SectionName = "Redis";

    public string ConnectionString { get; set; } = "";
    public string InstanceName { get; set; } = "udp-bff-admin:";
}
