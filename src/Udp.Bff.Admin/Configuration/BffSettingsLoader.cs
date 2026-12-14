
using System.Text.RegularExpressions;
using Microsoft.Extensions.Options;

namespace Udp.Bff.Admin.Configuration;

public static partial class BffSettingsLoader
{
    public const string FederatedTokenFileVariable = "AZURE_FEDERATED_TOKEN_FILE";
    public static BffSettings LoadAndValidate(
        IConfiguration configuration,
        IHostEnvironment environment)
    {
        var settings = new BffSettings
        {
            EntraId = configuration
                .GetSection(EntraIdSettings.SectionName)
                .Get<EntraIdSettings>() ?? new EntraIdSettings(),

            Authentication = configuration
                .GetSection(AuthenticationSettings.SectionName)
                .Get<AuthenticationSettings>() ?? new AuthenticationSettings(),

            Session = configuration
                .GetSection(SessionSettings.SectionName)
                .Get<SessionSettings>() ?? new SessionSettings(),

            Redis = configuration
                .GetSection(RedisSettings.SectionName)
                .Get<RedisSettings>() ?? new RedisSettings()
        };

        var failures = Validate(settings, environment);

        if (failures.Count > 0)
        {
            throw new OptionsValidationException(
                nameof(BffSettings),
                typeof(BffSettings),
                failures);
        }

        return settings;
    }

    public static IReadOnlyList<string> Validate(
        BffSettings settings,
        IHostEnvironment environment)
    {
        var failures = new List<string>();
        var entra = settings.EntraId;
        ValidateCredential(entra.ClientCredential, environment, failures);

        if (!Uri.TryCreate(entra.Instance, UriKind.Absolute, out var instance)
            || instance.Scheme != Uri.UriSchemeHttps)
        {
            failures.Add(
                "EntraId:Instance must be an absolute https URI (for example https://login.microsoftonline.com/).");
        }





        if (!IsNonEmptyGuid(entra.TenantId))
        {
            failures.Add(
                "EntraId:TenantId must be the workforce tenant GUID; multi-tenant authorities (common, organizations) are not allowed.");
        }

        if (!IsNonEmptyGuid(entra.ClientId))
        {
            failures.Add(
                "EntraId:ClientId must be the GUID of the udp-bff-admin app registration.");
        }

        if (!ScopePattern().IsMatch(entra.Scope ?? ""))
        {
            failures.Add(
                "EntraId:Scope must be the BFF's own API scope, api://{bff-app-id}/access_as_user, with the placeholder replaced.");
        }

        foreach (var (name, value) in new[]
        {
            ("CallbackPath", entra.CallbackPath),
            ("SignedOutCallbackPath", entra.SignedOutCallbackPath),
            ("FrontChannelLogoutPath", entra.FrontChannelLogoutPath)
        })
        {
            if (string.IsNullOrWhiteSpace(value)
                || !value.StartsWith('/')
                || value.Contains("://", StringComparison.Ordinal))
            {
                failures.Add(
                    $"EntraId:{name} must be an application-relative path starting with '/'.");
            }
        }

        if (!settings.Authentication.RequireHttpsMetadata
            && !environment.IsDevelopment())
        {
            failures.Add(
                "Authentication:RequireHttpsMetadata may be false only in the Development environment.");
        }

        var session = settings.Session;

        if (string.IsNullOrWhiteSpace(session.CookieName)
            || !session.CookieName.StartsWith("__Host-", StringComparison.Ordinal))
        {
            failures.Add(
                "Session:CookieName must start with the __Host- prefix (Secure, Path=/, no Domain).");
        }

        if (session.IdleTimeoutMinutes is < 1 or > 240)
        {
            failures.Add(
                "Session:IdleTimeoutMinutes must be between 1 and 240.");
        }

        if (session.AbsoluteTimeoutMinutes < session.IdleTimeoutMinutes
            || session.AbsoluteTimeoutMinutes > 24 * 60)
        {
            failures.Add(
                "Session:AbsoluteTimeoutMinutes must be at least the idle timeout and at most 1440.");
        }

        if (session.RevalidationIntervalMinutes is < 1 or > 15)
        {
            failures.Add(
                "Session:RevalidationIntervalMinutes must be between 1 and 15 (SDD-UDP-IAMAUTH 3.3: at most 15 minutes).");
        }

        if (string.IsNullOrWhiteSpace(settings.Redis.ConnectionString))
        {
            failures.Add(
                "Redis:ConnectionString is required: sessions and token caches are kept only in the distributed store.");
        }

        if (string.IsNullOrWhiteSpace(settings.Redis.InstanceName))
        {
            failures.Add(
                "Redis:InstanceName is required to isolate this application's keys.");
        }

        return failures;
    }
    private static void ValidateCredential(
    ClientCredentialSettings credential,
    IHostEnvironment environment,
    List<string> failures)
    {
        if (string.Equals(
            credential.Source,
            "ClientSecret",
            StringComparison.OrdinalIgnoreCase))
        {
            failures.Add(
                "EntraId:ClientCredential:Source 'ClientSecret' is not permitted: no client secret in any service (SS-IAM-FR-021, NFR-07). Use WorkloadIdentity, or a certificate for local development.");
            return;
        }

        switch (credential.ParsedSource)
        {
            case ClientCredentialSource.WorkloadIdentity:
                {
                    var tokenFile = string.IsNullOrWhiteSpace(
                        credential.FederatedTokenFilePath)
                        ? Environment.GetEnvironmentVariable(FederatedTokenFileVariable)
                        : credential.FederatedTokenFilePath;

                    if (string.IsNullOrWhiteSpace(tokenFile))
                    {
                        failures.Add(
                            $"EntraId:ClientCredential WorkloadIdentity needs {FederatedTokenFileVariable} (set by AKS workload identity) or FederatedTokenFilePath.");
                    }

                    break;
                }

            case ClientCredentialSource.CertificateFromStore:
                {
                    if (string.IsNullOrWhiteSpace(credential.CertificateThumbprint))
                    {
                        failures.Add(
                            "EntraId:ClientCredential:CertificateThumbprint is required for CertificateFromStore.");
                    }

                    RejectInProduction(
                        ClientCredentialSource.CertificateFromStore,
                        environment,
                        failures);

                    break;
                }

            case ClientCredentialSource.CertificateFromPath:
                {
                    if (string.IsNullOrWhiteSpace(credential.CertificatePath)
                        || !File.Exists(credential.CertificatePath))
                    {
                        failures.Add(
                            "EntraId:ClientCredential:CertificatePath must name an existing PFX file for CertificateFromPath.");
                    }

                    RejectInProduction(
                        ClientCredentialSource.CertificateFromPath,
                        environment,
                        failures);

                    break;
                }

            default:
                failures.Add(
                    "EntraId:ClientCredential:Source must be WorkloadIdentity (deployed environments), or CertificateFromStore / CertificateFromPath (local development).");
                break;
        }
    }

    private static void RejectInProduction(
        ClientCredentialSource source,
        IHostEnvironment environment,
        List<string> failures)
    {
        if (environment.IsProduction())
        {
            failures.Add(
                $"EntraId:ClientCredential:Source {source} is not allowed in Production; use WorkloadIdentity.");
        }
    }

    private static bool IsNonEmptyGuid(string? value) =>
        Guid.TryParse(value, out var guid) && guid != Guid.Empty;

    [GeneratedRegex(@"^api://[^\s{}/]+(/[^\s{}/]+)*/access_as_user$")]
    private static partial Regex ScopePattern();
}
