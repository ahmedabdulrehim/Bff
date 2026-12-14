
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using Udp.Bff.Admin.Configuration;

namespace Udp.Bff.Admin.Tests.Configuration;

public sealed class ClientCredentialTests
{
    [Fact]
    public void Workload_identity_is_accepted_with_token_file_path()
    {
        var settings = Load(new Dictionary<string, string?>
        {
            ["EntraId:ClientCredential:Source"] = "WorkloadIdentity",
            ["EntraId:ClientCredential:FederatedTokenFilePath"] = "test-token.jwt"
        });

        Assert.Equal(
            "WorkloadIdentity",
            settings.EntraId.ClientCredential.Source);
    }

    [Fact]
    public void Client_secret_is_rejected()
    {
        var exception = Assert.Throws<OptionsValidationException>(() =>
            Load(new Dictionary<string, string?>
            {
                ["EntraId:ClientCredential:Source"] = "ClientSecret"
            }));

        Assert.Contains(exception.Failures, failure =>
            failure.Contains("ClientSecret", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("")]
    [InlineData("Unknown")]
    public void Invalid_credential_source_is_rejected(string source)
    {
        var exception = Assert.Throws<OptionsValidationException>(() =>
            Load(new Dictionary<string, string?>
            {
                ["EntraId:ClientCredential:Source"] = source
            }));

        Assert.Contains(exception.Failures, failure =>
            failure.Contains("ClientCredential:Source", StringComparison.Ordinal));
    }

    [Fact]
    public void Workload_identity_requires_token_file_configuration()
    {
        var exception = Assert.Throws<OptionsValidationException>(() =>
            Load(new Dictionary<string, string?>
            {
                ["EntraId:ClientCredential:Source"] = "WorkloadIdentity",
                ["EntraId:ClientCredential:FederatedTokenFilePath"] = ""
            }));

        Assert.Contains(exception.Failures, failure =>
            failure.Contains("AZURE_FEDERATED_TOKEN_FILE", StringComparison.Ordinal));
    }

    [Fact]
    public void Certificate_from_store_requires_thumbprint()
    {
        var exception = Assert.Throws<OptionsValidationException>(() =>
            Load(new Dictionary<string, string?>
            {
                ["EntraId:ClientCredential:Source"] = "CertificateFromStore",
                ["EntraId:ClientCredential:CertificateThumbprint"] = ""
            }));

        Assert.Contains(exception.Failures, failure =>
            failure.Contains("CertificateThumbprint", StringComparison.Ordinal));
    }

    [Fact]
    public void Certificate_from_path_requires_existing_file()
    {
        var exception = Assert.Throws<OptionsValidationException>(() =>
            Load(new Dictionary<string, string?>
            {
                ["EntraId:ClientCredential:Source"] = "CertificateFromPath",
                ["EntraId:ClientCredential:CertificatePath"] = "missing-test-certificate.pfx"
            }));

        Assert.Contains(exception.Failures, failure =>
            failure.Contains("CertificatePath", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("CertificateFromStore")]
    [InlineData("CertificateFromPath")]
    public void Certificates_are_rejected_in_production(string source)
    {
        var exception = Assert.Throws<OptionsValidationException>(() =>
            Load(
                new Dictionary<string, string?>
                {
                    ["EntraId:ClientCredential:Source"] = source,
                    ["EntraId:ClientCredential:CertificateThumbprint"] = "AB12",
                    ["EntraId:ClientCredential:CertificatePath"] = "test.pfx"
                },
                "Production"));

        Assert.Contains(exception.Failures, failure =>
            failure.Contains("not allowed in Production", StringComparison.Ordinal));
    }

    [Fact]
    public void Client_secret_value_is_not_echoed_in_validation_error()
    {
        const string secret = "super-sensitive-test-secret";

        var exception = Assert.Throws<OptionsValidationException>(() =>
            Load(new Dictionary<string, string?>
            {
                ["EntraId:ClientCredential:Source"] = "ClientSecret",
                ["EntraId:ClientCredential:ClientSecret"] = secret
            }));

        Assert.DoesNotContain(secret, exception.Message);
    }

    private static BffSettings Load(
        Dictionary<string, string?> overrides,
        string environment = "Test")
    {
        var values = new Dictionary<string, string?>
        {
            ["EntraId:Instance"] = "https://login.microsoftonline.com/",
            ["EntraId:TenantId"] = "11111111-1111-1111-1111-111111111111",
            ["EntraId:ClientId"] = "22222222-2222-2222-2222-222222222222",
            ["EntraId:Scope"] = "api://22222222-2222-2222-2222-222222222222/access_as_user",
            ["Redis:ConnectionString"] = "localhost:6379",
            ["EntraId:ClientCredential:Source"] = "WorkloadIdentity",
            ["EntraId:ClientCredential:FederatedTokenFilePath"] = "test-token.jwt"
        };

        foreach (var (key, value) in overrides)
        {
            values[key] = value;
        }

        var configuration = new ConfigurationBuilder()
            .AddInMemoryCollection(values)
            .Build();

        return BffSettingsLoader.LoadAndValidate(
            configuration,
            new TestEnvironment { EnvironmentName = environment });
    }

    private sealed class TestEnvironment : IHostEnvironment
    {
        public string EnvironmentName { get; set; } = "";
        public string ApplicationName { get; set; } = "Udp.Bff.Admin";
        public string ContentRootPath { get; set; } = AppContext.BaseDirectory;
        public Microsoft.Extensions.FileProviders.IFileProvider ContentRootFileProvider { get; set; } = null!;
    }
}
