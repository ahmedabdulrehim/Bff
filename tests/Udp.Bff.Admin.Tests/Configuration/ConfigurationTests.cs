
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using Udp.Bff.Admin.Configuration;

namespace Udp.Bff.Admin.Tests.Configuration;

public sealed class ConfigurationTests
{
    [Fact]
    public void Valid_configuration_is_accepted()
    {
        var settings = BffSettingsLoader.LoadAndValidate(
            Build(),
            Env("Test"));

        Assert.Equal(
            "https://login.microsoftonline.com/11111111-1111-1111-1111-111111111111/v2.0",
            settings.EntraId.ExpectedIssuer);

        Assert.Equal(30, settings.Session.IdleTimeoutMinutes);
        Assert.Equal(480, settings.Session.AbsoluteTimeoutMinutes);
        Assert.Equal(15, settings.Session.RevalidationIntervalMinutes);
        Assert.Equal("__Host-udp-admin", settings.Session.CookieName);
    }

    [Theory]
    [InlineData("EntraId:TenantId", "", "TenantId")]
    [InlineData("EntraId:TenantId", "common", "TenantId")]
    [InlineData("EntraId:TenantId", "organizations", "TenantId")]
    [InlineData("EntraId:ClientId", "", "ClientId")]
    [InlineData("EntraId:Scope", "", "Scope")]
    [InlineData("EntraId:Scope", "api://{bff-app-id}/access_as_user", "Scope")]
    [InlineData("EntraId:Scope", "https://graph.microsoft.com/.default", "Scope")]
    [InlineData("EntraId:Instance", "http://login.microsoftonline.com/", "Instance")]
    [InlineData("EntraId:CallbackPath", "https://evil.example/signin-oidc", "CallbackPath")]
    [InlineData("Authentication:RequireHttpsMetadata", "false", "RequireHttpsMetadata")]
    [InlineData("Session:CookieName", "udp-admin", "__Host-")]
    [InlineData("Session:AbsoluteTimeoutMinutes", "10", "AbsoluteTimeoutMinutes")]
    [InlineData("Session:RevalidationIntervalMinutes", "60", "RevalidationIntervalMinutes")]
    [InlineData("Redis:ConnectionString", "", "Redis:ConnectionString")]
    public void Invalid_configuration_stops_startup(
        string key,
        string value,
        string expectedMessagePart)
    {
        var exception = Assert.Throws<OptionsValidationException>(() =>
            BffSettingsLoader.LoadAndValidate(
                Build(new Dictionary<string, string?> { [key] = value }),
                Env("Test")));

        Assert.Contains(
            exception.Failures,
            failure => failure.Contains(
                expectedMessagePart,
                StringComparison.Ordinal));
    }

    [Fact]
    public void RequireHttpsMetadata_false_is_allowed_only_in_Development()
    {
        var configuration = Build(new Dictionary<string, string?>
        {
            ["EntraId:ClientCredential:Source"] = "WorkloadIdentity",
["EntraId:ClientCredential:FederatedTokenFilePath"] = "test-token.jwt",
            ["Authentication:RequireHttpsMetadata"] = "false"
        });

        Assert.False(
            BffSettingsLoader.LoadAndValidate(
                configuration,
                Env("Development")).Authentication.RequireHttpsMetadata);

        Assert.Throws<OptionsValidationException>(() =>
            BffSettingsLoader.LoadAndValidate(
                configuration,
                Env("Production")));
    }

    private static IConfiguration Build(
        Dictionary<string, string?>? overrides = null)
    {
        var values = new Dictionary<string, string?>
        {
            ["EntraId:Instance"] = "https://login.microsoftonline.com/",
            ["EntraId:TenantId"] = "11111111-1111-1111-1111-111111111111",
            ["EntraId:ClientId"] = "22222222-2222-2222-2222-222222222222",
            ["EntraId:Scope"] = "api://22222222-2222-2222-2222-222222222222/access_as_user",
            ["EntraId:ClientCredential:Source"] = "WorkloadIdentity",
            ["EntraId:ClientCredential:FederatedTokenFilePath"] = "test-token.jwt",
            ["Redis:ConnectionString"] = "localhost:6379"
        };

        foreach (var (key, value) in overrides ?? [])
        {
            values[key] = value;
        }

        return new ConfigurationBuilder()
            .AddInMemoryCollection(values)
            .Build();
    }

    private static IHostEnvironment Env(string name) =>
        new TestEnvironment { EnvironmentName = name };

    private sealed class TestEnvironment : IHostEnvironment
    {
        public string EnvironmentName { get; set; } = "";
        public string ApplicationName { get; set; } = "Udp.Bff.Admin";
        public string ContentRootPath { get; set; } = AppContext.BaseDirectory;
        public Microsoft.Extensions.FileProviders.IFileProvider ContentRootFileProvider { get; set; } = null!;
    }
}
