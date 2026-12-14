
using Udp.Bff.Admin.Configuration;

var builder = WebApplication.CreateBuilder(args);

// Validate required BFF settings before the application starts.
var settings = BffSettingsLoader.LoadAndValidate(
    builder.Configuration,
    builder.Environment);

var app = builder.Build();

app.MapGet("/", () => "Hello World!");

app.Run();

// Entry point for WebApplicationFactory tests.
public partial class Program;
