namespace TechnitiumRPZ.Definitions;

public record Zone (
    string name,
    string[]? primaries,
    string? source,
    bool enabled = true
);