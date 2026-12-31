namespace TechnitiumRPZ.Definitions;

public record Zone (
    string Name,
    string[]? Primaries,
    string? Source,
    bool Enabled = true
);