namespace TechnitiumRPZ;

public sealed record PolicyRule(
    string Target,
    uint Ttl
);