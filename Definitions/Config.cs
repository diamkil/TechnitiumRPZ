namespace TechnitiumRPZ.Definitions;

public record Config(
    bool enabled,
    uint refreshIntervalMinutes,
    uint defaultTtl,
    Zone[] zones
);