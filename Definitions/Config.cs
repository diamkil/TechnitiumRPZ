namespace TechnitiumRPZ.Definitions;

public record Config(
    bool Enabled,
    uint RefreshIntervalMinutes,
    uint DefaultTtl,
    Zone[] Zones
);