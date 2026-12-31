using System.Collections.Generic;

namespace TechnitiumRPZ;

public sealed record PolicyZone(
    string Name,
    IReadOnlyDictionary<string, PolicyRule> QnameRules,
    IReadOnlyDictionary<string, PolicyRule> ClientIpRules,
    IReadOnlyDictionary<string, PolicyRule> ResponseIpRules,
    IReadOnlyDictionary<string, PolicyRule> NsDomainRules,
    IReadOnlyDictionary<string, PolicyRule> NsIpRules
);