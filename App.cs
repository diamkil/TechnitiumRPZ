using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using DnsServerCore.ApplicationCommon;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.EDnsOptions;
using TechnitiumLibrary.Net.Dns.ResourceRecords;

namespace TechnitiumRPZ;

public sealed class App : IDnsApplication, IDnsPostProcessor {
    private static readonly HttpClient HttpClient = new();
    private readonly SemaphoreSlim _refreshLock = new(1, 1);
    private PolicyZone[] _zones = [];
    private IDnsServer? _dnsServer;
    private Timer? _refreshTimer;
    private bool _enabled;
    private uint _defaultTtl;
    private DnsSOARecordData? _soaRecord;

    public string Description => "Applies DNS Response Policy Zones to recursive DNS responses.";

    public void Dispose() {
        _refreshTimer?.Dispose();
        _refreshTimer = null;
    }

    public async Task InitializeAsync(IDnsServer dnsServer, string? config) {
        _dnsServer = dnsServer;
        _refreshTimer?.Dispose();
        _refreshTimer = null;

        using JsonDocument document = JsonDocument.Parse(config ?? """{"zones":[]}""");
        JsonElement root = document.RootElement;
        _enabled = GetBoolean(root, "enabled", true);
        _defaultTtl = GetUInt32(root, "defaultTtl", 60);
        int refreshIntervalMinutes = GetInt32(root, "refreshIntervalMinutes", 60);

        if (refreshIntervalMinutes < 0)
            throw new InvalidOperationException("refreshIntervalMinutes cannot be negative.");

        _soaRecord = new DnsSOARecordData(
            dnsServer.ServerDomain,
            dnsServer.ResponsiblePerson.Address, 
            1, 3600, 600, 86400,
            _defaultTtl);

        List<ConfiguredZone> configuredZones = ReadConfiguredZones(root);
        List<PolicyZone> loadedZones = new(configuredZones.Count);

        foreach (ConfiguredZone zone in configuredZones) {
            try {
                loadedZones.Add(await LoadZoneAsync(zone));
            } catch (Exception ex) {
                dnsServer.WriteLog("Failed to load RPZ zone '" + zone.Name + "' from " + GetSourceDescription(zone) + ".", ex);
            }
        }

        Volatile.Write(ref _zones, [.. loadedZones]);

        if (_enabled && refreshIntervalMinutes > 0 && configuredZones.Count > 0) {
            _refreshTimer = new Timer(
                state => { _ = RefreshZonesAsync(configuredZones); },
                null,
                TimeSpan.FromMinutes(refreshIntervalMinutes),
                TimeSpan.FromMinutes(refreshIntervalMinutes));
        }
    }

    public async Task<DnsDatagram?> PostProcessAsync(
        DnsDatagram request, IPEndPoint remoteEndPoint, DnsTransportProtocol protocol, DnsDatagram response
    ) {
        if (!_enabled ||
            (request.OPCODE != DnsOpcode.StandardQuery) ||
            (request.Question.Count != 1) ||
            (request.Question[0].Class != DnsClass.IN) ||
            !request.RecursionDesired ||
            response.AuthoritativeAnswer ||
            (response.Tag is DnsServerResponseType.Authoritative)) {
            return response;
        }

        DnsQuestionRecord question = request.Question[0];
        IPAddress clientAddress = NormalizeAddress(remoteEndPoint.Address);

        foreach (PolicyZone zone in Volatile.Read(ref _zones)) {
            PolicyRule? rule;
            if (!TryFindDomainRule(zone.QnameRules, question.Name, out rule) &&
                !TryFindCnameTargetDomainRule(zone.QnameRules, response, out rule) &&
                !TryFindIpRule(zone.ClientIpRules, clientAddress, out rule) &&
                !TryFindResponseIpRule(zone, response, out rule) &&
                !TryFindNsDomainRule(zone, response, out rule) &&
                !TryFindNsIpRule(zone, response, out rule))
                continue;

            if (rule!.Target.TrimEnd('.').Equals("rpz-passthru", StringComparison.OrdinalIgnoreCase))
                return response;

            return await ApplyRuleAsync(request, response, question, protocol, zone.Name, rule);
        }

        return response;
    }

    private async Task RefreshZonesAsync(IReadOnlyList<ConfiguredZone> configuredZones) {
        if (!await _refreshLock.WaitAsync(0))
            return;

        try {
            Dictionary<string, PolicyZone> previousZones = Volatile.Read(ref _zones)
                .ToDictionary(zone => zone.Name, StringComparer.OrdinalIgnoreCase);

            List<PolicyZone> updatedZones = new(configuredZones.Count);

            foreach (ConfiguredZone zone in configuredZones) {
                try {
                    updatedZones.Add(await LoadZoneAsync(zone));
                } catch (Exception ex) {
                    _dnsServer!.WriteLog(
                        "Failed to refresh RPZ zone '" + zone.Name + "' from " + GetSourceDescription(zone) + ".", ex);

                    if (previousZones.TryGetValue(zone.Name, out PolicyZone? previousZone))
                        updatedZones.Add(previousZone);
                }
            }

            Volatile.Write(ref _zones, updatedZones.ToArray());
        } finally {
            _refreshLock.Release();
        }
    }

    private async Task<PolicyZone> LoadZoneAsync(ConfiguredZone configuredZone) {
        List<DnsResourceRecord> records;
        if (configuredZone.Primaries is not null) {
            NameServerAddress[] primaries = configuredZone.Primaries
                .Select(primary => NameServerAddress.Parse(primary, DnsTransportProtocol.Tcp))
                .ToArray();

            DnsClient xfrClient = new(primaries) {
                Timeout = 15000,
                Retries = 1,
                Concurrency = 1
            };

            DnsDatagram transferRequest = new(
                0, false, DnsOpcode.StandardQuery, false, false, false, false, false, false,
                DnsResponseCode.NoError,
                [new DnsQuestionRecord(configuredZone.Name, DnsResourceRecordType.AXFR, DnsClass.IN)]);

            DnsDatagram transferResponse = await xfrClient.RawResolveAsync(transferRequest);
            if (transferResponse.RCODE != DnsResponseCode.NoError)
                throw new InvalidDataException("AXFR request failed with RCODE " + transferResponse.RCODE + ".");

            records = transferResponse.Join().Answer.ToList();
            if ((records.Count < 2) ||
                (records[0].Type != DnsResourceRecordType.SOA) ||
                !records[0].Name.Equals(configuredZone.Name, StringComparison.OrdinalIgnoreCase) ||
                (records[^1].Type != DnsResourceRecordType.SOA) ||
                !records[^1].Equals(records[0])) {
                throw new InvalidDataException(
                    "The AXFR response was incomplete or did not contain matching opening and closing SOA records.");
            }
        } else if (Uri.TryCreate(configuredZone.Source, UriKind.Absolute, out Uri? uri) &&
                   (uri.Scheme == Uri.UriSchemeHttp || uri.Scheme == Uri.UriSchemeHttps)) {
            string zoneFile = await HttpClient.GetStringAsync(uri);
            using StringReader reader = new(zoneFile);
            records = await ZoneFile.ReadZoneFileFromAsync(reader, configuredZone.Name, _defaultTtl);
        } else {
            string path = Path.IsPathRooted(configuredZone.Source)
                              ? configuredZone.Source!
                              : Path.Combine(_dnsServer!.ApplicationFolder, configuredZone.Source!);

            string zoneFile = await File.ReadAllTextAsync(path);
            using StringReader reader = new(zoneFile);
            records = await ZoneFile.ReadZoneFileFromAsync(reader, configuredZone.Name, _defaultTtl);
        }

        Dictionary<string, PolicyRule> qnameRules = new(StringComparer.OrdinalIgnoreCase);
        Dictionary<string, PolicyRule> clientIpRules = new(StringComparer.OrdinalIgnoreCase);
        Dictionary<string, PolicyRule> responseIpRules = new(StringComparer.OrdinalIgnoreCase);
        Dictionary<string, PolicyRule> nsDomainRules = new(StringComparer.OrdinalIgnoreCase);
        Dictionary<string, PolicyRule> nsIpRules = new(StringComparer.OrdinalIgnoreCase);

        foreach (DnsResourceRecord record in records) {
            if ((record.Type != DnsResourceRecordType.CNAME) || (record.RDATA is not DnsCNAMERecordData cname))
                continue;

            string owner = NormalizeDomain(record.Name);
            string target = string.IsNullOrEmpty(cname.Domain) || cname.Domain == "."
                                ? "."
                                : NormalizeDomain(cname.Domain);

            string origin = NormalizeDomain(configuredZone.Name);
            string zoneSuffix = "." + origin;

            Dictionary<string, PolicyRule> rules;
            string trigger;

            if (TryRemoveSuffix(owner, ".rpz-client-ip" + zoneSuffix, out trigger))
                rules = clientIpRules;
            else if (TryRemoveSuffix(owner, ".rpz-ip" + zoneSuffix, out trigger))
                rules = responseIpRules;
            else if (TryRemoveSuffix(owner, ".rpz-nsdname" + zoneSuffix, out trigger))
                rules = nsDomainRules;
            else if (TryRemoveSuffix(owner, ".rpz-nsip" + zoneSuffix, out trigger))
                rules = nsIpRules;
            else if (owner.EndsWith(zoneSuffix, StringComparison.OrdinalIgnoreCase)) {
                trigger = owner[..^zoneSuffix.Length];
                rules = qnameRules;
            } else {
                continue;
            }

            if (trigger.Length == 0)
                continue;

            PolicyRule policyRule = new(target, record.TTL);
            if (rules.TryGetValue(trigger, out PolicyRule? existingRule) &&
                !existingRule.Target.Equals(target, StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("RPZ trigger '" + owner + "' has conflicting CNAME targets.");

            rules[trigger] = policyRule;
        }

        int ruleCount = qnameRules.Count + clientIpRules.Count + responseIpRules.Count + nsDomainRules.Count + nsIpRules.Count;
        _dnsServer!.WriteLog("Successfully loaded RPZ zone '" + configuredZone.Name + "' from " +
                             GetSourceDescription(configuredZone) + " with " + ruleCount + " policy rules.");

        return new PolicyZone(configuredZone.Name, qnameRules, clientIpRules, responseIpRules, nsDomainRules, nsIpRules);
    }

    private static List<ConfiguredZone> ReadConfiguredZones(JsonElement root) {
        List<ConfiguredZone> zones = [];
        if (!root.TryGetProperty("zones", out JsonElement zoneArray))
            return zones;

        if (zoneArray.ValueKind != JsonValueKind.Array)
            throw new InvalidOperationException("The RPZ 'zones' setting must be an array.");

        foreach (JsonElement zone in zoneArray.EnumerateArray()) {
            if (zone.ValueKind != JsonValueKind.Object)
                throw new InvalidOperationException("Each RPZ zone configuration must be an object.");

            if (zone.TryGetProperty("enabled", out JsonElement enabled) && !enabled.GetBoolean())
                continue;

            string name = GetRequiredString(zone, "name");
            string? source = null;
            if (zone.TryGetProperty("source", out JsonElement sourceElement)) {
                if (sourceElement.ValueKind != JsonValueKind.String || string.IsNullOrWhiteSpace(sourceElement.GetString()))
                    throw new InvalidOperationException("The RPZ zone 'source' must be a non-empty string.");

                source = sourceElement.GetString();
            }

            string[]? primaries = null;
            if (zone.TryGetProperty("primaries", out JsonElement primariesElement)) {
                if (primariesElement.ValueKind != JsonValueKind.Array)
                    throw new InvalidOperationException(
                        "The RPZ zone 'primaries' setting must be an array of DNS server addresses.");

                primaries = primariesElement.EnumerateArray()
                    .Select(primary => primary.ValueKind == JsonValueKind.String ? primary.GetString() : null)
                    .Where(primary => !string.IsNullOrWhiteSpace(primary))
                    .Select(primary => primary!)
                    .ToArray();

                if (primaries.Length == 0)
                    throw new InvalidOperationException(
                        "The RPZ zone 'primaries' array must contain at least one DNS server address.");
            }

            if ((source is null) == (primaries is null))
                throw new InvalidOperationException("Each RPZ zone must specify exactly one of 'source' or 'primaries'.");

            string normalizedName = NormalizeDomain(name);
            if (zones.Exists(existing => existing.Name.Equals(normalizedName, StringComparison.OrdinalIgnoreCase)))
                throw new InvalidOperationException("An RPZ zone with the name '" + normalizedName +
                                                    "' is configured more than once.");

            zones.Add(new ConfiguredZone(normalizedName, source, primaries));
        }

        return zones;
    }

    private async Task<DnsDatagram?> ApplyRuleAsync(
        DnsDatagram request, DnsDatagram response, DnsQuestionRecord question, DnsTransportProtocol protocol, string zoneName,
        PolicyRule rule
    ) {
        string target = NormalizeDomain(rule.Target);

        if (target.Equals("rpz-drop", StringComparison.OrdinalIgnoreCase))
            return null;

        if (target.Equals("rpz-tcp-only", StringComparison.OrdinalIgnoreCase)) {
            if (protocol != DnsTransportProtocol.Udp)
                return response;

            return new DnsDatagram(
                    response.Identifier, true, response.OPCODE, false, true,
                    response.RecursionDesired, response.RecursionAvailable, false, response.CheckingDisabled,
                    DnsResponseCode.NoError, request.Question, null, null, null,
                    request.EDNS is null ? ushort.MinValue : _dnsServer!.UdpPayloadSize)
                { Tag = response.Tag };
        }

        if ((target.Length == 0) || target.Equals("*", StringComparison.Ordinal)) {
            bool nxdomain = rule.Target == ".";
            IReadOnlyList<DnsResourceRecord> authority = [
                new(GetParentDomain(question.Name), DnsResourceRecordType.SOA, question.Class, rule.Ttl, _soaRecord!),
            ];

            EDnsOption[]? options = GetPolicyExtendedError(request, zoneName, rule.Target);

            return new DnsDatagram(
                    response.Identifier, true, response.OPCODE, false, false,
                    response.RecursionDesired, response.RecursionAvailable, false, response.CheckingDisabled,
                    nxdomain ? DnsResponseCode.NxDomain : DnsResponseCode.NoError, request.Question,
                    null, authority, null, request.EDNS is null ? ushort.MinValue : _dnsServer!.UdpPayloadSize,
                    request.DnssecOk ? EDnsHeaderFlags.DNSSEC_OK : EDnsHeaderFlags.None, options)
                { Tag = DnsServerResponseType.Blocked };
        }

        if (target.Equals(NormalizeDomain(question.Name), StringComparison.OrdinalIgnoreCase)) {
            _dnsServer!.WriteLog("RPZ redirect target '" + rule.Target + "' for zone '" + zoneName +
                                 "' matches the queried name; refusing a CNAME loop.");

            return new DnsDatagram(
                    response.Identifier, true, response.OPCODE, false, false,
                    response.RecursionDesired, response.RecursionAvailable, false, response.CheckingDisabled,
                    DnsResponseCode.ServerFailure, request.Question, null, null, null,
                    request.EDNS is null ? ushort.MinValue : _dnsServer.UdpPayloadSize,
                    request.DnssecOk ? EDnsHeaderFlags.DNSSEC_OK : EDnsHeaderFlags.None,
                    GetPolicyExtendedError(request, zoneName, rule.Target))
                { Tag = DnsServerResponseType.Blocked };
        }

        DnsResourceRecord cnameRecord = new(question.Name, DnsResourceRecordType.CNAME, question.Class, rule.Ttl,
            new DnsCNAMERecordData(rule.Target));

        if (question.Type == DnsResourceRecordType.CNAME) {
            return new DnsDatagram(
                    response.Identifier, true, response.OPCODE, false, false,
                    response.RecursionDesired, response.RecursionAvailable, false, response.CheckingDisabled,
                    DnsResponseCode.NoError, request.Question, [cnameRecord], null, null,
                    request.EDNS is null ? ushort.MinValue : _dnsServer!.UdpPayloadSize,
                    request.DnssecOk ? EDnsHeaderFlags.DNSSEC_OK : EDnsHeaderFlags.None,
                    GetPolicyExtendedError(request, zoneName, rule.Target))
                { Tag = DnsServerResponseType.Blocked };
        }

        DnsDatagram targetResponse;
        try {
            targetResponse = await _dnsServer!.DirectQueryAsync(new DnsQuestionRecord(rule.Target, question.Type, question.Class));
        } catch (Exception ex) {
            _dnsServer!.WriteLog("Failed to resolve RPZ redirect target '" + rule.Target + "' for zone '" + zoneName + "'.", ex);
            return new DnsDatagram(
                    response.Identifier, true, response.OPCODE, false, false,
                    response.RecursionDesired, response.RecursionAvailable, false, response.CheckingDisabled,
                    DnsResponseCode.ServerFailure, request.Question, null, null, null,
                    request.EDNS is null ? ushort.MinValue : _dnsServer.UdpPayloadSize,
                    request.DnssecOk ? EDnsHeaderFlags.DNSSEC_OK : EDnsHeaderFlags.None,
                    GetPolicyExtendedError(request, zoneName, rule.Target))
                { Tag = DnsServerResponseType.Blocked };
        }

        DnsResourceRecord[] answer = new DnsResourceRecord[targetResponse.Answer.Count + 1];
        answer[0] = cnameRecord;
        for (int i = 0; i < targetResponse.Answer.Count; i++)
            answer[i + 1] = targetResponse.Answer[i];

        return new DnsDatagram(
                response.Identifier, true, response.OPCODE, false, false,
                response.RecursionDesired, response.RecursionAvailable, false, response.CheckingDisabled,
                targetResponse.RCODE, request.Question, answer, targetResponse.Authority, targetResponse.Additional,
                request.EDNS is null ? ushort.MinValue : _dnsServer!.UdpPayloadSize,
                request.DnssecOk ? EDnsHeaderFlags.DNSSEC_OK : EDnsHeaderFlags.None,
                GetPolicyExtendedError(request, zoneName, rule.Target))
            { Tag = DnsServerResponseType.Blocked };
    }

    private static EDnsOption[]? GetPolicyExtendedError(DnsDatagram request, string zoneName, string action) {
        if (request.EDNS is null)
            return null;

        string extraText = "rpz; zone=" + zoneName + "; action=" + action;
        return [
            new EDnsOption(EDnsOptionCode.EXTENDED_DNS_ERROR,
                new EDnsExtendedDnsErrorOptionData(EDnsExtendedDnsErrorCode.Blocked, extraText))
        ];
    }

    private static bool TryFindResponseIpRule(PolicyZone zone, DnsDatagram response, out PolicyRule? rule) {
        foreach (DnsResourceRecord record in response.Answer) {
            IPAddress? address = record.RDATA switch {
                DnsARecordData a => a.Address,
                DnsAAAARecordData aaaa => aaaa.Address,
                _ => null
            };

            if ((address is not null) && TryFindIpRule(zone.ResponseIpRules, address, out rule))
                return true;
        }

        rule = null;
        return false;
    }

    private static bool TryFindNsDomainRule(PolicyZone zone, DnsDatagram response, out PolicyRule? rule) {
        foreach (DnsResourceRecord record in GetAllRecords(response)) {
            if (record is { Type: DnsResourceRecordType.NS, RDATA: DnsNSRecordData ns } &&
                TryFindDomainRule(zone.NsDomainRules, ns.NameServer, out rule)) {
                return true;
            }
        }

        rule = null;
        return false;
    }

    private static bool TryFindNsIpRule(PolicyZone zone, DnsDatagram response, out PolicyRule? rule) {
        HashSet<string> nameServers = new(StringComparer.OrdinalIgnoreCase);
        foreach (DnsResourceRecord record in GetAllRecords(response)) {
            if (record is { Type: DnsResourceRecordType.NS, RDATA: DnsNSRecordData ns })
                nameServers.Add(NormalizeDomain(ns.NameServer));
        }

        foreach (DnsResourceRecord record in GetAllRecords(response)) {
            if (!nameServers.Contains(NormalizeDomain(record.Name)))
                continue;

            IPAddress? address = record.RDATA switch {
                DnsARecordData a => a.Address,
                DnsAAAARecordData aaaa => aaaa.Address,
                _ => null
            };

            if ((address is not null) && TryFindIpRule(zone.NsIpRules, address, out rule))
                return true;
        }

        rule = null;
        return false;
    }

    private static IEnumerable<DnsResourceRecord> GetAllRecords(DnsDatagram response) {
        return response.Answer.Concat(response.Authority).Concat(response.Additional);
    }

    private static bool TryFindDomainRule(IReadOnlyDictionary<string, PolicyRule> rules, string domain, out PolicyRule? rule) {
        string candidate = NormalizeDomain(domain);
        if (rules.TryGetValue(candidate, out rule))
            return true;

        int labelPosition = candidate.IndexOf('.');
        while (labelPosition >= 0) {
            if (rules.TryGetValue("*." + candidate[(labelPosition + 1)..], out rule))
                return true;

            labelPosition = candidate.IndexOf('.', labelPosition + 1);
        }

        rule = null;
        return false;
    }

    private static bool TryFindCnameTargetDomainRule(
        IReadOnlyDictionary<string, PolicyRule> rules, DnsDatagram response, out PolicyRule? rule
    ) {
        foreach (DnsResourceRecord record in response.Answer) {
            if ((record.Type == DnsResourceRecordType.CNAME) &&
                (record.RDATA is DnsCNAMERecordData cname) &&
                TryFindDomainRule(rules, cname.Domain, out rule)) {
                return true;
            }
        }

        rule = null;
        return false;
    }

    private static bool TryFindIpRule(IReadOnlyDictionary<string, PolicyRule> rules, IPAddress address, out PolicyRule? rule) {
        address = NormalizeAddress(address);
        byte[] bytes = address.GetAddressBytes();
        int bitCount = bytes.Length * 8;

        for (int prefixLength = bitCount; prefixLength >= 0; prefixLength--) {
            byte[] networkBytes = (byte[])bytes.Clone();
            for (int bit = prefixLength; bit < bitCount; bit++)
                networkBytes[bit / 8] &= (byte)~(1 << (7 - (bit % 8)));

            string prefixAddress = address.AddressFamily == AddressFamily.InterNetwork
                                       ? string.Join(".", networkBytes.Reverse().Select(value => value.ToString()))
                                       : string.Join(".",
                                           string.Concat(networkBytes.Select(value => value.ToString("x2"))).Reverse()
                                               .Select(value => value.ToString()));

            string trigger = prefixLength + "." + prefixAddress;

            if (rules.TryGetValue(trigger, out rule))
                return true;
        }

        rule = null;
        return false;
    }

    private static IPAddress NormalizeAddress(IPAddress address) {
        return address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;
    }

    private static string NormalizeDomain(string domain) {
        return domain.TrimEnd('.').ToLowerInvariant();
    }

    private static string GetParentDomain(string domain) {
        string normalized = NormalizeDomain(domain);
        int separator = normalized.IndexOf('.');
        return separator < 0 ? string.Empty : normalized[(separator + 1)..];
    }

    private static bool TryRemoveSuffix(string value, string suffix, out string prefix) {
        if (value.EndsWith(suffix, StringComparison.OrdinalIgnoreCase)) {
            prefix = value[..^suffix.Length];
            return true;
        }

        prefix = string.Empty;
        return false;
    }

    private static string GetSourceDescription(ConfiguredZone zone) {
        return zone.Primaries is null
                   ? "'" + zone.Source + "'"
                   : "AXFR from " + string.Join(", ", zone.Primaries);
    }

    private static string GetRequiredString(JsonElement element, string name) {
        if (!element.TryGetProperty(name, out JsonElement value) || (value.ValueKind != JsonValueKind.String))
            throw new InvalidOperationException("Each RPZ zone must specify a string '" + name + "'.");

        string? result = value.GetString();
        if (string.IsNullOrWhiteSpace(result))
            throw new InvalidOperationException("Each RPZ zone must specify a non-empty '" + name + "'.");

        return result;
    }

    private static bool GetBoolean(JsonElement element, string name, bool defaultValue) {
        return element.TryGetProperty(name, out JsonElement value) ? value.GetBoolean() : defaultValue;
    }

    private static uint GetUInt32(JsonElement element, string name, uint defaultValue) {
        return element.TryGetProperty(name, out JsonElement value) ? value.GetUInt32() : defaultValue;
    }

    private static int GetInt32(JsonElement element, string name, int defaultValue) {
        return element.TryGetProperty(name, out JsonElement value) ? value.GetInt32() : defaultValue;
    }

    private sealed record ConfiguredZone(string Name, string? Source, string[]? Primaries);

    private sealed record PolicyRule(string Target, uint Ttl);

    private sealed record PolicyZone(
        string Name,
        IReadOnlyDictionary<string, PolicyRule> QnameRules,
        IReadOnlyDictionary<string, PolicyRule> ClientIpRules,
        IReadOnlyDictionary<string, PolicyRule> ResponseIpRules,
        IReadOnlyDictionary<string, PolicyRule> NsDomainRules,
        IReadOnlyDictionary<string, PolicyRule> NsIpRules);
}