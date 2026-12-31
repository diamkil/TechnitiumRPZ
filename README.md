# Technitium RPZ App

A DNS App for Technitium DNS Server that applies DNS Response Policy Zones to recursive responses. It supports QNAME, client-IP, response-IP, NSDNAME, and NSIP triggers from standard DNS master files.

Warning: this project has been coded with Github Copilot to quickly get a v1. I'm slowly going through the App.cs manually to make sure the code makes sense.

## Build and install

This project is kept separate from the server source tree. It expects the `DnsServer` and `TechnitiumLibrary` repositories to be sibling folders under the same parent directory:

```text
Dev/
├── DnsServer/
├── TechnitiumLibrary/
└── TechnitiumRPZ/
```

Open `TechnitiumRPZ.csproj` in Rider (or open the folder and load the project), then restore NuGet packages. Both shared dependencies are project references, so Rider can load their source projects and build the dependency graph instead of requiring prebuilt library DLLs. Build `TechnitiumRPZ.csproj`, then install the resulting app using the DNS server's Apps page.

## CI builds and releases

Pull requests automatically build the app and attach a test ZIP to the GitHub Actions run. Open the PR's **Checks** tab, open the **Build and publish RPZ app** run, and download the `TechnitiumRPZ-pr-<number>` artifact from the run's **Artifacts** section. The artifact is retained for 14 days.

To publish a release, create and push a version tag from the commit to release:

```powershell
git tag v1.1.0
git push origin v1.1.0
```

Pushing a `v*` tag runs the same build and creates a GitHub Release with generated release notes and a `TechnitiumRPZ-v<version>.zip` install asset. Confirm the release and asset on the repository's **Releases** page. The workflow uses the GitHub Actions token; no release secret needs to be configured.

## Configure from the Web UI

After installing the app, open **Apps → Config** in the Technitium DNS Server web console and edit the JSON configuration below. This is the app configuration editor provided by the server; the current DNS App interface does not expose a custom, form-based zone manager. Each zone uses either `source` (a local master file or HTTP(S) URL) or `primaries` (DNS servers from which the app requests AXFR over TCP).

```json
{
  "enabled": true,
  "refreshIntervalMinutes": 60,
  "defaultTtl": 60,
  "zones": [
    {
      "name": "rpz.example",
      "source": "https://example.net/policy.zone",
      "enabled": true
    },
    {
      "name": "rpz.local",
      "source": "local-policy.zone"
    },
    {
      "name": "rpz.delegacy.monostack.org",
      "primaries": [
        "2a01:4f8:251:305f::1",
        "168.119.78.96"
      ]
    }
  ]
}
```

For Delegacy, configure its RPZ zone name and the listed primary IPs as above. The app downloads the initial zone with AXFR when it starts, then periodically repeats AXFR to pick up updates. Set `refreshIntervalMinutes` to the desired update check interval (for example, `60` checks hourly); `0` disables periodic refresh. Ensure outbound TCP/53 is allowed. If a transfer fails, the app logs the failure and keeps the last successfully loaded copy active. The RPZ zone's SOA, NS, and DNSSEC records are not used as policy rules; CNAME records are.

## Policy actions

* A CNAME target of `.` returns NXDOMAIN.
* A CNAME target of `*.` returns NODATA.
* A CNAME target of `rpz-passthru.` leaves the response unchanged and stops RPZ processing for subsequent configured zones.
* A CNAME target of `rpz-drop.` drops the request.
* A CNAME target of `rpz-tcp-only.` returns a truncated response to UDP clients and leaves TCP responses unchanged.
* Any other CNAME target redirects the response to that name. For non-CNAME queries, the app resolves the target using the original query type and returns the policy CNAME together with the target response records. A CNAME query returns only the rewritten CNAME.

Example:

```dns
$ORIGIN rpz.example.
$TTL 60
ads.example.com CNAME .
allowed.example.com CNAME rpz-passthru.
redirect.example.com CNAME sink.example.net.
24.0.2.0.192.rpz-client-ip CNAME .
32.2.2.0.192.rpz-ip CNAME .
bad-ns.example.rpz-nsdname CNAME .
```

Authoritative answers are not rewritten. Signed RPZ source zones are supported: the app reads policy CNAME records and ignores signature and other non-policy records. A policy match is also applied when the client sets the DNSSEC OK (`DO`) bit. The rewritten response is explicitly not authenticated (`AD` is cleared), carries no stale signatures, preserves the requested `DO` bit, and includes an Extended DNS Error with the RPZ zone/action when the request has EDNS. A validating stub may reject a locally rewritten response that conflicts with the original signed data; clients using DNSSEC validation should trust the resolver's policy behavior rather than independently validate a rewritten answer.

When multiple policy zones are configured, they are evaluated in configuration order; within each zone, QNAME, client-IP, response-IP, NSDNAME, and NSIP triggers are checked in that order.
