#:project ../DnsServerCore/DnsServerCore.csproj
#:project ../../TechnitiumLibrary/TechnitiumLibrary.Net/TechnitiumLibrary.Net.csproj
#:property PublishAot=false

// After building TechnitiumLibrary: dotnet run -c Release --file Tests/EcsCache.cs
using System.Net;
using DnsServerCore;
using DnsServerCore.Dns;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.EDnsOptions;
using TechnitiumLibrary.Net.Dns.ResourceRecords;

var folder = Directory.CreateTempSubdirectory();
try
{
    await using var log = new LogManager(true, folder.FullName);
    using var server = new DnsServer(folder.FullName, folder.FullName, log);
    var cache = server.CacheZoneManager;

    var client = IPAddress.Parse("198.18.1.0");
    var neighbor = IPAddress.Parse("198.18.2.0");
    var address = new DnsARecordData(IPAddress.Parse("198.51.100.1"));
    var other = new DnsARecordData(IPAddress.Parse("198.51.100.2"));

    // An AAAA covering a wider network must not mask a cached A.
    Add("types.test", client, 24, address);
    Add("types.test", neighbor, 16, new DnsAAAARecordData(IPAddress.Parse("2001:db8::1")));
    Check("types.test", client, address);
    Check("types.test", neighbor, null);

    // An expired A is not a candidate for a fresh lookup.
    Add("expiry.test", client, 24, address);
    Add("expiry.test", neighbor, 16, other).ResetExpiry(0);
    Check("expiry.test", client, address);

    // The wider scope is still usable if the narrower answer expires first.
    Add("fallback.test", neighbor, 16, other);
    Add("fallback.test", client, 24, address).ResetExpiry(0);
    Check("fallback.test", client, other);

    Add("narrow-first.test", client, 24, address);
    Add("narrow-first.test", neighbor, 16, other);
    CheckLongestMatch("narrow-first.test");

    Add("wide-first.test", neighbor, 16, other);
    Add("wide-first.test", client, 24, address);
    CheckLongestMatch("wide-first.test");

    void CheckLongestMatch(string name)
    {
        Check(name, client, address);
        Check(name, neighbor, other);
    }

    DnsResourceRecord Add(string name, IPAddress source, byte scope, DnsResourceRecordData data)
    {
        var type = data is DnsARecordData ? DnsResourceRecordType.A : DnsResourceRecordType.AAAA;
        var record = new DnsResourceRecord(name, type, DnsClass.IN, 300, data);
        cache.CacheResponse(new DnsDatagram(0, true, DnsOpcode.StandardQuery, false, false, true, true, false, false,
            DnsResponseCode.NoError, [new DnsQuestionRecord(name, type, DnsClass.IN)], [record],
            udpPayloadSize: 1232, options: EDnsClientSubnetOptionData.GetEDnsClientSubnetOption(24, scope, source)));
        return record;
    }

    void Check(string name, IPAddress source, DnsARecordData? expected)
    {
        var request = new DnsDatagram(0, false, DnsOpcode.StandardQuery, false, false, true, false, false, false,
            DnsResponseCode.NoError, [new DnsQuestionRecord(name, DnsResourceRecordType.A, DnsClass.IN)],
            udpPayloadSize: 1232, options: EDnsClientSubnetOptionData.GetEDnsClientSubnetOption(24, 0, source));
        var actual = cache.Query(request)?.Answer.Single().RDATA;
        if (!Equals(actual, expected))
        {
            Console.Error.WriteLine($"{name} A for {source}/24: expected {expected?.ToString() ?? "cache miss"}, got {actual?.ToString() ?? "cache miss"}");
            Environment.ExitCode = 1;
        }
    }
}
finally
{
    folder.Delete(true);
}
