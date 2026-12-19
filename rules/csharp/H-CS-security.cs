using System;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Runtime.Serialization.Formatters.Binary;
using System.Security.Cryptography;
using System.Xml;

class SecurityCases {
    void Check(Stream s) {
        // ruleid: H-CS-008
        var bf = new BinaryFormatter();
        _ = bf.Deserialize(s);

        // ruleid: H-CS-009
        using var md5 = MD5.Create();
        // ruleid: H-CS-009
        using var sha1 = SHA1.Create();
        // ruleid: H-CS-009
        using var md5p = new MD5CryptoServiceProvider();
        // ruleid: H-CS-009
        using var sha1p = new SHA1CryptoServiceProvider();
        // ok: H-CS-009
        using var sha256 = SHA256.Create();

        // ruleid: H-CS-010
        ServicePointManager.ServerCertificateValidationCallback = (sender, cert, chain, err) => true;
        // ruleid: H-CS-010
        var cb = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator;
        // ok: H-CS-010
        ServicePointManager.ServerCertificateValidationCallback = (sender, cert, chain, err) => err == System.Net.Security.SslPolicyErrors.None;

        var settings = new XmlReaderSettings {
            // ruleid: H-CS-011
            DtdProcessing = DtdProcessing.Parse
        };
        // ok: H-CS-011
        bool parsesDtd = settings.DtdProcessing == DtdProcessing.Parse;
        var safeSettings = new XmlReaderSettings {
            // ok: H-CS-011
            DtdProcessing = DtdProcessing.Prohibit
        };

        var psi = new ProcessStartInfo("tool") {
            // ruleid: H-CS-012
            UseShellExecute = true
        };
        var safePsi = new ProcessStartInfo("tool") {
            // ok: H-CS-012
            UseShellExecute = false
        };

        // ruleid: H-CS-013
        var r1 = new Random();
        // ruleid: H-CS-013
        var r2 = new System.Random(42);
        // ok: H-CS-013
        var r3 = RandomNumberGenerator.GetInt32(100);
    }

    void ConfigureWeb(object policy, string input) {
        // ruleid: H-CS-014
        policy.AllowAnyOrigin();
        // ok: H-CS-014
        policy.WithOrigins("https://app.example.invalid");

        // ruleid: H-CS-015
        var bad1 = Html.Raw(input);
        // ruleid: H-CS-015
        var bad2 = new HtmlString(input);
        // ok: H-CS-015
        var ok1 = Html.Raw("<b>static</b>");
        // ok: H-CS-015
        var ok2 = new HtmlString("<span>ok</span>");

        // ruleid: H-CS-016
        var attr = new IgnoreAntiforgeryTokenAttribute();
        _ = attr;

        // ruleid: H-CS-017
        var mode1 = TypeNameHandling.All;
        // ruleid: H-CS-017
        var mode2 = TypeNameHandling.Auto;
        // ok: H-CS-017
        var mode3 = TypeNameHandling.None;
        _ = (mode1, mode2, mode3);

        ZipArchiveEntry entry = archive.GetEntry("a");
        // ruleid: H-CS-018
        var outPath = Path.Combine("/tmp/out", entry.FullName);
        // ok: H-CS-018
        var safePath = Path.Combine("/tmp/out", Path.GetFileName(entry.FullName));

        var tvp = new TokenValidationParameters {
            // ruleid: H-CS-019
            RequireSignedTokens = false,
            // ruleid: H-CS-021
            ValidateLifetime = false
        };
        var okTvp = new TokenValidationParameters {
            // ok: H-CS-019
            RequireSignedTokens = true,
            // ok: H-CS-021
            ValidateLifetime = true
        };
        var doc = new XmlDocument {
            // ruleid: H-CS-020
            XmlResolver = new XmlUrlResolver()
        };
        var safeDoc = new XmlDocument {
            // ok: H-CS-020
            XmlResolver = null
        };
        _ = (outPath, safePath, tvp, okTvp, doc, safeDoc);
    }
}
