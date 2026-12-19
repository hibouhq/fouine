using System.IO;
using System.Security.Cryptography;
using System.Text.Json;
using System.Xml;

class SafeHoldout {
    public object? Run(Stream input) {
        using var sha = SHA256.Create();
        _ = sha;
        var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit };
        _ = settings;
        return JsonSerializer.Deserialize<object>(input);
    }
}
