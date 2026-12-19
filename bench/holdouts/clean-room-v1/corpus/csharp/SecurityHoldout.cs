using System;
using System.IO;
using System.Runtime.Serialization.Formatters.Binary;
using System.Security.Cryptography;
using System.Xml;

class SecurityHoldout {
    public object Run(Stream input) {
        var bf = new BinaryFormatter();
        using var md5 = MD5.Create();
        _ = md5;
        var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Parse };
        _ = settings;
        return bf.Deserialize(input);
    }
}
