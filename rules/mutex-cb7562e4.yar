rule Sightlines_mutex_cb7562e4_quasarrat
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign mutex-cb7562e4"
        date = "2026-12-02"
        campaign = "mutex-cb7562e4"
        family = "quasarrat"
        hash = "356c8f14835b59639b801f6cb3ac58ff3a0b839c21b3be1d4a5b94068dc9136d"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/mutex-cb7562e4.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "\"!)(*(+(,(.-/-0-21314151617198;:<:NMOMPMQMRMSMWVXVYVZV[V^]gfml{z}|" wide
        $s1 = "Are you mixing protobuf-net and protobuf-csharp-port? See https://stackoverflow.com/q/11564914/23354" wide
        $s2 = "      <dpiAwareness xmlns=\"http://schemas.microsoft.com/SMI/2016/WindowsSettings\">PerMonitorV2, PerM" ascii
        $s3 = "Org.BouncyCastle.X509.Allow_Non-DER_TBSCert" wide
        $s4 = "SELECT * FROM Win32_OperatingSystem WHERE Primary='true'" wide
        $s5 = "5ProtoBuf.Meta.MetaType+<GetAllGenericArguments>d__104" ascii
        $s6 = " length; see https://stackoverflow.com/q/2152978/23354" wide
        $s7 = "'signatureAndHashAlgorithm' cannot be null for (D)TLS 1.2+" wide
        $s8 = "invalid length for GOST3410_2012 public key" wide
        $s9 = "invalid length for GOST3410_2001 public key" wide
        $s10 = "SELECT * FROM Win32_DisplayConfiguration" wide
        $s11 = "<149ef234-534f-4248-9e1b-6af875c1ef7c><PrivateImplementationDetails>" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 6532096 and 12 of them
}
