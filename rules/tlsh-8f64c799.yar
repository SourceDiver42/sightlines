rule Sightlines_tlsh_8f64c799_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-8f64c799"
        date = "2026-12-04"
        campaign = "tlsh-8f64c799"
        family = ""
        hash = "24556d153c5c00af2f5722a36aaf76939849676bca64fce21ad9b30ecc1a7f64"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-8f64c799.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "-,.,;:?>@>A>FEGEHEIEKJNMONPNQMRMSMTMUM\\[][^[dchgigkjljmjrqsrtquqxw{z|{" wide
        $s1 = "^System.Text.Json.WriteStack+<<DisposePendingDisposablesOnExceptionAsync>g__DisposeFrame|33_0>d" ascii
        $s2 = "<AreEqualJsonNumbers>g__IndexOfLastLeadingZero|25_1" ascii
        $s3 = "<AreEqualJsonNumbers>g__IndexOfFirstTrailingZero|25_2" ascii
        $s4 = "USystem.Text.Json.Serialization.Metadata.JsonTypeInfo`1+<DeserializeAsObjectAsync>d__8" ascii
        $s5 = "USystem.Text.Json.Serialization.Metadata.JsonTypeInfo`1+<DeserializeAsObjectAsync>d__9" ascii
        $s6 = "9System.Text.Json.PooledByteBufferWriter+<FlushAsync>d__20" ascii
        $s7 = "1System.Text.Json.Utf8JsonWriter+<FlushAsync>d__78" ascii
        $s8 = "<FindNearestPolymorphicBaseType>g__ResolveAncestorTypeInfo|27_0" ascii
        $s9 = "LSystem.Text.Json.WriteStack+<DisposePendingDisposablesOnExceptionAsync>d__33" ascii
        $s10 = "OSystem.Text.Json.Serialization.Metadata.JsonTypeInfo`1+<DeserializeAsync>d__1`2" ascii
        $s11 = "<ReadJsonAndAddExtensionProperty>g__GetDictionaryValueConverter|143_0" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 3780256 and 12 of them
}
