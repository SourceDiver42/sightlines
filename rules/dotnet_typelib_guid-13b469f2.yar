rule Sightlines_dotnet_typelib_guid_13b469f2_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign dotnet_typelib_guid-13b469f2"
        date = "2026-12-09"
        campaign = "dotnet_typelib_guid-13b469f2"
        family = ""
        hash = "2f489d8d1e419bf70eb4de29ab914c926b8d584a44042a822b7562e60fb945ae"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/dotnet_typelib_guid-13b469f2.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "HAEMAN DANMYEONDO (Bay Section View - Geumul subyuk mit tuck)" wide
        $s1 = "  <assemblyIdentity version=\"1.0.0.0\" name=\"MyApplication.app\"/>" ascii
        $s2 = "HAEMAN PYEONGMYEONDO (Bay Plan View - Huer mangru mit eogun)" wide
        $s3 = "      <requestedPrivileges xmlns=\"urn:schemas-microsoft-com:asm.v3\">" ascii
        $s4 = "Yeomjang Gyeob mit Apchak Gireum (Cellar Layers & Oil)" wide
        $s5 = "  <trustInfo xmlns=\"urn:schemas-microsoft-com:asm.v2\">" ascii
        $s6 = "Oil Pressed (Chulha Gireum): {0:F1} Gallons" wide
        $s7 = "Hwieo Sinho: HEVA! HEVA! (Gasi-namu Dabal)" wide
        $s8 = "O\\{ <>h__TransparentIdentifier0 = {<>h__TransparentIdentifier0}, chan = {chan} }" ascii
        $s9 = "Geumul baljub-eul danggyeo hadan-eul datchim (Draw Close)." wide
        $s10 = "[SEONGGONG] XSD Schema Geomjeung Tong-gwa!" wide
        $s11 = "XML Naebonaegi mit XSD Geomjeung-eul jinhaeng-hasipsio." wide
    condition:
        uint16(0) == 0x5A4D and filesize < 5125120 and 12 of them
}
