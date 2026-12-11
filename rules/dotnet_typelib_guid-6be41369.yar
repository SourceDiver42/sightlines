rule Sightlines_dotnet_typelib_guid_6be41369_agenttesla
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign dotnet_typelib_guid-6be41369"
        date = "2026-12-09"
        campaign = "dotnet_typelib_guid-6be41369"
        family = "agenttesla"
        hash = "335a0d935e3625eaa6984f737f21fd9d9dbce0b601479778e81e52c666e17467"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/dotnet_typelib_guid-6be41369.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "  <assemblyIdentity version=\"1.0.0.0\" name=\"MyApplication.app\"/>" ascii
        $s1 = "      <requestedPrivileges xmlns=\"urn:schemas-microsoft-com:asm.v3\">" ascii
        $s2 = "http://tempuri.org/BinggoMuyukSchema.xsd" wide
        $s3 = "  <trustInfo xmlns=\"urn:schemas-microsoft-com:asm.v2\">" ascii
        $s4 = "Binggo eoleum-i modoo sochin doe-eotseumnida! ({0:yyyy-MM-dd HH:mm})" wide
        $s5 = "Seokjo Achihyeong Jibung (Vaulted Roof)" wide
        $s6 = "Muyuk siseun-i imi jongryo doe-eotseumnida. Chogihwa reul nulleo juseyo." wide
        $s7 = "Eoleum Muyuk Choejong Bogoseo - Trade Report" wide
        $s8 = "Gudang Sochin Ilja (Pit Emptied Date):" wide
        $s9 = "Nun Chaewogi Suljeong - Pyrenean Ice Pit Pack" wide
        $s10 = "Yagan Unsong Bamsu (Nights of Carrying):" wide
        $s11 = "Binggo Nun Chaewogi-ga wallyo doe-eotseumnida." wide
    condition:
        uint16(0) == 0x5A4D and filesize < 1623040 and 12 of them
}
