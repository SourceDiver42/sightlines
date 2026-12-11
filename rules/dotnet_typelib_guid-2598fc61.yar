rule Sightlines_dotnet_typelib_guid_2598fc61_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign dotnet_typelib_guid-2598fc61"
        date = "2026-12-08"
        campaign = "dotnet_typelib_guid-2598fc61"
        family = ""
        hash = "152b32837d06147bf6769db38c6b755a09fc60751309b5cbb6807350d23d1706"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/dotnet_typelib_guid-2598fc61.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "m.v1\" manifestVersion=\"1.0\"><assemblyIdentity version=\"1.0.0.0\" name=\"MyApplication.app\" /><trustInf" ascii
        $s1 = "<?xml version=\"1.0\" encoding=\"utf-8\" standalone=\"yes\"?><assembly xmlns=\"urn:schemas-microsoft-com:as" ascii
        $s2 = "ft-com:asm.v3\"><requestedExecutionLevel level=\"asInvoker\" uiAccess=\"false\" /></requestedPrivileges><" ascii
        $s3 = "o xmlns=\"urn:schemas-microsoft-com:asm.v2\"><security><requestedPrivileges xmlns=\"urn:schemas-microso" ascii
        $s4 = "/security></trustInfo></assembly>PADDINGXXPADDINGPADDINGXXPADDINGPADDINGXXPADDINGPADDINGXXPADDINGPAD" ascii
        $s5 = "$a13b191c-5138-41b1-b1cd-69dbce909e42" ascii
        $s6 = "Unizeto Technologies S.A.1'0%" ascii
        $s7 = "DINGXXPADDINGPADDINGXXPADDINGPADDINGXXPADDINGPADDINGXXPADDINGPADDINGXXPADDINGPADDINGXXPADDINGPADDING" ascii
        $s8 = "Asseco Data Systems S.A.1806" ascii
        $s9 = "DDINGPADDINGXXPADDINGPADDINGXXPADDINGPADDINGXXPADDINGPADDINGXXPADDINGPADDINGXXPADDINGPADDINGXXPADDIN" ascii
        $s10 = "CanTransformMultipleBlocks" ascii
        $s11 = "Private Organization1" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1048576 and 12 of them
}
