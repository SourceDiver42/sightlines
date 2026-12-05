rule Sightlines_dotnet_typelib_guid_2598fc61_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign dotnet_typelib_guid-2598fc61"
        date = "2026-12-04"
        campaign = "dotnet_typelib_guid-2598fc61"
        family = ""
        hash = "1e8ff330230739d78757847652cfc5c5e97f9ec86d8fe45bbfde14dac7c7a95e"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/dotnet_typelib_guid-2598fc61.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "#\"'&+*-,7698?>@>A>KJLJMJNMOMPMQMRMSMTMUMVMWMXMYMZM[M\\M]M^M_M`MaMbJcJdJeJfJgJhJiJjJkJlJmJzy" wide
        $s1 = "m.v1\" manifestVersion=\"1.0\"><assemblyIdentity version=\"1.0.0.0\" name=\"MyApplication.app\" /><trustInf" ascii
        $s2 = "<?xml version=\"1.0\" encoding=\"utf-8\" standalone=\"yes\"?><assembly xmlns=\"urn:schemas-microsoft-com:as" ascii
        $s3 = "ft-com:asm.v3\"><requestedExecutionLevel level=\"asInvoker\" uiAccess=\"false\" /></requestedPrivileges><" ascii
        $s4 = "o xmlns=\"urn:schemas-microsoft-com:asm.v2\"><security><requestedPrivileges xmlns=\"urn:schemas-microso" ascii
        $s5 = "/security></trustInfo></assembly>PADDINGXXPADDINGPADDINGXXPADDINGPADDINGXXPADDINGPADDINGXXPADDINGPAD" ascii
        $s6 = " 2026 IEProc Technologies Co., Ltd." ascii
        $s7 = "$a13b191c-5138-41b1-b1cd-69dbce909e42" ascii
        $s8 = "Unizeto Technologies S.A.1'0%" ascii
        $s9 = "DINGXXPADDINGPADDINGXXPADDINGPADDINGXXPADDINGPADDINGXXPADDINGPADDINGXXPADDINGPADDINGXXPADDINGPADDING" ascii
        $s10 = "GPADDINGXXPADDINGPADDINGXXPADDINGPADDINGXXPADDINGPADDINGXXPADDINGPADDINGXXPADDINGPADDINGXXPADDINGPAD" ascii
        $s11 = "Asseco Data Systems S.A.1806" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1048576 and 12 of them
}
