rule Sightlines_imphash_c4a2d47c_mopsstealer
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign imphash-c4a2d47c"
        date = "2026-12-09"
        campaign = "imphash-c4a2d47c"
        family = "mopsstealer"
        hash = "05a9dffc4564d47d36278b4a28826ebc58529d2c5a043b32839348b9f87965a7"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/imphash-c4a2d47c.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "OS Id=\"{35138b9a-5d96-4fbd-8e2d-a2440225f93a}\"></supportedOS><supportedOS Id=\"{e2011457-1546-43c5-a5" ascii
        $s1 = "a12-bfb3-4fe8-b9a5-48fd50a15a9a}\"></supportedOS><supportedOS Id=\"{1f676c76-80e1-4239-95bb-830d0d2793" ascii
        $s2 = "ompatibility xmlns=\"urn:schemas-microsoft-com:compatibility.v1\"><application><supportedOS Id=\"{8e0f7" ascii
        $s3 = "2d}\"></supportedOS><supportedOS Id=\"{4a2f28e3-53b9-4441-ba9c-d69d4a4a6e38}\"></supportedOS><supported" ascii
        $s4 = "fe-880de3bb4051}\"></supportedOS></application></compatibility></assembly>" ascii
        $s5 = "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\"><trustInfo xmlns=\"urn:schem" ascii
        $s6 = "as-microsoft-com:asm.v3\"><security><requestedPrivileges><requestedExecutionLevel level=\"requireAdmin" ascii
        $s7 = "istrator\" uiAccess=\"false\"></requestedExecutionLevel></requestedPrivileges></security></trustInfo><c" ascii
        $s8 = "C:\\Windows\\System32\\kernel32.dll" wide
        $s9 = "excl_runtime_uac_before_unpack" ascii
        $s10 = "excl_runtime_ps_excl_apply" ascii
        $s11 = "excl_unpack_phase_allowed" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 39757580 and 11 of them
}
