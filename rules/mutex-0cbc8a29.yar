rule Sightlines_mutex_0cbc8a29_xworm
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign mutex-0cbc8a29"
        date = "2026-12-06"
        campaign = "mutex-0cbc8a29"
        family = "xworm"
        hash = "0ef2ea23bf882ea6548149fc2f9b807eb677c1f918ce20c8d21645e2b3ecaf24"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/mutex-0cbc8a29.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "  <assemblyIdentity version=\"1.0.0.0\" name=\"MyApplication.app\"/>" ascii
        $s1 = "      <requestedPrivileges xmlns=\"urn:schemas-microsoft-com:asm.v3\">" ascii
        $s2 = "  <trustInfo xmlns=\"urn:schemas-microsoft-com:asm.v2\">" ascii
        $s3 = "(System.Data.Design.TypedDataSetGenerator" ascii
        $s4 = "_schemaSerializationMode" ascii
        $s5 = "GetTypedDataSetSchema" ascii
        $s6 = ".NET Framework 4.5" ascii
        $s7 = "GetTypedTableSchema" ascii
        $s8 = "vs.data.DataSet" ascii
        $s9 = "eventAction" ascii
        $s10 = "InitClass" ascii
        $s11 = "initTable" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1593344 and 4 of them
}
