rule Sightlines_contacted_53ded539_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign contacted-53ded539"
        date = "2026-11-27"
        campaign = "contacted-53ded539"
        family = ""
        hash = "1d0f2d9db8cc9498ffed71d038690bfe52b39b3a1771bbfae0088db2d603cca0"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/contacted-53ded539.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "  <assemblyIdentity version=\"1.0.0.0\" name=\"MyApplication.app\"/>" ascii
        $s1 = "      <requestedPrivileges xmlns=\"urn:schemas-microsoft-com:asm.v3\">" ascii
        $s2 = "  <trustInfo xmlns=\"urn:schemas-microsoft-com:asm.v2\">" ascii
        $s3 = "KMicrosoft.VisualStudio.Editors.SettingsDesigner.SettingsSingleFileGenerator" ascii
        $s4 = "Copyright " ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 2197504 and 4 of them
}
