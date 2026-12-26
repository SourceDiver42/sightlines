rule Sightlines_dotnet_typelib_guid_1b45e618_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign dotnet_typelib_guid-1b45e618"
        date = "2026-12-20"
        campaign = "dotnet_typelib_guid-1b45e618"
        family = ""
        hash = "0b5f69eb0c4b44077168c81b88bf3e055d04833a49e7b325f9b19962adb91049"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/dotnet_typelib_guid-1b45e618.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "icKeyToken=cc7b13ffcd2ddd51|System.Buffers.dll|2F410A0396BC148ED533AD49B6415FB58DD4D641|20856" ascii
        $s1 = "9ef960d84173d|Costura.dll|028E9832F421F11F9497C610F1734E0F3D868037|5120" ascii
        $s2 = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run" wide
        $s3 = "KMicrosoft.VisualStudio.Editors.SettingsDesigner.SettingsSingleFileGenerator" ascii
        $s4 = "Sharing should be ready, ask your friend if he got the client" wide
        $s5 = "uff.dll|87F87D8C2B468FB87D82C3F5A849936C08D7A67C|12288" ascii
        $s6 = "Software\\Microsoft\\Windows\\CurrentVersion\\Run" wide
        $s7 = "): The program was deleted from the client" wide
        $s8 = "Startup task created successfully (Task Scheduler)" wide
        $s9 = "This client was shared to you from someone" wide
        $s10 = "[OpenConnection] {0}:{1} failed: {2}" wide
        $s11 = "Startup registry key added successfully" wide
    condition:
        uint16(0) == 0x5A4D and filesize < 5892096 and 12 of them
}
