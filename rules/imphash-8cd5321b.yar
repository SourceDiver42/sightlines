rule Sightlines_imphash_8cd5321b_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign imphash-8cd5321b"
        date = "2026-12-02"
        campaign = "imphash-8cd5321b"
        family = ""
        hash = "1e678e7e10ffe96f9a10feef547ababb34e3b38b74d64bcb7d52486f3dbd961c"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/imphash-8cd5321b.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "  <asmv3:windowsSettings xmlns=\"http://schemas.microsoft.com/SMI/2005/WindowsSettings\">" ascii
        $s1 = "<style>body{font-family:\"Arial\";font-size:12;}</style>" wide
        $s2 = "<compatibility xmlns=\"urn:schemas-microsoft-com:compatibility.v1\">" ascii
        $s3 = "D:\\Projects\\WinRAR\\sfx\\build\\sfxrar32\\Release\\sfxrar.pdb" ascii
        $s4 = "    <!--The ID below indicates application support for Windows 8.1 -->" ascii
        $s5 = "<asmv3:application xmlns:asmv3=\"urn:schemas-microsoft-com:asm.v3\">" ascii
        $s6 = "<description>WinRAR SFX module</description>" ascii
        $s7 = "    <!--The ID below indicates application support for Windows 10 -->" ascii
        $s8 = "    <!--The ID below indicates application support for Windows 7 -->" ascii
        $s9 = "    <!--The ID below indicates application support for Windows 8 -->" ascii
        $s10 = "    <!--The ID below indicates application support for Windows Vista -->" ascii
        $s11 = "<head><meta http-equiv=\"content-type\" content=\"text/html; charset=" wide
    condition:
        uint16(0) == 0x5A4D and filesize < 4498008 and 12 of them
}
