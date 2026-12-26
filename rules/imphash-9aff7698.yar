rule Sightlines_imphash_9aff7698_valleyrat
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign imphash-9aff7698"
        date = "2026-12-24"
        campaign = "imphash-9aff7698"
        family = "valleyrat"
        hash = "03575d5232dd841c5c94238c6666ea30272e0826c466dba22a4c2445188dba58"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/imphash-9aff7698.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "  <asmv3:windowsSettings xmlns=\"http://schemas.microsoft.com/SMI/2005/WindowsSettings\">" ascii
        $s1 = "<style>body{font-family:\"Arial\";font-size:12;}</style>" wide
        $s2 = "<compatibility xmlns=\"urn:schemas-microsoft-com:compatibility.v1\">" ascii
        $s3 = "D:\\Projects\\WinRAR\\sfx\\build\\sfxrar64\\Release\\sfxrar.pdb" ascii
        $s4 = "<html><head><meta http-equiv=\"content-type\" content=\"text/html; charset=utf-8\"></head>" wide
        $s5 = "    <!--The ID below indicates application support for Windows 8.1 -->" ascii
        $s6 = "<asmv3:application xmlns:asmv3=\"urn:schemas-microsoft-com:asm.v3\">" ascii
        $s7 = "<description>WinRAR SFX module</description>" ascii
        $s8 = "    <!--The ID below indicates application support for Windows 10 -->" ascii
        $s9 = "    <!--The ID below indicates application support for Windows 7 -->" ascii
        $s10 = "    <!--The ID below indicates application support for Windows 8 -->" ascii
        $s11 = "    <!--The ID below indicates application support for Windows Vista -->" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 10498240 and 12 of them
}
