rule Sightlines_imphash_f5027cea_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign imphash-f5027cea"
        date = "2026-12-07"
        campaign = "imphash-f5027cea"
        family = ""
        hash = "241373d64db5a023f2b510517ff1d54a1e13215bd9b7c92d4e069c87d8dc47db"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/imphash-f5027cea.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "soft.NSIS.exehead\" type=\"win32\"/><description>Nullsoft Install System v3.08</description><dependency" ascii
        $s1 = "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><assembly xmlns=\"urn:schemas-microsoft-com:as" ascii
        $s2 = "mbly></dependency><trustInfo xmlns=\"urn:schemas-microsoft-com:asm.v3\"><security><requestedPrivileges" ascii
        $s3 = "m.v1\" manifestVersion=\"1.0\"><assemblyIdentity version=\"1.0.0.0\" processorArchitecture=\"*\" name=\"Null" ascii
        $s4 = "><dependentAssembly><assemblyIdentity type=\"win32\" name=\"Microsoft.Windows.Common-Controls\" version=" ascii
        $s5 = "\\Microsoft\\Internet Explorer\\Quick Launch" wide
        $s6 = "Installer integrity check has failed. Common causes include" wide
        $s7 = "Error writing temporary file. Make sure your temp folder is valid." wide
        $s8 = "Software\\Microsoft\\Windows\\CurrentVersion" wide
        $s9 = "installer's author to obtain a new copy." wide
        $s10 = "incomplete download and damaged media. Contact the" wide
        $s11 = ".DEFAULT\\Control Panel\\International" wide
    condition:
        uint16(0) == 0x5A4D and filesize < 40742416 and 12 of them
}
