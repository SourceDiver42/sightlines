rule Sightlines_imphash_de2a173e_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign imphash-de2a173e"
        date = "2026-12-25"
        campaign = "imphash-de2a173e"
        family = ""
        hash = "4f38201f1155aad499ec9101c1da0f4c950e6dc2936cd0d811487fd9e9d4694a"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/imphash-de2a173e.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><assembly xmlns=\"urn:schemas-microsoft-com:as" ascii
        $s1 = "sembly></dependency><trustInfo xmlns=\"urn:schemas-microsoft-com:asm.v3\"><security><requestedPrivileg" ascii
        $s2 = "m.v1\" manifestVersion=\"1.0\"><assemblyIdentity version=\"1.0.0.0\" processorArchitecture=\"*\" name=\"Null" ascii
        $s3 = "cy><dependentAssembly><assemblyIdentity type=\"win32\" name=\"Microsoft.Windows.Common-Controls\" versio" ascii
        $s4 = "\\Microsoft\\Internet Explorer\\Quick Launch" wide
        $s5 = "Installer integrity check has failed. Common causes include" wide
        $s6 = "Error writing temporary file. Make sure your temp folder is valid." wide
        $s7 = "Software\\Microsoft\\Windows\\CurrentVersion" wide
        $s8 = "installer's author to obtain a new copy." wide
        $s9 = "incomplete download and damaged media. Contact the" wide
        $s10 = ".DEFAULT\\Control Panel\\International" wide
        $s11 = "Please wait while Setup is loading..." wide
    condition:
        uint16(0) == 0x5A4D and filesize < 8936750 and 12 of them
}
