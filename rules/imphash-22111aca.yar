rule Sightlines_imphash_22111aca_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign imphash-22111aca"
        date = "2026-12-06"
        campaign = "imphash-22111aca"
        family = ""
        hash = "0e275dfad6bc1eb9e71e954cd2f00b2a497dddcfe122ee5b250daadeae93bf8d"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/imphash-22111aca.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><assembly xmlns=\"urn:schemas-microsoft-com:as" ascii
        $s1 = "m.v1\" manifestVersion=\"1.0\"><assemblyIdentity version=\"1.0.0.0\" processorArchitecture=\"X86\" name=\"Nu" ascii
        $s2 = "\\Microsoft\\Internet Explorer\\Quick Launch" ascii
        $s3 = "Installer integrity check has failed. Common causes include" ascii
        $s4 = "Error writing temporary file. Make sure your temp folder is valid." ascii
        $s5 = "Software\\Microsoft\\Windows\\CurrentVersion" ascii
        $s6 = "installer's author to obtain a new copy." ascii
        $s7 = "incomplete download and damaged media. Contact the" ascii
        $s8 = ".DEFAULT\\Control Panel\\International" ascii
        $s9 = "http://nsis.sf.net/NSIS_Error" ascii
        $s10 = "verifying installer: %d%%" ascii
        $s11 = "WritePrivateProfileStringA" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 24180458 and 12 of them
}
