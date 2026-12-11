rule Sightlines_rich_header_hash_a264693f_remcos
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign rich_header_hash-a264693f"
        date = "2026-12-09"
        campaign = "rich_header_hash-a264693f"
        family = "remcos"
        hash = "7bfdf7b9829812f0fd5b46f0281e13db7d53e9984f0baf1754456323f2dfba1f"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/rich_header_hash-a264693f.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><assembly xmlns=\"urn:schemas-microsoft-com:as" ascii
        $s1 = "m.v1\" manifestVersion=\"1.0\"><assemblyIdentity version=\"1.0.0.0\" processorArchitecture=\"*\" name=\"Null" ascii
        $s2 = "\\Microsoft\\Internet Explorer\\Quick Launch" wide
        $s3 = "Installer integrity check has failed. Common causes include" wide
        $s4 = "Error writing temporary file. Make sure your temp folder is valid." wide
        $s5 = "Software\\Microsoft\\Windows\\CurrentVersion" wide
        $s6 = "installer's author to obtain a new copy." wide
        $s7 = "incomplete download and damaged media. Contact the" wide
        $s8 = ".DEFAULT\\Control Panel\\International" wide
        $s9 = "Please wait while Setup is loading..." wide
        $s10 = "Control Panel\\Desktop\\ResourceLocale" wide
        $s11 = "http://nsis.sf.net/NSIS_Error" wide
    condition:
        uint16(0) == 0x5A4D and filesize < 2414608 and 12 of them
}
