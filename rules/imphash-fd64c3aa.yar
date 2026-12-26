rule Sightlines_imphash_fd64c3aa_eagerbee
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign imphash-fd64c3aa"
        date = "2026-12-05"
        campaign = "imphash-fd64c3aa"
        family = "eagerbee"
        hash = "7954ee2d1427c58fd8e36b21658c09bdd58328d6254acaf0d88ee7e6a90f80a9"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/imphash-fd64c3aa.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = " deflate 1.2.7 Copyright 1995-2012 Jean-loup Gailly and Mark Adler " ascii
        $s1 = " inflate 1.2.7 Copyright 1995-2012 Mark Adler " ascii
        $s2 = "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion" ascii
        $s3 = "C:\\users\\public\\videos\\iconcaches.mui" wide
        $s4 = "CertAddEnhancedKeyUsageIdentifier" ascii
        $s5 = "c:\\users\\public\\thumtais2.dat" wide
        $s6 = "c:\\users\\public\\iconcache.mui" wide
        $s7 = "RtlUnicodeStringToAnsiString" ascii
        $s8 = "SymGetModuleInfo64" ascii
        $s9 = "CurrentBuildNumber" ascii
        $s10 = "H9wPtmH9w`tgH9whtaM" ascii
        $s11 = "RtlFreeAnsiString" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1048576 and 12 of them
}
