rule Sightlines_rich_header_hash_cf3cc993_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign rich_header_hash-cf3cc993"
        date = "2026-12-11"
        campaign = "rich_header_hash-cf3cc993"
        family = ""
        hash = "178018527d13704c85080673eba00003fab303f6ec2f8adaee97fb11e60469bb"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/rich_header_hash-cf3cc993.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "51284E4E47617760614E4267707E7B714E" wide
        $s1 = "__vbaGenerateBoundsError" ascii
        $s2 = "__vbaRecDestructAnsi" ascii
        $s3 = "DeleteUrlCacheEntryA" ascii
        $s4 = "__vbaAryConstruct2" ascii
        $s5 = "__vbaExceptHandler" ascii
        $s6 = "URLDownloadToFileA" ascii
        $s7 = "__vbaSetSystemError" ascii
        $s8 = "__vbaStrToUnicode" ascii
        $s9 = "__vbaRecAnsiToUni" ascii
        $s10 = "__vbaRecUniToAnsi" ascii
        $s11 = "__vbaFPException" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1466368 and 12 of them
}
