rule Sightlines_tlsh_57ba89e8_mirai
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-57ba89e8"
        date = "2026-11-23"
        campaign = "tlsh-57ba89e8"
        family = "mirai"
        hash = "46d2e82f892bfb92ef8fe8449b1c0d11a1731dbfafa9b4a7fd309d5f330b7ae5"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-57ba89e8.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "USER-AGENT: Google Chrome/60.0.3112.90 Windows" ascii
        $s1 = "%s: '%s' is not an ELF executable for x86_64" ascii
        $s2 = "ST: urn:dial-multiscreen-org:service:dial:1" ascii
        $s3 = "w5q6he3dbrsgmclkiu4to18npavj702f" ascii
        $s4 = "%s: Incorrect relocation type in jump relocations" ascii
        $s5 = "%s: cannot apply additional memory protection after relocation" ascii
        $s6 = "%s: '%s' has more than one dynamic section" ascii
        $s7 = "[udpbypass_flood] started: ('%d')" ascii
        $s8 = "%s: '%s' is missing a dynamic section" ascii
        $s9 = "Modules for application (%p):" ascii
        $s10 = "/x38/xFJ/x93/xID/x9A/x38/xFJ/x93/xID/x9A/x38/xFJ/x93/xID/x9A/x38/xFJ/x93/xID/x9A/x38/xFJ/x93/xID/x9A" ascii
        $s11 = "SNQUERY: 127.0.0.1:AAAAAA:xsvr" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 1048576 and 12 of them
}
