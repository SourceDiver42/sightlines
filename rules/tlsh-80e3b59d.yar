rule Sightlines_tlsh_80e3b59d_meterpreter
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-80e3b59d"
        date = "2026-12-21"
        campaign = "tlsh-80e3b59d"
        family = "meterpreter"
        hash = "06d23b2bd2d60510fc62178de38137f3869a833158126682055d34641835b04d"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-80e3b59d.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = " deflate 1.0.4 Copyright 1995-1996 Jean-loup Gailly " ascii
        $s1 = " inflate 1.0.4 Copyright 1995-1996 Mark Adler " ascii
        $s2 = "oversubscribed dynamic bit lengths tree" ascii
        $s3 = "incomplete dynamic bit lengths tree" ascii
        $s4 = "oversubscribed literal/length tree" ascii
        $s5 = "empty distance tree with lengths" ascii
        $s6 = "incomplete literal/length tree" ascii
        $s7 = "oversubscribed distance tree" ascii
        $s8 = "need more for packet flush" ascii
        $s9 = "incomplete distance tree" ascii
        $s10 = "H9OHtJH9OXtDH9O`t>H" ascii
        $s11 = "TpWorkerFactory" wide
    condition:
        uint16(0) == 0x5A4D and filesize < 1048576 and 7 of them
}
