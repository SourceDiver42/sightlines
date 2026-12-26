rule Sightlines_tlsh_3110e4eb_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-3110e4eb"
        date = "2026-12-09"
        campaign = "tlsh-3110e4eb"
        family = ""
        hash = "16fdf9aa9410ec8d20d4655a362d1992e15d9623c7c67fba23b79fc9299ed321"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-3110e4eb.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = " Gjuha shqipe, kultura dhe tradita " ascii
        $s1 = " Qytetet, fshatrat dhe urat e vjetra " ascii
        $s2 = " Dashuria, lumturia dhe paqja " ascii
        $s3 = "time, aventura dhe zbulime " ascii
        $s4 = " Deti, malet, dielli dhe era " ascii
        $s5 = "\\u2655\\u2655\\u2655\\u2655\\u2655\\u2655\\u2655\\u2655\\u2655\\u2655\\u2655\\u2655\\u2655\\u2655\\u2655\\u2655\\u26" ascii
        $s6 = "5\\u2655\\u2655\\u2655\\u2655\\u2655\\u2655\\u2655\\u2655\\u2655\\u2655\\u2655\\u2655\\u2655\\u2655\\u2655\\u2655\\u2" ascii
        $s7 = "u2655\\u2655\\u2655\\u2655\\u2655\\u2655\\u2655\\u2655\\u2655\\u2655\\u2655\\u2655\\u2655\\u2655\\u2655\\u2655\\u265" ascii
        $s8 = "2655\\u2655\\u2655\\u2655\\u2655\\u2655\\u2655\\u2655\\u2655\\u2655\\u2655\\u2655\\u2655\\u2655\\u2655\\u2655\\u2655" ascii
        $s9 = "55\\u2655\\u2655\\u2655\\u2655\\u2655\\u2655\\u2655\\u2655\\u2655\\u2655\\u2655\\u2655\\u2655\\u2655\\u2655\\u2655\\u" ascii
        $s10 = "655\\u2655\\u2655\\u2655\\u2655\\u2655\\u2655\\u2655\\u2655\\u2655\\u2655\\u2655\\u2655\\u2655\\u2655\\u2655\\u2655\\" ascii
        $s11 = " Natyra, pyjet, lumenjt" ascii
    condition:
        filesize < 8534056 and 12 of them
}
