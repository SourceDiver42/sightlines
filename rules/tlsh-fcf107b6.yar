rule Sightlines_tlsh_fcf107b6_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-fcf107b6"
        date = "2026-12-23"
        campaign = "tlsh-fcf107b6"
        family = ""
        hash = "974eae8b86d305e9a215f9bcce5d05298f978e836715cedb6273ac13fd8310cf"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-fcf107b6.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "})(typeof globalThis !== 'undefined' ? globalThis : window);" ascii
        $s1 = "  if (g.RBX_LABS_USE_LOCAL_API === true) return;" ascii
        $s2 = "  g.RBX_API_PUBLIC_ORIGIN = PROD_API_ORIGIN;" ascii
        $s3 = "  g.RBX_API_ORIGIN = PROD_API_ORIGIN;" ascii
        $s4 = ": RBX_LABS_USE_LOCAL_API = true " ascii
        $s5 = " lib/zq8m4k2p.js " ascii
        $s6 = "(function (g) {" ascii
        $s7 = "  'use strict';" ascii
        $s8 = " zq8m4k2p.js " ascii
        $s9 = " zq8m4k2p " ascii
        $s10 = " origin." ascii
    condition:
        filesize < 1048576 and 11 of them
}
