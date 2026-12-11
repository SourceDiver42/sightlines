rule Sightlines_tlsh_068a8741_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-068a8741"
        date = "2026-12-08"
        campaign = "tlsh-068a8741"
        family = ""
        hash = "162001fcee2749bf7f759becb94e5315020bea93db16ccafff42186e5e30a445"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-068a8741.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "0x14a)][0x0][J(a0X.V)];return!O;},'mimeTypeArraySpoofing':function(){var a0W={O:0x162,m:0x144},p=a0u" ascii
        $s1 = "pVersion']);},'pluginArraySpoofing':function(){var a0X={O:0x162,m:0x162,V:0x144},J=a0u;let O=PluginA" ascii
        $s2 = " window||!!a0r['webdriver'];},'userAgentCheck':function(){var a0s={O:0x14c},k=a0u;return/headless|by" ascii
        $s3 = "0x14d,H:0x173,T:0x15f,E:0x15f};setTimeout(function(){var e=a0a,O=window['document'][e(a0d.O)+e(0x165" ascii
        $s4 = "eType[p(a0W.O)]===a0r[p(0x152)][0x0][p(a0W.m)];return!O;},'noLanguage':function(){var a0F={O:0x178}," ascii
        $s5 = "N=a0u;return!a0r['language']||a0r[N(0x175)][N(a0F.O)]===0x0;},'zeroOuterDimensions':function(){var f" ascii
        $s6 = "ar a0r=window[a0u(0x166)],a0Z={'webdriverCheck':function(){var a0t={O:0x159},A=a0u;return A(a0t.O)in" ascii
        $s7 = "eULmGS','2356026ALQSaT','2782tFrwYf','296626GZHCaI','(((.+)+)+)','6050810AMbGSd','1334264VwhmcX','do" ascii
        $s8 = "x15a},G=!![];return function(w,I){var M=G?function(){var g=a0a;if(I){var P=I[g(a0i.O)](w,arguments);" ascii
        $s9 = "=a0u;return window['outerHeigh'+'t']===0x0&&window[f(0x168)]===0x0;}},a0G=function(V,a){var a0S={O:0" ascii
        $s10 = "(a0S.V)+'t'](C(a0S.a)+'techange',V);};a0G(function(){var a0d={O:0x15c,m:0x170,V:0x149,a:0x171,r:0x17" ascii
        $s11 = "webdriver','apply','submit','getElement','1332DKeGmA','form'];a0V=function(){return b;};return a0V()" ascii
    condition:
        filesize < 1048576 and 12 of them
}
